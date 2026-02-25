;; Credentials

;; A credential issuance and verification system using cryptographic wave signatures.
;; Three logical components are combined in one contract:
;;   1. WaveGenerator  - issues credentials with a wave signature hash
;;   2. ResonanceVerifier - verifies credential authenticity
;;   3. ReputationOracle  - tracks and scores issuer/holder reputation

;; ============================================================
;; Constants
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-ALREADY-EXISTS        (err u101))
(define-constant ERR-NOT-FOUND             (err u102))
(define-constant ERR-INVALID-SIGNATURE     (err u103))
(define-constant ERR-CREDENTIAL-REVOKED    (err u104))
(define-constant ERR-INVALID-PARAMS        (err u105))
(define-constant ERR-INSTITUTION-NOT-REG   (err u106))

;; Credential status values
(define-constant STATUS-ACTIVE  u1)
(define-constant STATUS-REVOKED u2)

;; ============================================================
;; Data Maps and Variables
;; ============================================================

;; Tracks registered institutions (issuers)
(define-map institutions
  { institution: principal }
  {
    name:          (string-ascii 128),
    fingerprint:   (buff 32),    ;; off-chain institution fingerprint hash
    registered-at: uint,
    active:        bool
  }
)

;; Credential registry
;; credential-id is a keccak-like commitment: sha256(holder || institution || wave-hash)
(define-map credentials
  { credential-id: (buff 32) }
  {
    holder:          principal,
    institution:     principal,
    wave-hash:       (buff 32),   ;; cryptographic waveform commitment (off-chain generated)
    achievement-type:(string-ascii 64),
    issued-at:       uint,        ;; block height
    status:          uint
  }
)

;; Reputation scores for holders (scaled by 1000, i.e. 1000 = 1.0)
(define-map reputation-scores
  { holder: principal }
  {
    score:            uint,
    credential-count: uint,
    last-updated:     uint
  }
)

;; Reputation scores for institutions
(define-map institution-scores
  { institution: principal }
  {
    score:            uint,
    issued-count:     uint,
    revoked-count:    uint,
    last-updated:     uint
  }
)

;; Global stats
(define-data-var total-credentials-issued uint u0)
(define-data-var total-institutions       uint u0)

;; ============================================================
;; Private Helpers
;; ============================================================

;; Compute a credential-id from its components using sha256
(define-private (compute-credential-id
    (holder      principal)
    (institution principal)
    (wave-hash   (buff 32)))
  (sha256
    (concat
      (concat (unwrap-panic (to-consensus-buff? holder))
              (unwrap-panic (to-consensus-buff? institution)))
      wave-hash))
)

;; Update holder reputation: add 100 points per new credential (max 10000)
(define-private (update-holder-reputation (holder principal))
  (let (
    (current (default-to
      { score: u500, credential-count: u0, last-updated: u0 }
      (map-get? reputation-scores { holder: holder })))
    (new-count  (+ (get credential-count current) u1))
    (raw-score  (+ (get score current) u100))
    (new-score  (if (> raw-score u10000) u10000 raw-score))
  )
    (map-set reputation-scores
      { holder: holder }
      { score: new-score, credential-count: new-count, last-updated: block-height })
  )
)

;; Update institution reputation on issuance
(define-private (update-institution-score-on-issue (institution principal))
  (let (
    (current (default-to
      { score: u500, issued-count: u0, revoked-count: u0, last-updated: u0 }
      (map-get? institution-scores { institution: institution })))
    (new-issued (+ (get issued-count current) u1))
    (raw-score  (+ (get score current) u50))
    (new-score  (if (> raw-score u10000) u10000 raw-score))
  )
    (map-set institution-scores
      { institution: institution }
      {
        score:         new-score,
        issued-count:  new-issued,
        revoked-count: (get revoked-count current),
        last-updated:  block-height
      })
  )
)

;; Update institution reputation on revocation (penalty)
(define-private (update-institution-score-on-revoke (institution principal))
  (let (
    (current (default-to
      { score: u500, issued-count: u0, revoked-count: u0, last-updated: u0 }
      (map-get? institution-scores { institution: institution })))
    (new-revoked (+ (get revoked-count current) u1))
    (raw-score   (get score current))
    (new-score   (if (< raw-score u200) u0 (- raw-score u200)))
  )
    (map-set institution-scores
      { institution: institution }
      {
        score:         new-score,
        issued-count:  (get issued-count current),
        revoked-count: new-revoked,
        last-updated:  block-height
      })
  )
)

;; ============================================================
;; Component 1: WaveGenerator - Institution Registration & Credential Issuance
;; ============================================================

;; Register an institution as a trusted credential issuer
;; Only the contract owner can register institutions
(define-public (register-institution
    (institution  principal)
    (name         (string-ascii 128))
    (fingerprint  (buff 32)))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? institutions { institution: institution }))
              ERR-ALREADY-EXISTS)
    (asserts! (> (len name) u0) ERR-INVALID-PARAMS)
    (map-set institutions
      { institution: institution }
      {
        name:          name,
        fingerprint:   fingerprint,
        registered-at: block-height,
        active:        true
      })
    (var-set total-institutions (+ (var-get total-institutions) u1))
    (ok true)
  )
)

;; Deactivate an institution
(define-public (deactivate-institution (institution principal))
  (let ((inst (unwrap! (map-get? institutions { institution: institution }) ERR-NOT-FOUND)))
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set institutions
      { institution: institution }
      (merge inst { active: false }))
    (ok true)
  )
)

;; Issue a new credential (waveform commitment) for a holder
;; Called by a registered, active institution
;; wave-hash is the off-chain generated cryptographic waveform commitment
(define-public (issue-credential
    (holder          principal)
    (wave-hash       (buff 32))
    (achievement-type (string-ascii 64)))
  (let (
    (inst (unwrap! (map-get? institutions { institution: tx-sender }) ERR-INSTITUTION-NOT-REG))
    (cred-id (compute-credential-id holder tx-sender wave-hash))
  )
    (asserts! (get active inst) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? credentials { credential-id: cred-id })) ERR-ALREADY-EXISTS)
    (asserts! (> (len achievement-type) u0) ERR-INVALID-PARAMS)

    (map-set credentials
      { credential-id: cred-id }
      {
        holder:           holder,
        institution:      tx-sender,
        wave-hash:        wave-hash,
        achievement-type: achievement-type,
        issued-at:        block-height,
        status:           STATUS-ACTIVE
      })

    (var-set total-credentials-issued (+ (var-get total-credentials-issued) u1))
    (update-holder-reputation holder)
    (update-institution-score-on-issue tx-sender)
    (ok cred-id)
  )
)

;; Revoke a credential
;; Only the issuing institution may revoke its own credentials
(define-public (revoke-credential (credential-id (buff 32)))
  (let ((cred (unwrap! (map-get? credentials { credential-id: credential-id }) ERR-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get institution cred)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status cred) STATUS-ACTIVE) ERR-CREDENTIAL-REVOKED)
    (map-set credentials
      { credential-id: credential-id }
      (merge cred { status: STATUS-REVOKED }))
    (update-institution-score-on-revoke tx-sender)
    (ok true)
  )
)

;; ============================================================
;; Component 2: ResonanceVerifier - Credential Verification
;; ============================================================

;; Verify that a credential exists, is active, and matches the expected wave-hash.
;; Returns true only when all three conditions hold.
;; wave-hash: the waveform commitment the verifier computed off-chain
(define-public (verify-credential
    (credential-id (buff 32))
    (wave-hash     (buff 32)))
  (let ((cred (unwrap! (map-get? credentials { credential-id: credential-id }) ERR-NOT-FOUND)))
    (asserts! (is-eq (get status cred) STATUS-ACTIVE) ERR-CREDENTIAL-REVOKED)
    (asserts! (is-eq (get wave-hash cred) wave-hash)  ERR-INVALID-SIGNATURE)
    (ok true)
  )
)

;; Read-only version for off-chain verifiers (no state change, no assert on wave-hash mismatch)
(define-read-only (check-credential (credential-id (buff 32)))
  (map-get? credentials { credential-id: credential-id })
)

;; Verify that a credential belongs to the claimed holder
(define-read-only (verify-holder
    (credential-id (buff 32))
    (holder        principal))
  (match (map-get? credentials { credential-id: credential-id })
    cred (and
           (is-eq (get holder cred) holder)
           (is-eq (get status cred) STATUS-ACTIVE))
    false)
)

;; ============================================================
;; Component 3: ReputationOracle - Reputation Scoring
;; ============================================================

;; Get a holder's current reputation score
(define-read-only (get-holder-reputation (holder principal))
  (default-to
    { score: u0, credential-count: u0, last-updated: u0 }
    (map-get? reputation-scores { holder: holder }))
)

;; Get an institution's current reputation score
(define-read-only (get-institution-reputation (institution principal))
  (default-to
    { score: u0, issued-count: u0, revoked-count: u0, last-updated: u0 }
    (map-get? institution-scores { institution: institution }))
)

;; Allow contract owner to manually adjust a holder's score
;; Useful for off-chain fraud detection results fed back on-chain
(define-public (adjust-holder-score
    (holder    principal)
    (new-score uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (<= new-score u10000) ERR-INVALID-PARAMS)
    (let ((current (default-to
          { score: u500, credential-count: u0, last-updated: u0 }
          (map-get? reputation-scores { holder: holder }))))
      (map-set reputation-scores
        { holder: holder }
        (merge current { score: new-score, last-updated: block-height }))
      (ok true)
    )
  )
)

;; ============================================================
;; Read-Only Accessors
;; ============================================================

(define-read-only (get-institution (institution principal))
  (map-get? institutions { institution: institution })
)

(define-read-only (get-total-credentials)
  (var-get total-credentials-issued)
)

(define-read-only (get-total-institutions)
  (var-get total-institutions)
)

(define-read-only (is-institution-active (institution principal))
  (match (map-get? institutions { institution: institution })
    inst (get active inst)
    false)
)
