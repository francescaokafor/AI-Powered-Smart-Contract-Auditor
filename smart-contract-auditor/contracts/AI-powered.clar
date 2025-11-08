;; AI-Powered Smart Contract Auditor
;; A comprehensive auditing system for smart contracts with AI-assisted vulnerability detection

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-invalid-status (err u103))
(define-constant err-unauthorized (err u104))
(define-constant err-invalid-score (err u105))
(define-constant err-audit-locked (err u106))
(define-constant err-invalid-input (err u107))

;; Audit Status Types
(define-constant status-pending u1)
(define-constant status-in-progress u2)
(define-constant status-completed u3)
(define-constant status-failed u4)

;; Severity Levels
(define-constant severity-critical u5)
(define-constant severity-high u4)
(define-constant severity-medium u3)
(define-constant severity-low u2)
(define-constant severity-info u1)

;; Data Variables
(define-data-var audit-counter uint u0)
(define-data-var auditor-counter uint u0)
(define-data-var total-audits-completed uint u0)
(define-data-var platform-fee uint u1000000)

;; Data Maps
(define-map audits
    { audit-id: uint }
    {
        contract-address: principal,
        requester: principal,
        auditor: (optional principal),
        status: uint,
        risk-score: uint,
        vulnerabilities-found: uint,
        timestamp: uint,
        completion-time: (optional uint),
        payment: uint,
        report-hash: (string-ascii 64)
    }
)

(define-map auditors
    { auditor: principal }
    {
        auditor-id: uint,
        reputation-score: uint,
        total-audits: uint,
        successful-audits: uint,
        is-active: bool,
        specialization: (string-ascii 50)
    }
)

(define-map vulnerabilities
    { audit-id: uint, vuln-id: uint }
    {
        severity: uint,
        category: (string-ascii 50),
        description: (string-ascii 256),
        remediation: (string-ascii 256),
        code-location: (string-ascii 100)
    }
)

(define-map audit-findings-count
    { audit-id: uint }
    { count: uint }
)

(define-map contract-audit-history
    { contract-address: principal }
    { audit-count: uint, last-audit-id: uint }
)

;; Read-only functions
(define-read-only (get-audit (audit-id uint))
    (map-get? audits { audit-id: audit-id })
)

(define-read-only (get-auditor (auditor principal))
    (map-get? auditors { auditor: auditor })
)

(define-read-only (get-vulnerability (audit-id uint) (vuln-id uint))
    (map-get? vulnerabilities { audit-id: audit-id, vuln-id: vuln-id })
)

(define-read-only (get-audit-findings-count (audit-id uint))
    (default-to { count: u0 } (map-get? audit-findings-count { audit-id: audit-id }))
)

(define-read-only (get-contract-history (contract-address principal))
    (map-get? contract-audit-history { contract-address: contract-address })
)

(define-read-only (get-platform-stats)
    (ok {
        total-audits: (var-get audit-counter),
        total-auditors: (var-get auditor-counter),
        completed-audits: (var-get total-audits-completed),
        platform-fee: (var-get platform-fee)
    })
)

(define-read-only (calculate-audit-cost (contract-complexity uint))
    (ok (* contract-complexity (var-get platform-fee)))
)

;; Private validation functions
(define-private (is-valid-string (str (string-ascii 256)))
    (> (len str) u0)
)

(define-private (is-valid-audit-id (audit-id uint))
    (and (> audit-id u0) (<= audit-id (var-get audit-counter)))
)

(define-private (min (a uint) (b uint))
    (if (<= a b) a b)
)

;; Public functions
(define-public (register-auditor (specialization (string-ascii 50)))
    (let
        (
            (auditor-id (+ (var-get auditor-counter) u1))
            (validated-spec specialization)
        )
        (asserts! (> (len validated-spec) u0) err-invalid-input)
        (asserts! (is-none (map-get? auditors { auditor: tx-sender })) err-already-exists)
        (map-set auditors
            { auditor: tx-sender }
            {
                auditor-id: auditor-id,
                reputation-score: u100,
                total-audits: u0,
                successful-audits: u0,
                is-active: true,
                specialization: validated-spec
            }
        )
        (var-set auditor-counter auditor-id)
        (ok auditor-id)
    )
)

(define-public (request-audit (contract-address principal) (payment uint))
    (let
        (
            (audit-id (+ (var-get audit-counter) u1))
            (validated-address contract-address)
        )
        (asserts! (not (is-eq validated-address tx-sender)) err-invalid-input)
        (asserts! (>= payment (var-get platform-fee)) err-invalid-score)
        (try! (stx-transfer? payment tx-sender (as-contract tx-sender)))
        (map-set audits
            { audit-id: audit-id }
            {
                contract-address: validated-address,
                requester: tx-sender,
                auditor: none,
                status: status-pending,
                risk-score: u0,
                vulnerabilities-found: u0,
                timestamp: block-height,
                completion-time: none,
                payment: payment,
                report-hash: ""
            }
        )
        (var-set audit-counter audit-id)
        (ok audit-id)
    )
)

(define-public (accept-audit (audit-id uint))
    (let
        (
            (validated-id audit-id)
            (audit (unwrap! (map-get? audits { audit-id: validated-id }) err-not-found))
            (auditor-info (unwrap! (map-get? auditors { auditor: tx-sender }) err-unauthorized))
        )
        (asserts! (is-valid-audit-id validated-id) err-invalid-input)
        (asserts! (get is-active auditor-info) err-unauthorized)
        (asserts! (is-eq (get status audit) status-pending) err-invalid-status)
        (map-set audits
            { audit-id: validated-id }
            (merge audit { auditor: (some tx-sender), status: status-in-progress })
        )
        (ok true)
    )
)

(define-public (submit-vulnerability 
    (audit-id uint) 
    (vuln-id uint)
    (severity uint) 
    (category (string-ascii 50))
    (description (string-ascii 256))
    (remediation (string-ascii 256))
    (code-location (string-ascii 100)))
    (let
        (
            (validated-audit-id audit-id)
            (validated-vuln-id vuln-id)
            (validated-category category)
            (validated-desc description)
            (validated-remedy remediation)
            (validated-location code-location)
            (audit (unwrap! (map-get? audits { audit-id: validated-audit-id }) err-not-found))
            (current-count (get count (get-audit-findings-count validated-audit-id)))
        )
        (asserts! (is-valid-audit-id validated-audit-id) err-invalid-input)
        (asserts! (> validated-vuln-id u0) err-invalid-input)
        (asserts! (> (len validated-category) u0) err-invalid-input)
        (asserts! (> (len validated-desc) u0) err-invalid-input)
        (asserts! (> (len validated-remedy) u0) err-invalid-input)
        (asserts! (> (len validated-location) u0) err-invalid-input)
        (asserts! (is-eq (some tx-sender) (get auditor audit)) err-unauthorized)
        (asserts! (is-eq (get status audit) status-in-progress) err-invalid-status)
        (asserts! (<= severity severity-critical) err-invalid-score)
        (asserts! (>= severity severity-info) err-invalid-score)
        (map-set vulnerabilities
            { audit-id: validated-audit-id, vuln-id: validated-vuln-id }
            {
                severity: severity,
                category: validated-category,
                description: validated-desc,
                remediation: validated-remedy,
                code-location: validated-location
            }
        )
        (map-set audit-findings-count
            { audit-id: validated-audit-id }
            { count: (+ current-count u1) }
        )
        (ok true)
    )
)

(define-public (complete-audit (audit-id uint) (risk-score uint) (report-hash (string-ascii 64)))
    (let
        (
            (validated-audit-id audit-id)
            (validated-hash report-hash)
            (audit (unwrap! (map-get? audits { audit-id: validated-audit-id }) err-not-found))
            (auditor-info (unwrap! (map-get? auditors { auditor: tx-sender }) err-unauthorized))
            (vuln-count (get count (get-audit-findings-count validated-audit-id)))
            (history (default-to { audit-count: u0, last-audit-id: u0 } 
                (map-get? contract-audit-history { contract-address: (get contract-address audit) })))
        )
        (asserts! (is-valid-audit-id validated-audit-id) err-invalid-input)
        (asserts! (> (len validated-hash) u0) err-invalid-input)
        (asserts! (is-eq (some tx-sender) (get auditor audit)) err-unauthorized)
        (asserts! (is-eq (get status audit) status-in-progress) err-invalid-status)
        (asserts! (<= risk-score u100) err-invalid-score)
        
        (map-set audits
            { audit-id: validated-audit-id }
            (merge audit {
                status: status-completed,
                risk-score: risk-score,
                vulnerabilities-found: vuln-count,
                completion-time: (some block-height),
                report-hash: validated-hash
            })
        )
        
        (map-set auditors
            { auditor: tx-sender }
            (merge auditor-info {
                total-audits: (+ (get total-audits auditor-info) u1),
                successful-audits: (+ (get successful-audits auditor-info) u1),
                reputation-score: (min u100 (+ (get reputation-score auditor-info) u5))
            })
        )
        
        (map-set contract-audit-history
            { contract-address: (get contract-address audit) }
            { audit-count: (+ (get audit-count history) u1), last-audit-id: validated-audit-id }
        )
        
        (try! (as-contract (stx-transfer? (get payment audit) tx-sender (unwrap-panic (get auditor audit)))))
        
        (var-set total-audits-completed (+ (var-get total-audits-completed) u1))
        (ok true)
    )
)

(define-public (update-auditor-status (is-active bool))
    (let
        (
            (auditor-info (unwrap! (map-get? auditors { auditor: tx-sender }) err-not-found))
        )
        (map-set auditors
            { auditor: tx-sender }
            (merge auditor-info { is-active: is-active })
        )
        (ok true)
    )
)

(define-public (update-platform-fee (new-fee uint))
    (let
        (
            (validated-fee new-fee)
        )
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (> validated-fee u0) err-invalid-input)
        (asserts! (<= validated-fee u100000000) err-invalid-input)
        (var-set platform-fee validated-fee)
        (ok true)
    )
)

(begin
    (print "AI-Powered Smart Contract Auditor initialized")
)