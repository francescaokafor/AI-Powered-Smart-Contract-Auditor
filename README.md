# AI-Powered Smart Contract Auditor

A comprehensive Clarity smart contract for managing blockchain contract audits with AI-assisted vulnerability detection on the Stacks blockchain.

## Overview

This smart contract provides a decentralized platform for requesting, conducting, and completing smart contract security audits. It features automated payment escrow, reputation tracking, vulnerability classification, and comprehensive audit history.

## Features

### 🔐 Core Functionality
- **Audit Request System**: Submit contracts for security review with STX payment
- **Auditor Registry**: Professional auditors can register with specializations
- **Vulnerability Tracking**: Document and categorize security issues with 5-tier severity levels
- **Payment Escrow**: Automatic fund management with secure release upon completion
- **Reputation System**: Track auditor performance and reliability

### 📊 Security Levels
- **Critical** (Level 5): Immediate exploit risks
- **High** (Level 4): Major security concerns
- **Medium** (Level 3): Moderate vulnerabilities
- **Low** (Level 2): Minor issues
- **Info** (Level 1): Informational findings

## Contract Functions

### Public Functions

#### For Auditors
```clarity
(register-auditor (specialization (string-ascii 50)))
```
Register as an auditor with your area of expertise.

```clarity
(accept-audit (audit-id uint))
```
Accept a pending audit request and begin work.

```clarity
(submit-vulnerability (audit-id uint) (vuln-id uint) (severity uint) 
                       (category (string-ascii 50)) (description (string-ascii 256))
                       (remediation (string-ascii 256)) (code-location (string-ascii 100)))
```
Submit vulnerability findings during an audit.

```clarity
(complete-audit (audit-id uint) (risk-score uint) (report-hash (string-ascii 64)))
```
Finalize audit with overall risk score (0-100) and IPFS report hash.

```clarity
(update-auditor-status (is-active bool))
```
Toggle your availability for new audits.

#### For Contract Owners
```clarity
(request-audit (contract-address principal) (payment uint))
```
Request an audit for your smart contract with STX payment.

#### For Admin
```clarity
(update-platform-fee (new-fee uint))
```
Update minimum audit cost (owner only).

### Read-Only Functions

```clarity
(get-audit (audit-id uint))
```
Retrieve complete audit details including status, findings, and payment info.

```clarity
(get-auditor (auditor principal))
```
View auditor profile with reputation score and statistics.

```clarity
(get-vulnerability (audit-id uint) (vuln-id uint))
```
Get specific vulnerability details from an audit.

```clarity
(get-audit-findings-count (audit-id uint))
```
Count total vulnerabilities found in an audit.

```clarity
(get-contract-history (contract-address principal))
```
View audit history for a specific contract.

```clarity
(get-platform-stats)
```
Retrieve platform-wide statistics.

```clarity
(calculate-audit-cost (contract-complexity uint))
```
Estimate audit cost based on complexity multiplier.

## Workflow

### 1. Auditor Registration
```
Auditor → register-auditor("DeFi Security") → Receives auditor-id
```

### 2. Audit Request
```
Owner → request-audit(contract-principal, 5000000 µSTX) → Receives audit-id
         ↓
    STX locked in escrow
```

### 3. Audit Execution
```
Auditor → accept-audit(1) → Status: IN_PROGRESS
         ↓
Auditor → submit-vulnerability(...) [Multiple times]
         ↓
Auditor → complete-audit(1, 75, "Qm...") → STX released to auditor
```

## Data Structures

### Audit Record
- Contract address being audited
- Requester and assigned auditor
- Status (Pending/In Progress/Completed/Failed)
- Risk score (0-100)
- Vulnerability count
- Timestamps and payment amount
- IPFS report hash

### Auditor Profile
- Unique auditor ID
- Reputation score (0-100)
- Total and successful audit count
- Active status
- Specialization area

### Vulnerability Entry
- Severity level (1-5)
- Category classification
- Detailed description
- Remediation recommendations
- Code location reference

## Error Codes

| Code | Error | Description |
|------|-------|-------------|
| u100 | err-owner-only | Action restricted to contract owner |
| u101 | err-not-found | Requested resource doesn't exist |
| u102 | err-already-exists | Resource already registered |
| u103 | err-invalid-status | Invalid state transition |
| u104 | err-unauthorized | Insufficient permissions |
| u105 | err-invalid-score | Score outside valid range |
| u106 | err-audit-locked | Audit cannot be modified |
| u107 | err-invalid-input | Invalid input parameters |

## Status Codes

- **1**: Pending (awaiting auditor)
- **2**: In Progress (audit underway)
- **3**: Completed (finished successfully)
- **4**: Failed (audit unsuccessful)

## Security Features

✅ Input validation on all user-provided data  
✅ Authorization checks for sensitive operations  
✅ Status validation to prevent invalid state transitions  
✅ Payment escrow with automatic release  
✅ Reputation-based auditor accountability  
✅ Immutable audit records  
✅ Zero compiler warnings or errors  

## Usage Example

```clarity
;; Register as auditor
(contract-call? .audit-contract register-auditor "Smart Contract Security")

;; Request audit (as contract owner)
(contract-call? .audit-contract request-audit 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM.my-contract u5000000)

;; Accept audit (as registered auditor)
(contract-call? .audit-contract accept-audit u1)

;; Submit vulnerability
(contract-call? .audit-contract submit-vulnerability 
    u1 u1 u5 "Reentrancy" 
    "Contract vulnerable to reentrancy attacks in withdraw function"
    "Implement checks-effects-interactions pattern"
    "line 45-52, withdraw function")

;; Complete audit
(contract-call? .audit-contract complete-audit u1 u75 "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG")
```

## Platform Fee

Default: **1 STX** (1,000,000 µSTX)  
Adjustable by contract owner based on market conditions.

## Best Practices

1. **For Auditors**: Maintain high reputation by completing audits thoroughly and on time
2. **For Requesters**: Set competitive payment to attract experienced auditors
3. **For Platform**: Store full audit reports on IPFS and reference via hash
4. **Security**: Always verify auditor credentials before accepting audit results
