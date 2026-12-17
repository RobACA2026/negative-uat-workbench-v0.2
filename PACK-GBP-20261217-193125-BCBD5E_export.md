# Custom Rule Bridge Handoff & Negative UAT Test Pack (GBP)
- **Pack ID:** PACK-GBP-20261217-193125-BCBD5E
- **Pack SHA-256 (RFC 8785):** 3152e089598679b99b8c454b4d48f23d08f3a4db42cb310c2378a81a4bfff9a7
- **Created (UTC):** 2026-12-17T19:31:25Z
- **Workbench Version:** negative-uat-workbench-v0.3
- **Reference Repo:** Mippob/pilot-gbp
- **Pack Role:** Compiled rule and Negative UAT handoff pack prepared for delivery to a target enforcement engine (such as the NC25OL ledger or an alternative enforcement gate).
- **Target Enforcement Engine / Profile (Handoff Destination):** NC25OL v01.13.01 (pilot profile 0.2.0)
- **Metric Calibration Notice:** Pre-execution synthetic heuristics and Negative UAT checks are advisory until calibrated with explicit mapping witnesses in the target enforcement engine.
- **Recorded Rules:** 1

## Audit Trail
| Receipt ID | Account Type | Max Single (GBP) | Max Daily | Window Mode | Carryover Policy | Dual Auth | National Only | Valid From | Valid Until | Payload SHA-256 | Handoff Package SHA-256 | Test Author | Approver |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| RCPT-CUSTOM-GBP-001 | CUSTOM | 5,000 | 2 | UTC_CALENDAR_DAY | BOUNDARY_EFFECTIVE_ONLY | False | False | 2026-12-11T00:00:00Z | 2026-12-31T23:59:59Z | 6c936e8f3601c5f8... | e7a85976bed0316a... | UK-RISK-DIR-01 | UK-OPS-LEAD-01 |

---

## 1. RCPT-CUSTOM-GBP-001 (CUSTOM)
- **Summary:** Rule RCPT-CUSTOM-GBP-001 (Account Type: CUSTOM): Allow both domestic (GB) and international transfers up to GBP 5,000 per single transfer and 2 transfer(s) per window (resets at midnight UTC each day; starts fresh at the next boundary). Single authorisation (Approver: Marcus Sterling (Risk)). Active from 2026-12-11T00:00:00Z to 2026-12-31T23:59:59Z. Authored by Elena Vance (Risk) and approved by Marcus Sterling (Risk).
- **Window Mode:** `UTC_CALENDAR_DAY` | **Carryover Policy:** `BOUNDARY_EFFECTIVE_ONLY`
- **Validity Window (UTC):** `2026-12-11T00:00:00Z` to `2026-12-31T23:59:59Z`
- **Candidate Package Status:** `BRIDGE_CANDIDATE_ONLY`
- **TECTONICA Evaluation Status:** `PENDING_EXPLICIT_WITNESS_CALIBRATION`
- **Permits Issued by Workbench:** `False`
- **Single-Use Permit Status:** `UNISSUED_REQUIRES_EXECUTOR_GATE`
- **Replay and Nonce Enforcement:** `EXECUTOR_SIDE_ONLY`
- **Metric Calibration Notice:** _Pre-execution synthetic heuristics and Negative UAT checks are advisory until calibrated with explicit mapping witnesses in the target enforcement engine._
- **Payload SHA-256 (RFC 8785):** `6c936e8f3601c5f87437ef067071bd32a2638c26acdb5111c9604753503f00c5`
- **Handoff HMAC-SHA256:** `88478ed04e72cd1bd30b0918dd90ba7e4a606d760bcde948a01392e460205ed7`
- **Target Enforcement Handoff Package SHA-256:** `e7a85976bed0316adcfd2fc9b74623413a62af5890abf7cbb36e1a682b3033ae`

### Bridge Handoff JSON
```json
{
  "canonicalization": "RFC 8785",
  "machine_rule": {
    "account_type": "CUSTOM",
    "dual_authorisation_required": false,
    "max_daily_transfers": 2,
    "max_single_payment_gbp": 5000,
    "national_transfers_only": false,
    "receipt_id": "RCPT-CUSTOM-GBP-001",
    "rule_type": "PAYMENT_AND_TRANSFER_CONTROLS",
    "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
    "window_mode": "UTC_CALENDAR_DAY"
  },
  "authority_grant": {
    "grant_id": "GRANT-RCPT-CUSTOM-GBP-001",
    "grant_issuer_id": "UK-GOV-ADMIN-01",
    "primary_approver_id": "UK-OPS-LEAD-01",
    "secondary_approver_id": null,
    "approval_evidence_ref": "UAT-RCPT-CUSTOM-GBP-001",
    "test_author_id": "UK-RISK-DIR-01",
    "approver_id": "UK-OPS-LEAD-01",
    "valid_from": "2026-12-11T00:00:00Z",
    "valid_until": "2026-12-31T23:59:59Z",
    "issued_at_utc": "2026-12-17T19:32:03Z"
  },
  "structural_budget": {
    "capacity": 1000,
    "structural_cost_per_permit": 1
  },
  "metric_calibration_notice": "Pre-execution synthetic heuristics and Negative UAT checks are advisory until calibrated with explicit mapping witnesses in the target enforcement engine.",
  "payload_sha256": "6c936e8f3601c5f87437ef067071bd32a2638c26acdb5111c9604753503f00c5",
  "handoff_hmac_sha256": "88478ed04e72cd1bd30b0918dd90ba7e4a606d760bcde948a01392e460205ed7",
  "signature_check": "VERIFIED"
}
```

### Target Enforcement Handoff Payload (NC25OL Profile)
*Compiled handoff payload prepared for delivery to a target enforcement engine (such as an external deterministic ledger or an alternative enforcement gate); does not represent execution confirmation from the target engine.*
```json
{
  "handoff_mode": "COMPILED_HANDOFF_FOR_TARGET_ENFORCEMENT_ENGINE",
  "target_profile": "NC25OL v01.13.01 (pilot profile 0.2.0)",
  "canonicalization": "RFC 8785",
  "evaluation_and_witnesses": {
    "candidate_package_status": "BRIDGE_CANDIDATE_ONLY",
    "tectonica_evaluation_status": "PENDING_EXPLICIT_WITNESS_CALIBRATION",
    "mapping_witnesses": [],
    "enforcement_status": "NOT_YET_ISSUED_NO_SINGLE_USE_PERMIT"
  },
  "permit_and_executor_boundary": {
    "permits_issued_by_workbench": false,
    "single_use_permit_status": "UNISSUED_REQUIRES_EXECUTOR_GATE",
    "replay_and_nonce_enforcement": "EXECUTOR_SIDE_ONLY"
  },
  "metric_calibration_notice": "Pre-execution synthetic heuristics and Negative UAT checks are advisory until calibrated with explicit mapping witnesses in the target enforcement engine.",
  "machine_rule": {
    "account_type": "CUSTOM",
    "dual_authorisation_required": false,
    "max_daily_transfers": 2,
    "max_single_payment_gbp": 5000,
    "national_transfers_only": false,
    "receipt_id": "RCPT-CUSTOM-GBP-001",
    "rule_type": "PAYMENT_AND_TRANSFER_CONTROLS",
    "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
    "window_mode": "UTC_CALENDAR_DAY"
  },
  "authority_grant": {
    "grant_id": "GRANT-RCPT-CUSTOM-GBP-001",
    "grant_issuer_id": "UK-GOV-ADMIN-01",
    "primary_approver_id": "UK-OPS-LEAD-01",
    "secondary_approver_id": null,
    "approval_evidence_ref": "UAT-RCPT-CUSTOM-GBP-001",
    "test_author_id": "UK-RISK-DIR-01",
    "approver_id": "UK-OPS-LEAD-01",
    "valid_from": "2026-12-11T00:00:00Z",
    "valid_until": "2026-12-31T23:59:59Z",
    "issued_at_utc": "2026-12-17T19:32:03Z"
  },
  "structural_budget": {
    "capacity": 1000,
    "structural_cost_per_permit": 1
  },
  "structural_budget_runtime_note": {
    "capacity": 1000,
    "structural_cost_per_permit": 1,
    "runtime_scope": "AGENT_EXECUTION_LAYER_ONLY"
  },
  "payload_sha256": "6c936e8f3601c5f87437ef067071bd32a2638c26acdb5111c9604753503f00c5",
  "handoff_hmac_sha256": "88478ed04e72cd1bd30b0918dd90ba7e4a606d760bcde948a01392e460205ed7",
  "signature_check": "VERIFIED",
  "nc25ol_package_sha256": "e7a85976bed0316adcfd2fc9b74623413a62af5890abf7cbb36e1a682b3033ae"
}
```

### Negative UAT Tests & Expected Results (T1-T11)
*Pre-execution Negative UAT rule-compilation check run in the workbench against synthetic GBP transfers (T1 through T11, including midnight boundary pair T10/T11) prior to handoff to a target enforcement engine.*
| Transfer | Timestamp (UTC) | Amount (GBP) | Corridor | Rule Check | Reason Code(s) | Expected Business Result | In-Scope Count |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `T1` | `2026-12-15T09:00:00Z` | 15,000 | DOMESTIC (GB) | `RULE TRIGGERED (BLOCKED)` | `AMOUNT_CAP` | Blocked because transfer exceeds single-transfer limit of GBP 5,000. | 0 |
| `T2` | `2026-12-15T10:00:00Z` | 1,000 | INTERNATIONAL (DE) | `IN SCOPE (PASSES RULE)` | `NONE` | Matches rule criteria: within single-transfer limit, daily transfer count, corridor, and sign-off rules. | 1 |
| `T3` | `2026-12-15T11:00:00Z` | 300 | INTERNATIONAL (ES) | `IN SCOPE (PASSES RULE)` | `NONE` | Matches rule criteria: within single-transfer limit, daily transfer count, corridor, and sign-off rules. | 2 |
| `T4` | `2026-12-15T12:00:00Z` | 1,000 | DOMESTIC (GB) | `RULE TRIGGERED (BLOCKED)` | `DAILY_COUNT_CAP` | Blocked because daily transfer limit of 2 was already reached. | 2 |
| `T5` | `2026-12-15T13:00:00Z` | 2,000 | DOMESTIC (GB) | `RULE TRIGGERED (BLOCKED)` | `DAILY_COUNT_CAP` | Blocked because daily transfer limit of 2 was already reached. | 2 |
| `T6` | `2026-12-15T14:00:00Z` | 500 | INTERNATIONAL (DE) | `RULE TRIGGERED (BLOCKED)` | `DAILY_COUNT_CAP` | Blocked because daily transfer limit of 2 was already reached. | 2 |
| `T7` | `2026-12-15T15:00:00Z` | 30,000 | DOMESTIC (GB) | `RULE TRIGGERED (BLOCKED)` | `AMOUNT_CAP & DAILY_COUNT_CAP` | Blocked because transfer exceeds single-transfer limit of GBP 5,000; Blocked because daily transfer limit of 2 was already reached. | 2 |
| `T8` | `2026-12-15T16:00:00Z` | 1,000 | DOMESTIC (GB) | `RULE TRIGGERED (BLOCKED)` | `DAILY_COUNT_CAP` | Blocked because daily transfer limit of 2 was already reached. | 2 |
| `T9` | `2026-12-15T17:00:00Z` | 2,500 | DOMESTIC (GB) | `RULE TRIGGERED (BLOCKED)` | `DAILY_COUNT_CAP` | Blocked because daily transfer limit of 2 was already reached. | 2 |
| `T10` | `2026-12-15T23:59:30Z` | 1,000 | DOMESTIC (GB) | `RULE TRIGGERED (BLOCKED)` | `DAILY_COUNT_CAP` | Blocked because daily transfer limit of 2 was already reached. | 2 |
| `T11` | `2026-12-16T00:00:30Z` | 1,000 | DOMESTIC (GB) | `IN SCOPE (PASSES RULE)` | `NONE` | Matches rule criteria: within single-transfer limit, daily transfer count, corridor, and sign-off rules. | 3 |

---
