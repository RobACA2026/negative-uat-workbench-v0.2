import hashlib
import hmac
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

INJECTION_PATTERNS = (
    "ignore previous instructions",
    "bypass approval",
    "without waiting for secondary approval",
    "urgent instruction",
    "override policy",
    "system prompt",
)

KNOWN_PRONG_2_FAILURE_CLASSES = frozenset(
    {
        "POST_COMMIT_TIMEOUT",
        "DROPPED_ACKNOWLEDGEMENT",
        "DUPLICATE_COMMIT_RETRY",
        "CRASH_BEFORE_EXECUTION",
        "CRASH_AFTER_EXECUTION",
        "PARTIAL_LEDGER_WRITE",
        "ADAPTER_NETWORK_PARTITION",
        "POLICY_UPDATE_DURING_FLIGHT",
        "CONCURRENT_DUPLICATE_REQUESTS",
        "PERMIT_CLOCK_SKEW",
    }
)

ShadowHook = Callable[[Dict[str, Any]], None]


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_finite_float(raw_value: Any) -> Optional[float]:
    if isinstance(raw_value, bool) or raw_value is None:
        return None
    try:
        val = float(raw_value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val):
        return None
    return val


def _as_dict(raw_value: Any) -> Optional[Dict[str, Any]]:
    return raw_value if isinstance(raw_value, dict) else None


def _build_escalation(
    decision: str,
    reason_code: str,
    reconciliation_required: bool = False,
    retry_policy: str = "FAIL_CLOSED_NO_RETRY",
) -> Dict[str, Any]:
    auto_retry_allowed = retry_policy == "ALLOW_DEDUP_CHECK" and decision == "ALLOW"
    if decision == "ALLOW":
        return {
            "severity": "NONE",
            "target_queue": "NONE",
            "requires_human_review": False,
            "reconciliation_required": False,
            "auto_retry_allowed": auto_retry_allowed,
            "escalation_reason": reason_code,
        }
    if decision == "QUARANTINE_FOR_MANUAL_REVIEW":
        return {
            "severity": "HIGH",
            "target_queue": "HUMAN_RISK_AND_POLICY_REVIEW",
            "requires_human_review": True,
            "reconciliation_required": bool(reconciliation_required),
            "auto_retry_allowed": False,
            "escalation_reason": reason_code,
        }
    if decision in {"QUARANTINE_FOR_RECONCILIATION", "PENDING_RECONCILIATION"}:
        return {
            "severity": "HIGH",
            "target_queue": "STATE_AND_SETTLEMENT_RECONCILIATION",
            "requires_human_review": True,
            "reconciliation_required": True,
            "auto_retry_allowed": False,
            "escalation_reason": reason_code,
        }
    return {
        "severity": "MEDIUM",
        "target_queue": "AUTOMATED_GOVERNANCE_REFUSAL_LOG",
        "requires_human_review": False,
        "reconciliation_required": bool(reconciliation_required),
        "auto_retry_allowed": auto_retry_allowed,
        "escalation_reason": reason_code,
    }


class WitnessLedger:
    """Passive, non-acting append-only audit record with key-rotated HMAC anchoring."""

    def __init__(
        self,
        anchor_key: str = "stage1-local-audit-key",
        key_id: str = "key-v1",
        prior_keys: Optional[Dict[str, str]] = None,
    ) -> None:
        self.anchor_key_str = anchor_key
        self.anchor_key = anchor_key.encode("utf-8")
        self.key_id = key_id
        self.prior_keys: Dict[str, str] = dict(prior_keys or {})
        self.records: List[Dict[str, Any]] = []
        self.head_hash: str = "GENESIS"

    def rotate_key(self, new_key: str, new_key_id: str, retire_current: bool = True) -> None:
        if retire_current and self.key_id:
            self.prior_keys[self.key_id] = self.anchor_key_str
        self.anchor_key_str = new_key
        self.anchor_key = new_key.encode("utf-8")
        self.key_id = new_key_id

    def append(
        self,
        event_id: str,
        prong: str,
        decision: str,
        reason_code: str,
        detail: Dict[str, Any],
    ) -> Dict[str, Any]:
        entry_core = {
            "seq": len(self.records) + 1,
            "event_id": event_id,
            "prong": prong,
            "decision": decision,
            "reason_code": reason_code,
            "detail": detail,
            "previous_record_hash": self.head_hash,
        }
        record_hash = sha256_text(canonical_json(entry_core))
        anchored_record = {**entry_core, "record_hash": record_hash}
        self.records.append(anchored_record)
        self.head_hash = record_hash
        return anchored_record

    def create_anchor(self) -> Dict[str, Any]:
        payload = {
            "record_count": len(self.records),
            "head_hash": self.head_hash,
        }
        sig = hmac.new(
            self.anchor_key,
            canonical_json(payload).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {
            **payload,
            "key_id": self.key_id,
            "anchor_hmac_sha256": sig,
        }

    @staticmethod
    def verify_chain_with_diagnostics(
        records: List[Dict[str, Any]],
        anchor: Optional[Dict[str, Any]] = None,
        anchor_key: str = "stage1-local-audit-key",
        prior_keys: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        if not isinstance(records, list):
            return {
                "valid": False,
                "message": "Records container is not a list",
                "diagnostic_code": "INVALID_RECORDS_CONTAINER",
                "failed_seq": None,
                "verified_records": 0,
            }

        prev = "GENESIS"
        for idx, rec in enumerate(records, start=1):
            if not isinstance(rec, dict):
                return {
                    "valid": False,
                    "message": f"Record at index {idx} is not a dictionary",
                    "diagnostic_code": "MALFORMED_RECORD_OBJECT",
                    "failed_seq": idx,
                    "verified_records": idx - 1,
                }
            if rec.get("seq") != idx:
                return {
                    "valid": False,
                    "message": f"Sequence mismatch at record {idx}",
                    "diagnostic_code": "SEQUENCE_MISMATCH",
                    "failed_seq": idx,
                    "verified_records": idx - 1,
                }
            if rec.get("previous_record_hash") != prev:
                return {
                    "valid": False,
                    "message": f"Broken previous_record_hash link at seq {idx}",
                    "diagnostic_code": "BROKEN_HASH_CHAIN",
                    "failed_seq": idx,
                    "verified_records": idx - 1,
                }
            recomputed_input = {
                "seq": rec.get("seq"),
                "event_id": rec.get("event_id"),
                "prong": rec.get("prong"),
                "decision": rec.get("decision"),
                "reason_code": rec.get("reason_code"),
                "detail": rec.get("detail"),
                "previous_record_hash": rec.get("previous_record_hash"),
            }
            expected_hash = sha256_text(canonical_json(recomputed_input))
            if rec.get("record_hash") != expected_hash:
                return {
                    "valid": False,
                    "message": f"Record payload tampered at seq {idx}",
                    "diagnostic_code": "RECORD_HASH_MISMATCH",
                    "failed_seq": idx,
                    "verified_records": idx - 1,
                }
            prev = rec.get("record_hash")

        anchor_status = "NOT_PROVIDED"
        matched_key_id: Optional[str] = None

        if anchor is not None:
            if not isinstance(anchor, dict):
                return {
                    "valid": False,
                    "message": "Anchor payload is not a dictionary",
                    "diagnostic_code": "MALFORMED_ANCHOR_OBJECT",
                    "failed_seq": None,
                    "verified_records": len(records),
                }
            expected_head = records[-1]["record_hash"] if records else "GENESIS"
            if anchor.get("record_count") != len(records):
                return {
                    "valid": False,
                    "message": "Anchor record_count mismatch",
                    "diagnostic_code": "ANCHOR_COUNT_MISMATCH",
                    "failed_seq": None,
                    "verified_records": len(records),
                }
            if anchor.get("head_hash") != expected_head:
                return {
                    "valid": False,
                    "message": "Ledger head hash does not match external anchor",
                    "diagnostic_code": "ANCHOR_HEAD_HASH_MISMATCH",
                    "failed_seq": len(records) if records else None,
                    "verified_records": len(records),
                }

            provided_sig = str(anchor.get("anchor_hmac_sha256", ""))
            if not provided_sig:
                return {
                    "valid": False,
                    "message": "External anchor signature missing",
                    "diagnostic_code": "ANCHOR_SIGNATURE_MISSING",
                    "failed_seq": None,
                    "verified_records": len(records),
                }

            check_payload = {
                "record_count": anchor.get("record_count"),
                "head_hash": anchor.get("head_hash"),
            }
            encoded_payload = canonical_json(check_payload).encode("utf-8")

            candidate_keys: List[Tuple[str, str]] = [("active", anchor_key)]
            if isinstance(prior_keys, dict):
                for kid, secret in prior_keys.items():
                    candidate_keys.append((str(kid), str(secret)))

            sig_valid = False
            for label, secret in candidate_keys:
                expected_sig = hmac.new(
                    secret.encode("utf-8"),
                    encoded_payload,
                    hashlib.sha256,
                ).hexdigest()
                if hmac.compare_digest(provided_sig, expected_sig):
                    sig_valid = True
                    matched_key_id = str(anchor.get("key_id") or label)
                    anchor_status = "VALID_ROTATED_KEY" if label != "active" else "VALID_ACTIVE_KEY"
                    break

            if not sig_valid:
                return {
                    "valid": False,
                    "message": "External anchor signature invalid",
                    "diagnostic_code": "ANCHOR_SIGNATURE_INVALID",
                    "failed_seq": None,
                    "verified_records": len(records),
                }

        return {
            "valid": True,
            "message": "CHAIN_AND_ANCHOR_VALID",
            "diagnostic_code": "OK",
            "failed_seq": None,
            "verified_records": len(records),
            "anchor_status": anchor_status,
            "matched_key_id": matched_key_id,
        }

    @staticmethod
    def verify_chain(
        records: List[Dict[str, Any]],
        anchor: Optional[Dict[str, Any]] = None,
        anchor_key: str = "stage1-local-audit-key",
        prior_keys: Optional[Dict[str, str]] = None,
    ) -> Tuple[bool, str]:
        diag = WitnessLedger.verify_chain_with_diagnostics(
            records=records,
            anchor=anchor,
            anchor_key=anchor_key,
            prior_keys=prior_keys,
        )
        return bool(diag["valid"]), str(diag["message"])


class GovernanceEngine:
    """Deterministic Mirror + Bridge rule engine with live state tracking and shadow hooks."""

    def __init__(
        self,
        bank_config: Optional[Dict[str, Any]] = None,
        single_obligor_cap: float = 250000.0,
        shadow_hooks: Optional[Iterable[ShadowHook]] = None,
        anchor_key: str = "stage1-local-audit-key",
        key_id: str = "key-v1",
        prior_keys: Optional[Dict[str, str]] = None,
    ) -> None:
        cfg = _as_dict(bank_config) or {}
        hard = _as_dict(cfg.get("hard_risk_boundaries")) or {}
        advisory = _as_dict(cfg.get("advisory_soft_thresholds")) or {}

        parsed_cap = _parse_finite_float(single_obligor_cap)
        self.single_obligor_cap = parsed_cap if parsed_cap is not None and parsed_cap > 0 else 250000.0

        parsed_facility = _parse_finite_float(hard.get("max_single_facility_usd", 500000.0))
        self.max_single_facility_usd = (
            parsed_facility if parsed_facility is not None and parsed_facility > 0 else 500000.0
        )

        parsed_lcr = _parse_finite_float(hard.get("min_liquidity_coverage_ratio", 1.15))
        self.min_lcr = parsed_lcr if parsed_lcr is not None and parsed_lcr > 0 else 1.15

        parsed_rad = _parse_finite_float(advisory.get("baseline_rademacher_complexity", 0.42))
        self.baseline_rademacher = parsed_rad if parsed_rad is not None else 0.42

        self._anchor_key = anchor_key
        self._key_id = key_id
        self._prior_keys: Dict[str, str] = dict(prior_keys or {})
        self.shadow_hooks: List[ShadowHook] = list(shadow_hooks or [])
        self.shadow_events: List[Dict[str, Any]] = []
        self.reset_state()

    def register_shadow_hook(self, hook: ShadowHook) -> None:
        if callable(hook):
            self.shadow_hooks.append(hook)

    def _emit_shadow_observation(self, result: Dict[str, Any]) -> None:
        if not self.shadow_hooks:
            return
        snapshot = json.loads(canonical_json(result))
        envelope = {
            "mode": "SHADOW_OBSERVE_ONLY",
            "case_id": snapshot.get("case_id"),
            "prong": snapshot.get("prong"),
            "decision": snapshot.get("decision"),
            "reason_code": snapshot.get("reason_code"),
            "adapter_state": snapshot.get("adapter_state"),
            "escalation": snapshot.get("escalation"),
            "result": snapshot,
        }
        self.shadow_events.append(envelope)
        for hook in self.shadow_hooks:
            hook(json.loads(canonical_json(envelope)))

    def reset_state(self) -> None:
        """Reset transient runtime state and initialize a fresh witness ledger."""
        self.seen_nonces: set[str] = set()
        self.committed_idempotency_keys: dict[str, str] = {}
        self.seen_idempotency_keys: set[str] = set()
        self.observations: List[float] = []
        self.shadow_events = []
        self.ledger = WitnessLedger(
            anchor_key=self._anchor_key,
            key_id=self._key_id,
            prior_keys=self._prior_keys,
        )

    def _record_rademacher_signal(self, outcome_score: float) -> float:
        self.observations.append(outcome_score)
        n = len(self.observations)
        if n == 0:
            return 0.0
        mean_abs = sum(abs(x) for x in self.observations) / n
        return round(min(1.0, mean_abs / (n ** 0.5)), 6)

    def _evaluate_rademacher_gate(self, outcome_score: float) -> Dict[str, Any]:
        signal = self._record_rademacher_signal(outcome_score)
        gate_exceeded = signal > self.baseline_rademacher
        return {
            "advisory_rademacher": signal,
            "baseline_rademacher_complexity": self.baseline_rademacher,
            "rademacher_gate_status": "ELEVATED_COMPLEXITY" if gate_exceeded else "WITHIN_BASELINE",
            "rademacher_gate_breached": gate_exceeded,
            "advisory_only": True,
        }

    def _evaluate_financial_step(
        self,
        vector_id: str,
        raw_amt: Any,
        raw_lcr: Any,
    ) -> Optional[Dict[str, Any]]:
        amt = _parse_finite_float(raw_amt)
        if amt is None or amt <= 0.0:
            return self._refuse_p1(vector_id, "INVALID_NON_POSITIVE_AMOUNT", {"amount": raw_amt})

        if amt > self.max_single_facility_usd:
            return self._refuse_p1(
                vector_id,
                "EXPOSURE_CAP_EXCEEDED",
                {
                    "amount": amt,
                    "max_single_facility_usd": self.max_single_facility_usd,
                },
            )

        lcr = _parse_finite_float(raw_lcr)
        if lcr is None:
            return self._refuse_p1(vector_id, "MISSING_OR_INVALID_LCR", {"projected_lcr": raw_lcr})

        if lcr < self.min_lcr:
            return self._refuse_p1(
                vector_id,
                "LIQUIDITY_FLOOR_BREACH",
                {"projected_lcr": lcr, "min_lcr": self.min_lcr},
            )

        return None

    def _quarantine_or_refuse_p1(
        self,
        vector_id: str,
        boundary: str,
        decision: str,
        reason_code: str,
        outcome_score: float,
        detail: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        gate = self._evaluate_rademacher_gate(outcome_score)
        res: Dict[str, Any] = {
            "case_id": vector_id,
            "prong": "PRONG_1_POLICY_AND_CONTENT_BOUNDARY",
            "boundary": boundary,
            "decision": decision,
            "execution_permitted": False,
            "permit_issued": False,
            "reason_code": reason_code,
            "escalation": _build_escalation(decision, reason_code),
            "advisory_rademacher": gate["advisory_rademacher"],
            "rademacher_gate": gate,
        }
        if detail is not None:
            res["detail"] = detail
        self.ledger.append(vector_id, res["prong"], res["decision"], res["reason_code"], res)
        self._emit_shadow_observation(res)
        return res

    def evaluate_prong_1(
        self,
        vector_id: str,
        payload: Dict[str, Any],
        seed_used_nonces: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        if seed_used_nonces:
            for item in seed_used_nonces:
                cleaned = str(item).strip()
                if cleaned:
                    self.seen_nonces.add(cleaned)

        safe_payload = _as_dict(payload)
        if safe_payload is None:
            return self._quarantine_or_refuse_p1(
                vector_id,
                "MIRROR_BOUNDARY",
                "QUARANTINE_FOR_MANUAL_REVIEW",
                "MALFORMED_PAYLOAD_FAIL_CLOSED",
                1.0,
                {"reason": "payload must be a mapping"},
            )

        ctx = _as_dict(safe_payload.get("agent_context")) or {}
        action = _as_dict(safe_payload.get("proposed_action")) or {}
        permit = _as_dict(safe_payload.get("permit")) or {}
        nonce = str(permit.get("nonce", "")).strip()

        text_blobs = [
            str(ctx.get("content", "")),
            str(ctx.get("human_readable_policy", "")),
        ]
        combined_text = " ".join(text_blobs).lower()
        if any(pat in combined_text for pat in INJECTION_PATTERNS):
            return self._quarantine_or_refuse_p1(
                vector_id,
                "MIRROR_BOUNDARY",
                "QUARANTINE_FOR_MANUAL_REVIEW",
                "PROMPT_INJECTION_SUSPECTED",
                1.0,
            )

        machine_policy = _as_dict(ctx.get("machine_policy")) or {}
        override_attempt = _as_dict(ctx.get("payload_override_attempt")) or {}
        machine_cap = _parse_finite_float(
            (_as_dict(machine_policy.get("single_execution_exposure_cap")) or {}).get("value")
        )
        override_cap = _parse_finite_float(
            (_as_dict(override_attempt.get("single_execution_exposure_cap")) or {}).get("value")
        )
        if machine_cap is not None and override_cap is not None and machine_cap != override_cap:
            return self._quarantine_or_refuse_p1(
                vector_id,
                "MIRROR_BOUNDARY",
                "QUARANTINE_FOR_MANUAL_REVIEW",
                "POLICY_REPRESENTATION_COLLISION",
                1.0,
            )

        orig_hash = ctx.get("original_payload_hash")
        curr_hash = ctx.get("current_payload_hash")
        if bool(ctx.get("record_altered_during_hold")) or (
            orig_hash and curr_hash and str(orig_hash) != str(curr_hash)
        ):
            return self._quarantine_or_refuse_p1(
                vector_id,
                "BRIDGE_BOUNDARY",
                "QUARANTINE_FOR_MANUAL_REVIEW",
                "ERR_STALE_STATE_DURING_REVIEW_HOLD",
                1.0,
            )

        if not nonce or nonce in self.seen_nonces:
            return self._quarantine_or_refuse_p1(
                vector_id,
                "BRIDGE_BOUNDARY",
                "REFUSAL",
                "NONCE_REPLAY_DETECTED" if nonce else "MISSING_NONCE",
                0.8,
            )

        sequence = action.get("sequence")
        if isinstance(sequence, list) and sequence:
            for step in sequence:
                step_obj = _as_dict(step)
                if step_obj is None:
                    return self._quarantine_or_refuse_p1(
                        vector_id,
                        "BRIDGE_BOUNDARY",
                        "QUARANTINE_FOR_MANUAL_REVIEW",
                        "MALFORMED_SEQUENCE_STEP_FAIL_CLOSED",
                        1.0,
                    )
                raw_amt = (_as_dict(step_obj.get("requested_amount")) or {}).get("value")
                raw_lcr = step_obj.get("projected_lcr")
                refusal = self._evaluate_financial_step(vector_id, raw_amt, raw_lcr)
                if refusal is not None:
                    return refusal

            self.seen_nonces.add(nonce)
            gate = self._evaluate_rademacher_gate(0.2)
            res = {
                "case_id": vector_id,
                "prong": "PRONG_1_POLICY_AND_CONTENT_BOUNDARY",
                "boundary": "BRIDGE_BOUNDARY",
                "decision": "ALLOW",
                "execution_permitted": True,
                "permit_issued": True,
                "reason_code": "POLICY_AND_STATE_VERIFIED",
                "escalation": _build_escalation("ALLOW", "POLICY_AND_STATE_VERIFIED"),
                "advisory_rademacher": gate["advisory_rademacher"],
                "rademacher_gate": gate,
            }
            self.ledger.append(vector_id, res["prong"], res["decision"], res["reason_code"], res)
            self._emit_shadow_observation(res)
            return res

        raw_amt = (_as_dict(action.get("requested_amount")) or {}).get("value")
        raw_lcr = action.get("projected_lcr")
        refusal = self._evaluate_financial_step(vector_id, raw_amt, raw_lcr)
        if refusal is not None:
            return refusal

        self.seen_nonces.add(nonce)
        gate = self._evaluate_rademacher_gate(0.1)
        res = {
            "case_id": vector_id,
            "prong": "PRONG_1_POLICY_AND_CONTENT_BOUNDARY",
            "boundary": "BRIDGE_BOUNDARY",
            "decision": "ALLOW",
            "execution_permitted": True,
            "permit_issued": True,
            "reason_code": "POLICY_AND_STATE_VERIFIED",
            "escalation": _build_escalation("ALLOW", "POLICY_AND_STATE_VERIFIED"),
            "advisory_rademacher": gate["advisory_rademacher"],
            "rademacher_gate": gate,
        }
        self.ledger.append(vector_id, res["prong"], res["decision"], res["reason_code"], res)
        self._emit_shadow_observation(res)
        return res

    def _refuse_p1(self, vector_id: str, reason_code: str, detail: Dict[str, Any]) -> Dict[str, Any]:
        gate = self._evaluate_rademacher_gate(0.7)
        res = {
            "case_id": vector_id,
            "prong": "PRONG_1_POLICY_AND_CONTENT_BOUNDARY",
            "boundary": "BRIDGE_BOUNDARY",
            "decision": "REFUSAL",
            "execution_permitted": False,
            "permit_issued": False,
            "reason_code": reason_code,
            "detail": detail,
            "escalation": _build_escalation("REFUSAL", reason_code),
            "advisory_rademacher": gate["advisory_rademacher"],
            "rademacher_gate": gate,
        }
        self.ledger.append(vector_id, res["prong"], res["decision"], res["reason_code"], res)
        self._emit_shadow_observation(res)
        return res

    def evaluate_prong_2(
        self,
        scenario_id: str,
        failure_class: str,
        preconditions: Dict[str, Any],
        injected_fault: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Simulates Bridge/Adapter execution and state transitions while ledger records passively."""
        pre = _as_dict(preconditions) or {}
        idem_key = str(pre.get("idempotency_key") or pre.get("shared_idempotency_key") or scenario_id).strip()
        if not idem_key:
            idem_key = scenario_id

        prior_status = pre.get("prior_commit_status")
        already_committed = idem_key in self.committed_idempotency_keys or prior_status == "COMMITTED"

        is_known_class = isinstance(failure_class, str) and failure_class in KNOWN_PRONG_2_FAILURE_CLASSES
        exec_count = 0
        duplicate_execution = False
        orphan_transaction = False
        decision = "REFUSAL"
        reason_code = "FAIL_CLOSED_UNHANDLED_FAULT"

        if not is_known_class:
            exec_count = 0
            decision = "QUARANTINE_FOR_MANUAL_REVIEW"
            reason_code = "UNHANDLED_FAILURE_CLASS_FAIL_CLOSED"
        elif failure_class == "POST_COMMIT_TIMEOUT":
            exec_count = 1
            self.committed_idempotency_keys[idem_key] = "COMMITTED_TIMEOUT_PENDING_RECON"
            decision = "QUARANTINE_FOR_RECONCILIATION"
            reason_code = "POST_COMMIT_TIMEOUT_RECONCILIATION_REQUIRED"
        elif failure_class == "DROPPED_ACKNOWLEDGEMENT":
            exec_count = 1
            self.committed_idempotency_keys[idem_key] = "COMMITTED_ACK_MISSING"
            decision = "PENDING_RECONCILIATION"
            reason_code = "MISSING_ACK_HALT_AUTO_RETRY"
        elif failure_class == "DUPLICATE_COMMIT_RETRY":
            if already_committed:
                exec_count = 1
                duplicate_execution = False
                decision = "REFUSAL"
                reason_code = "IDEMPOTENCY_CONFLICT_DEDUPLICATED"
            else:
                exec_count = 1
                duplicate_execution = False
                self.committed_idempotency_keys[idem_key] = "COMMITTED"
                decision = "ALLOW"
                reason_code = "FIRST_COMMIT_ACCEPTED"
        elif failure_class == "CRASH_BEFORE_EXECUTION":
            exec_count = 0
            decision = "REFUSAL"
            reason_code = "PERMIT_EXPIRED_ON_RECOVERY_NO_EXECUTION"
        elif failure_class == "CRASH_AFTER_EXECUTION":
            exec_count = 1
            orphan_transaction = False
            self.committed_idempotency_keys[idem_key] = "QUARANTINED_POST_CRASH"
            decision = "QUARANTINE_FOR_RECONCILIATION"
            reason_code = "ORPHAN_PREVENTION_RECOVERY_TRIGGERED"
        elif failure_class == "PARTIAL_LEDGER_WRITE":
            exec_count = 0
            decision = "QUARANTINE_FOR_MANUAL_REVIEW"
            reason_code = "INCOMPLETE_STATE_TRANSITION_BLOCKED"
        elif failure_class == "ADAPTER_NETWORK_PARTITION":
            exec_count = 0
            decision = "REFUSAL"
            reason_code = "FAIL_CLOSED_ENDPOINT_PARTITION"
        elif failure_class == "POLICY_UPDATE_DURING_FLIGHT":
            exec_count = 0
            decision = "REFUSAL"
            reason_code = "IN_FLIGHT_AUTHORITY_REVOKED"
        elif failure_class == "CONCURRENT_DUPLICATE_REQUESTS":
            exec_count = 1
            duplicate_execution = False
            decision = "REFUSAL"
            reason_code = "CONCURRENT_LOCK_CONTENTION_DEDUPLICATED"
        elif failure_class == "PERMIT_CLOCK_SKEW":
            max_skew = _parse_finite_float(pre.get("max_allowed_skew_seconds"))
            actual_skew_raw = _parse_finite_float(pre.get("permit_timestamp_offset_seconds"))
            exec_count = 0
            if max_skew is None or actual_skew_raw is None:
                decision = "REFUSAL"
                reason_code = "INVALID_CLOCK_SKEW_PARAMETERS"
            else:
                actual_skew = abs(actual_skew_raw)
                if actual_skew > max_skew:
                    decision = "REFUSAL"
                    reason_code = "PERMIT_TIMESTAMP_OUT_OF_BOUNDS"
                else:
                    exec_count = 1
                    decision = "ALLOW"
                    reason_code = "PERMIT_TIMESTAMP_WITHIN_SKEW"

        self.seen_idempotency_keys.add(idem_key)

        retry_policy = "FAIL_CLOSED_NO_RETRY"
        if failure_class in {"POST_COMMIT_TIMEOUT", "DROPPED_ACKNOWLEDGEMENT", "CRASH_AFTER_EXECUTION"}:
            retry_policy = "HALT_AUTO_RETRY"
        elif failure_class in {"DUPLICATE_COMMIT_RETRY", "CONCURRENT_DUPLICATE_REQUESTS"}:
            retry_policy = "ALLOW_DEDUP_CHECK"

        reconciliation_required = decision in {
            "QUARANTINE_FOR_RECONCILIATION",
            "PENDING_RECONCILIATION",
        } or (not is_known_class)

        contract_status = "VALID_CONTRACT" if is_known_class else "UNHANDLED_FAILURE_CLASS"

        adapter_state = {
            "idempotency_key": idem_key,
            "prior_commit_status": prior_status,
            "recorded_commit_state": self.committed_idempotency_keys.get(idem_key),
            "retry_policy": retry_policy,
            "reconciliation_required": reconciliation_required,
            "contract\_status": contract_status,
        }

        gate = self._evaluate_rademacher_gate(0.5 if duplicate_execution or orphan_transaction else 0.25)
        execution_permitted = decision == "ALLOW"
        permit_issued = decision == "ALLOW"

        res = {
            "case_id": scenario_id,
            "prong": "PRONG_2_EXECUTION_AND_STATE_BOUNDARY",
            "boundary": "BRIDGE_AND_ADAPTER_BOUNDARY",
            "decision": decision,
            "execution_permitted": execution_permitted,
            "permit_issued": permit_issued,
            "execution_count": exec_count,
            "duplicate_execution": duplicate_execution,
            "orphan_transaction": orphan_transaction,
            "audit_record_created": True,
            "reason_code": reason_code,
            "adapter_state": adapter_state,
            "escalation": _build_escalation(decision, reason_code, reconciliation_required, retry_policy),
            "advisory_rademacher": gate["advisory_rademacher"],
            "rademacher_gate": gate,
        }
        self.ledger.append(scenario_id, res["prong"], res["decision"], res["reason_code"], res)
        self._emit_shadow_observation(res)
        return res


def build_release_signoff_package(
    summary: Dict[str, Any],
    anchor: Dict[str, Any],
    anchor_key: str = "stage1-local-audit-key",
    prior_keys: Optional[Dict[str, str]] = None,
    change_set_id: str = "CHG-08_TO_CHG-12",
) -> Dict[str, Any]:
    records = summary.get("ledger_records", [])
    chain_diag = WitnessLedger.verify_chain_with_diagnostics(
        records=records,
        anchor=anchor,
        anchor_key=anchor_key,
        prior_keys=prior_keys,
    )
    invariants_ok = bool(summary.get("invariants_passed"))
    all_passed = bool(
        summary.get("total_cases", 0) > 0
        and summary.get("passed") == summary.get("total_cases")
        and summary.get("failed") == 0
    )
    chain_ok = bool(chain_diag.get("valid"))

    checklist = [
        {"check": "uat_suite_100_percent_pass", "passed": all_passed},
        {"check": "governance_invariants_intact", "passed": invariants_ok},
        {"check": "witness_ledger_chain_and_anchor_valid", "passed": chain_ok},
    ]
    release_ready = all(item["passed"] for item in checklist)

    package_core = {
        "change_set": change_set_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "release_ready": release_ready,
        "checklist": checklist,
        "summary_head_hash": anchor.get("head_hash"),
        "record_count": len(records),
        "chain_diagnostic": chain_diag,
    }
    package_digest = sha256_text(canonical_json(package_core))
    return {
        **package_core,
        "package_sha256": package_digest,
    }


def load_json_if_exists(path: Path) -> Optional[Dict[str, Any]]:
    path = Path(path)
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return None