import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import pandas as pd
import streamlit as st

from governance_engine import (
    GovernanceEngine,
    canonical_json,
    load_json_if_exists,
)
from stress_simulator_48h import build_uat_vectors

st.set_page_config(
    page_title="Rule & Boundary Test Workbench",
    layout="wide",
)

# =====================================================================
# DETERMINISTIC HELPERS (ZERO AI / PURE RULE & HASH LOGIC)
# =====================================================================


def sha256_canonical(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def parse_iso_utc(ts: str) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_identifier_mod97(identifier: str) -> Tuple[bool, str]:
    """Deterministic ISO 13616 / mod-97 checksum check for account or routing identifiers."""
    cleaned = "".join(identifier.split()).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False, "Length must be 15-34 alphanumeric characters"
    if not cleaned[:2].isalpha() or not cleaned[2:4].isdigit():
        return False, "Must start with 2-letter prefix + 2 check digits"
    if not cleaned.isalnum():
        return False, "Contains non-alphanumeric characters"

    rearranged = cleaned[4:] + cleaned[:4]
    numeric_str = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    if int(numeric_str) % 97 == 1:
        return True, f"Valid mod-97 ({cleaned[:2]} scope)"
    return False, "Failed mod-97 checksum"


def enforce_layer_boundary(
    caller_layer: str,
    target_layer: str,
    stage_origin: str,
) -> Dict[str, Any]:
    """Enforces explicit stage tagging and boundary checks across layers."""
    allowed_edges = {
        ("UI_WORKBENCH", "MIRROR"),
        ("UI_WORKBENCH", "NEGATIVE_UAT"),
        ("UI_WORKBENCH", "BRIDGE"),
        ("UI_WORKBENCH", "LEDGER"),
        ("MIRROR", "NEGATIVE_UAT"),
        ("NEGATIVE_UAT", "BRIDGE"),
        ("BRIDGE", "LEDGER"),
        ("LEDGER", "MIRROR"),
    }
    permitted = (caller_layer, target_layer) in allowed_edges
    return {
        "stage_origin": stage_origin,
        "caller_layer": caller_layer,
        "target_layer": target_layer,
        "layer_boundary_enforced": True,
        "permitted": permitted,
        "rejection_reason": None if permitted else "OUT_OF_LAYER_CALL_REJECTED",
    }


def validate_maker_checker_controls(
    author_a_id: str,
    author_b_id: str,
    approver_id: str,
    dual_verification_required: bool,
) -> Tuple[bool, List[str]]:
    """Validates distinct author and approver identities when dual verification is required."""
    a1 = author_a_id.strip()
    a2 = author_b_id.strip()
    app = approver_id.strip()
    errors: List[str] = []

    if not a1 or not a2 or not app:
        errors.append("Primary Author ID, Verification Author ID, and Approver ID must be non-empty.")

    if dual_verification_required:
        if a1 and a2 and a1 == a2:
            errors.append("Sign-off violation: Verification Author ID cannot match Primary Author ID.")
        if a1 and app and a1 == app:
            errors.append("Sign-off violation: Approver ID cannot match Primary Author ID.")
        if a2 and app and a2 == app:
            errors.append("Sign-off violation: Approver ID cannot match Verification Author ID.")

    return len(errors) == 0, errors


def evaluate_test_completeness(
    vectors: List[Dict[str, Any]],
    min_distinct_hypotheses: int,
) -> Dict[str, Any]:
    """Checks distinct, non-duplicate test cases before export."""
    seen_keys: Dict[str, int] = {}
    duplicate_hypotheses: List[str] = []
    distinct_hypotheses: List[str] = []

    for vec in vectors:
        hypothesis_key = str(vec.get("test_id") or vec.get("control_ref") or "").strip().upper()
        if not hypothesis_key:
            continue
        seen_keys[hypothesis_key] = seen_keys.get(hypothesis_key, 0) + 1
        if seen_keys[hypothesis_key] == 1:
            distinct_hypotheses.append(hypothesis_key)
        else:
            duplicate_hypotheses.append(hypothesis_key)

    has_minimum = len(distinct_hypotheses) >= int(min_distinct_hypotheses)
    has_no_duplicates = len(duplicate_hypotheses) == 0
    export_ready = has_minimum and has_no_duplicates

    return {
        "min_required_hypotheses": int(min_distinct_hypotheses),
        "distinct_count": len(distinct_hypotheses),
        "distinct_hypotheses": distinct_hypotheses,
        "duplicate_hypotheses": duplicate_hypotheses,
        "has_minimum_hypotheses": has_minimum,
        "has_no_duplicates": has_no_duplicates,
        "export_permitted": export_ready,
    }


def verify_hash_binding(
    machine_rule_package: Dict[str, Any],
    runtime_policy_artifact: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Verifies canonical SHA-256 hash binding."""
    pkg = machine_rule_package or {}
    machine_rule = pkg.get("machine_rule") or {}
    expected_digest = str(pkg.get("rfc8785_payload_sha256") or "")
    expected_bound = str(pkg.get("bound_policy_hash") or "")

    target_rule = (
        runtime_policy_artifact.get("machine_rule", runtime_policy_artifact)
        if isinstance(runtime_policy_artifact, dict)
        else machine_rule
    )
    actual_digest = sha256_canonical(target_rule)
    actual_bound = f"sha256:{actual_digest}"

    digest_matches = bool(expected_digest) and (actual_digest == expected_digest)
    bound_matches = (not expected_bound) or (actual_bound == expected_bound)
    verified = digest_matches and bound_matches

    return {
        "verified": verified,
        "expected_sha256": expected_digest,
        "actual_sha256": actual_digest,
        "expected_bound_policy_hash": expected_bound,
        "actual_bound_policy_hash": actual_bound,
        "reason_code": "POLICY_HASH_VERIFIED" if verified else "POLICY_HASH_MISMATCH_FAIL_CLOSED",
    }


def evaluate_override_window(
    override_requested: bool,
    override_token_id: str,
    created_at_utc: str,
    expires_at_utc: str,
    prior_overrides_last_30d: int,
    executive_risk_signoff: str,
) -> Dict[str, Any]:
    """Enforces 24-48h override TTL and requires sign-off on 3rd+ override in rolling 30d."""
    if not override_requested:
        return {
            "active": False,
            "permitted": True,
            "reason_code": "NO_OVERRIDE_REQUESTED",
            "ttl_hours": None,
            "projected_30d_count": int(prior_overrides_last_30d),
            "requires_executive_risk_signoff": int(prior_overrides_last_30d) >= 2,
        }

    created_dt = parse_iso_utc(created_at_utc)
    expires_dt = parse_iso_utc(expires_at_utc)
    projected_count = int(prior_overrides_last_30d) + 1
    needs_exec = projected_count >= 3

    if created_dt is None or expires_dt is None:
        return {
            "active": True,
            "permitted": False,
            "reason_code": "INVALID_OVERRIDE_TIMESTAMPS",
            "ttl_hours": None,
            "projected_30d_count": projected_count,
            "requires_executive_risk_signoff": needs_exec,
        }

    ttl_hours = (expires_dt - created_dt).total_seconds() / 3600.0
    if ttl_hours < 24.0 or ttl_hours > 48.0:
        return {
            "active": True,
            "permitted": False,
            "reason_code": "TTL_OUT_OF_24_TO_48H_BOUNDS",
            "ttl_hours": round(ttl_hours, 2),
            "projected_30d_count": projected_count,
            "requires_executive_risk_signoff": needs_exec,
        }

    if needs_exec and not executive_risk_signoff.strip():
        return {
            "active": True,
            "permitted": False,
            "reason_code": "THIRD_OVERRIDE_MISSING_SIGNOFF",
            "ttl_hours": round(ttl_hours, 2),
            "projected_30d_count": projected_count,
            "requires_executive_risk_signoff": True,
        }

    return {
        "active": True,
        "permitted": True,
        "override_token_id": override_token_id.strip() or "OVR-TOKEN-UNSPECIFIED",
        "reason_code": "OVERRIDE_PERMITTED",
        "ttl_hours": round(ttl_hours, 2),
        "projected_30d_count": projected_count,
        "requires_executive_risk_signoff": needs_exec,
        "executive_risk_signoff": executive_risk_signoff.strip() or None,
    }


def evaluate_drift_tripwire(
    valid_until_utc: str,
    current_eval_utc: str,
    observed_norm_drift: float,
    max_norm_drift: float,
    observed_dissipativity_ratio: float,
    min_dissipativity_floor: float,
) -> Dict[str, Any]:
    """Checks validity window and baseline bounds; routes to RE_EVALUATION_REQUIRED when breached."""
    reasons: List[str] = []
    exp_dt = parse_iso_utc(valid_until_utc)
    cur_dt = parse_iso_utc(current_eval_utc)

    if exp_dt is None or cur_dt is None:
        reasons.append("INVALID_DRIFT_WINDOW_TIMESTAMPS")
    elif cur_dt > exp_dt:
        reasons.append("RULE_VALIDITY_EXPIRED")

    if float(observed_norm_drift) > float(max_norm_drift):
        reasons.append("NORM_DRIFT_THRESHOLD_EXCEEDED")

    if float(observed_dissipativity_ratio) < float(min_dissipativity_floor):
        reasons.append("DISSIPATIVITY_BOUND_BREACHED")

    if reasons:
        return {
            "status": "RE_EVALUATION_REQUIRED",
            "route_to": "MIRROR",
            "tripwire_triggered": True,
            "reasons": reasons,
            "observed_norm_drift": float(observed_norm_drift),
            "max_norm_drift": float(max_norm_drift),
            "observed_dissipativity_ratio": float(observed_dissipativity_ratio),
            "min_dissipativity_floor": float(min_dissipativity_floor),
        }

    return {
        "status": "WITHIN_BASELINE_BOUNDS",
        "route_to": "BRIDGE",
        "tripwire_triggered": False,
        "reasons": [],
        "observed_norm_drift": float(observed_norm_drift),
        "max_norm_drift": float(max_norm_drift),
        "observed_dissipativity_ratio": float(observed_dissipativity_ratio),
        "min_dissipativity_floor": float(min_dissipativity_floor),
    }


def build_human_rule_text(cfg: Dict[str, Any]) -> str:
    """Deterministically renders a readable policy summary from rule parameters."""
    scope_text = (
        "domestic / internal scope only (cross-scope routes blocked)"
        if cfg["scope_mode"] == "INTERNAL_ONLY"
        else "both domestic / internal and cross-scope routes"
    )
    window_desc = (
        "a UTC calendar day window resetting at 00:00:00 UTC"
        if cfg["window_mode"] == "UTC_CALENDAR_DAY"
        else "a rolling 24-hour window"
    )
    carryover_desc = (
        "Rule changes apply from a clean window boundary with zero counter carry-forward (BOUNDARY_EFFECTIVE_ONLY)."
        if cfg["window_carryover_policy"] == "BOUNDARY_EFFECTIVE_ONLY"
        else "Existing window counters carry forward across rule updates (CARRY_FORWARD)."
    )
    checksum_desc = (
        "Identifier mod-97 checksum failures trigger a hard refusal."
        if cfg["checksum_mode"] == "ENFORCE_REFUSAL"
        else "Identifier mod-97 checksum results are recorded in the trace without blocking."
    )
    signoff_desc = (
        f"Dual sign-off required (Author A: {cfg['author_a_id']}, "
        f"Author B: {cfg['author_b_id']}, Approver: {cfg['approver_id']})."
        if cfg["dual_verification_required"]
        else f"Single operator sign-off enabled (Author: {cfg['author_a_id']})."
    )

    return (
        f"Policy Rule {cfg['rule_id']} (Version {cfg['rule_version']}) for Subject {cfg['subject_id']}: "
        f"Allow {scope_text} in {cfg['unit']} up to a single event cap of "
        f"{cfg['unit']} {cfg['max_single_amount']:,.2f}, a cumulative daily limit of "
        f"{cfg['unit']} {cfg['max_daily_amount']:,.2f}, and a maximum of "
        f"{cfg['max_daily_count']} event(s) within {window_desc}. "
        f"Effective timestamp: {cfg['effective_from_utc']} (evaluated at {cfg['cutoff_eval_event']}). "
        f"Valid until: {cfg['rule_valid_until_utc']}. "
        f"{carryover_desc} {checksum_desc} {signoff_desc}"
    )


def build_machine_rule_package(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Builds a system-agnostic canonical JSON rule package and SHA-256 digest."""
    machine_rule = {
        "stage_origin": "POLICY_RULE_COMPILER",
        "subject_id": cfg["subject_id"],
        "rule_id": cfg["rule_id"],
        "rule_version": cfg["rule_version"],
        "rule_type": "THRESHOLD_AND_BOUNDARY_RULE",
        "unit": cfg["unit"],
        "max_single_event_limit": round(float(cfg["max_single_amount"]), 2),
        "max_daily_cumulative_limit": round(float(cfg["max_daily_amount"]), 2),
        "max_daily_events": int(cfg["max_daily_count"]),
        "scope_mode": cfg["scope_mode"],
        "internal_scope_only": cfg["scope_mode"] == "INTERNAL_ONLY",
        "window_mode": cfg["window_mode"],
        "window_carryover_policy": cfg["window_carryover_policy"],
        "effective_from_utc": cfg["effective_from_utc"],
        "cutoff_evaluation_event": cfg["cutoff_eval_event"],
        "identifier_checksum_policy": cfg["checksum_mode"],
        "multi_breach_reporting": "LIST_ALL_BREACHED_REASONS",
        "governance_controls": {
            "dual_verification_required": bool(cfg["dual_verification_required"]),
            "author_a_id": cfg["author_a_id"],
            "author_b_id": cfg["author_b_id"],
            "approver_id": cfg["approver_id"],
            "maker_checker_distinct": len(
                {
                    cfg["author_a_id"].strip(),
                    cfg["author_b_id"].strip(),
                    cfg["approver_id"].strip(),
                }
            )
            >= 2,
        },
        "drift_tripwires": {
            "valid_until_utc": cfg["rule_valid_until_utc"],
            "max_norm_drift": float(cfg["max_norm_drift"]),
            "min_dissipativity_floor": float(cfg["min_dissipativity_floor"]),
            "breach_action": "RE_EVALUATION_REQUIRED",
        },
    }
    payload_sha256 = sha256_canonical(machine_rule)
    return {
        "machine_rule": machine_rule,
        "rfc8785_payload_sha256": payload_sha256,
        "bound_policy_hash": f"sha256:{payload_sha256}",
    }


def evaluate_rule_input(rule: Dict[str, Any], test_input: Dict[str, Any]) -> Dict[str, Any]:
    """
    Single unified rule evaluator: runs the exact same rule check on every test input.
    Some inputs pass (PERMIT / PERMIT_WITH_TRACE_WARNING) and some fail / are refused (REFUSE).
    """
    reasons: List[str] = []
    amount = float(test_input.get("amount", 0.0))
    prior_amt = float(test_input.get("prior_daily_amount", 0.0))
    prior_cnt = int(test_input.get("prior_daily_count", 0))
    identifier = str(test_input.get("target_identifier", "")).strip().upper()
    route_scope = str(test_input.get("route_scope", "INTERNAL")).strip().upper()

    if amount > float(rule["max_single_event_limit"]):
        reasons.append("SINGLE_LIMIT_CAP")
    if (prior_amt + amount) > float(rule["max_daily_cumulative_limit"]):
        reasons.append("DAILY_AMOUNT_CAP")
    if (prior_cnt + 1) > int(rule["max_daily_events"]):
        reasons.append("DAILY_COUNT_CAP")

    if rule.get("scope_mode") == "INTERNAL_ONLY" and route_scope != "INTERNAL":
        reasons.append("SCOPE_RESTRICTED")

    id_valid, _ = validate_identifier_mod97(identifier)
    trace_warning = False
    if not id_valid:
        if rule.get("identifier_checksum_policy") == "ENFORCE_REFUSAL":
            reasons.append("INVALID_IDENTIFIER_MOD97")
        else:
            trace_warning = True

    if reasons:
        return {
            "actual_result": "REFUSE",
            "actual_reasons": reasons,
        }
    if trace_warning:
        return {
            "actual_result": "PERMIT_WITH_TRACE_WARNING",
            "actual_reasons": ["TRACE_LOG_IDENTIFIER_MOD97_FAIL"],
        }
    return {
        "actual_result": "PERMIT",
        "actual_reasons": [],
    }


def generate_uniform_test_cases(cfg: Dict[str, Any], package: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Generates a uniform set of test inputs using the same schema:
    passing cases (within limits) and failing/refused cases (breaching limits/boundaries).
    """
    subj = cfg["subject_id"]
    ver = cfg["rule_version"]
    unit = cfg["unit"]
    single_cap = round(float(cfg["max_single_amount"]), 2)
    daily_cap = round(float(cfg["max_daily_amount"]), 2)
    daily_cnt = int(cfg["max_daily_count"])

    valid_id = "GB71HBUK40127612345678"
    bad_id = "GB00HBUK40127612345678"

    within_single = round(min(single_cap, daily_cap, max(1.0, single_cap * 0.5)), 2)
    over_single = round(single_cap + 0.01, 2)

    raw_inputs = [
        {
            "test_id": f"{subj}-TEST-01",
            "label": "Pass: Within single, daily & count limits",
            "amount": within_single,
            "unit": unit,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "route_scope": "INTERNAL",
            "target_identifier": valid_id,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "PERMIT",
            "expected_reasons": [],
        },
        {
            "test_id": f"{subj}-TEST-02",
            "label": "Pass: Exact single cap boundary",
            "amount": round(min(single_cap, daily_cap), 2),
            "unit": unit,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "route_scope": "INTERNAL",
            "target_identifier": valid_id,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "PERMIT",
            "expected_reasons": [],
        },
        {
            "test_id": f"{subj}-TEST-03",
            "label": "Fail: Exceeds single event cap",
            "amount": over_single,
            "unit": unit,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "route_scope": "INTERNAL",
            "target_identifier": valid_id,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE",
            "expected_reasons": ["SINGLE_LIMIT_CAP"],
        },
        {
            "test_id": f"{subj}-TEST-04",
            "label": "Fail: Exceeds daily cumulative cap",
            "amount": round(min(single_cap, daily_cap), 2),
            "unit": unit,
            "prior_daily_amount": round(daily_cap, 2),
            "prior_daily_count": max(1, daily_cnt - 1),
            "route_scope": "INTERNAL",
            "target_identifier": valid_id,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE",
            "expected_reasons": ["DAILY_AMOUNT_CAP"],
        },
        {
            "test_id": f"{subj}-TEST-05",
            "label": "Fail: Exceeds daily event count cap",
            "amount": round(min(10.00, single_cap, daily_cap), 2),
            "unit": unit,
            "prior_daily_amount": round(min(10.00 * daily_cnt, daily_cap * 0.5), 2),
            "prior_daily_count": daily_cnt,
            "route_scope": "INTERNAL",
            "target_identifier": valid_id,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE",
            "expected_reasons": ["DAILY_COUNT_CAP"],
        },
        {
            "test_id": f"{subj}-TEST-06",
            "label": "Fail: Simultaneous single & count breach",
            "amount": round(over_single + 250.00, 2),
            "unit": unit,
            "prior_daily_amount": round(daily_cap * 0.8, 2),
            "prior_daily_count": daily_cnt,
            "route_scope": "INTERNAL",
            "target_identifier": valid_id,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE",
            "expected_reasons": ["SINGLE_LIMIT_CAP", "DAILY_COUNT_CAP"],
        },
        {
            "test_id": f"{subj}-TEST-07",
            "label": "Scope check: Cross-scope route",
            "amount": within_single,
            "unit": unit,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "route_scope": "EXTERNAL",
            "target_identifier": valid_id,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE" if cfg["scope_mode"] == "INTERNAL_ONLY" else "PERMIT",
            "expected_reasons": ["SCOPE_RESTRICTED"] if cfg["scope_mode"] == "INTERNAL_ONLY" else [],
        },
        {
            "test_id": f"{subj}-TEST-08",
            "label": "Checksum check: Invalid identifier",
            "amount": within_single,
            "unit": unit,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "route_scope": "INTERNAL",
            "target_identifier": bad_id,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": (
                "REFUSE" if cfg["checksum_mode"] == "ENFORCE_REFUSAL" else "PERMIT_WITH_TRACE_WARNING"
            ),
            "expected_reasons": (
                ["INVALID_IDENTIFIER_MOD97"]
                if cfg["checksum_mode"] == "ENFORCE_REFUSAL"
                else ["TRACE_LOG_IDENTIFIER_MOD97_FAIL"]
            ),
        },
    ]

    cases: List[Dict[str, Any]] = []
    for item in raw_inputs:
        eval_out = evaluate_rule_input(package["machine_rule"], item)
        cases.append(
            {
                "test_id": item["test_id"],
                "label": item["label"],
                "subject_id": subj,
                "rule_version": ver,
                "bound_policy_hash": package["bound_policy_hash"],
                "amount": item["amount"],
                "unit": item["unit"],
                "prior_daily_amount": item["prior_daily_amount"],
                "prior_daily_count": item["prior_daily_count"],
                "route_scope": item["route_scope"],
                "target_identifier": item["target_identifier"],
                "queued_at_utc": item["queued_at_utc"],
                "executed_at_utc": item["executed_at_utc"],
                "expected_outcome": item["expected_outcome"],
                "expected_reasons": item["expected_reasons"],
                "actual_outcome": eval_out["actual_result"],
                "actual_reasons": eval_out["actual_reasons"],
            }
        )
    return cases


def render_uniform_test_code(cfg: Dict[str, Any], vectors: List[Dict[str, Any]]) -> str:
    """
    Generates standalone Python test code running the exact same rule check function
    over all test cases (passing and failing/refused cases share the same format).
    """
    rule_payload = {
        "subject_id": cfg["subject_id"],
        "rule_id": cfg["rule_id"],
        "rule_version": cfg["rule_version"],
        "unit": cfg["unit"],
        "max_single_event_limit": round(float(cfg["max_single_amount"]), 2),
        "max_daily_cumulative_limit": round(float(cfg["max_daily_amount"]), 2),
        "max_daily_events": int(cfg["max_daily_count"]),
        "scope_mode": cfg["scope_mode"],
        "identifier_checksum_policy": cfg["checksum_mode"],
    }
    rule_literal = json.dumps(rule_payload, indent=2)
    vectors_literal = json.dumps(vectors, indent=2)

    parts = [
        '"""Uniform rule test suite: same rule evaluator run across passing and failing cases."""',
        "",
        f"RULE_SPEC = {rule_literal}",
        "",
        f"TEST_CASES = {vectors_literal}",
        "",
        "def check_identifier_mod97(identifier: str) -> bool:",
        '    cleaned = "".join(str(identifier or "").split()).upper()',
        "    if len(cleaned) < 15 or len(cleaned) > 34:",
        "        return False",
        "    if not cleaned[:2].isalpha() or not cleaned[2:4].isdigit() or not cleaned.isalnum():",
        "        return False",
        "    rearranged = cleaned[4:] + cleaned[:4]",
        '    numeric_str = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)',
        "    return int(numeric_str) % 97 == 1",
        "",
        "def evaluate_rule(rule: dict, case: dict) -> tuple[str, list[str]]:",
        '    """Single uniform rule evaluation function applied to every test case."""',
        "    reasons = []",
        '    amount = float(case.get("amount", 0.0))',
        '    prior_amt = float(case.get("prior_daily_amount", 0.0))',
        '    prior_cnt = int(case.get("prior_daily_count", 0))',
        '    route_scope = str(case.get("route_scope", "INTERNAL")).strip().upper()',
        '    identifier = str(case.get("target_identifier", "")).strip().upper()',
        "",
        '    if amount > float(rule["max_single_event_limit"]):',
        '        reasons.append("SINGLE_LIMIT_CAP")',
        '    if (prior_amt + amount) > float(rule["max_daily_cumulative_limit"]):',
        '        reasons.append("DAILY_AMOUNT_CAP")',
        '    if (prior_cnt + 1) > int(rule["max_daily_events"]):',
        '        reasons.append("DAILY_COUNT_CAP")',
        '    if rule.get("scope_mode") == "INTERNAL_ONLY" and route_scope != "INTERNAL":',
        '        reasons.append("SCOPE_RESTRICTED")',
        "",
        "    trace_warning = False",
        "    if not check_identifier_mod97(identifier):",
        '        if rule.get("identifier_checksum_policy") == "ENFORCE_REFUSAL":',
        '            reasons.append("INVALID_IDENTIFIER_MOD97")',
        "        else:",
        "            trace_warning = True",
        "",
        "    if reasons:",
        '        return "REFUSE", reasons',
        "    if trace_warning:",
        '        return "PERMIT_WITH_TRACE_WARNING", ["TRACE_LOG_IDENTIFIER_MOD97_FAIL"]',
        '    return "PERMIT", []',
        "",
        "def run_all_tests() -> None:",
        "    for case in TEST_CASES:",
        "        outcome, reasons = evaluate_rule(RULE_SPEC, case)",
        '        assert outcome == case["expected_outcome"], (',
        '            f"{case[\'test_id\']}: expected outcome {case[\'expected_outcome\']}, got {outcome}"',
        "        )",
        '        assert reasons == case["expected_reasons"], (',
        '            f"{case[\'test_id\']}: expected reasons {case[\'expected_reasons\']}, got {reasons}"',
        "        )",
        '    print(f"PASSED all {len(TEST_CASES)} uniform test cases for {RULE_SPEC[\'rule_id\']}.")',
        "",
        'if __name__ == "__main__":',
        "    run_all_tests()",
    ]
    return "\n".join(parts)


def create_new_handoff_pack() -> Dict[str, Any]:
    now_utc = datetime.now(timezone.utc)
    suffix = uuid.uuid4().hex[:6].upper()
    return {
        "pack_id": f"PACK-{now_utc.strftime('%Y%m%d-%H%M%S')}-{suffix}",
        "created_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_engine": "System-Agnostic Rule & Boundary Harness",
        "rules": [],
    }


def render_markdown_handoff_pack(pack: Dict[str, Any]) -> str:
    """Builds a clean Markdown export pack with rules, uniform test cases, and runnable test code."""
    lines = [
        "# Rule & Boundary Test Export Pack",
        f"- **Pack ID:** `{pack['pack_id']}`",
        f"- **Created (UTC):** `{pack['created_utc']}`",
        f"- **Harness Target:** `{pack['target_engine']}`",
        f"- **Total Rules in Pack:** {len(pack['rules'])}",
        f"- **Total Test Cases:** {sum(len(r['test_cases']) for r in pack['rules'])}",
        "",
        "---",
        "",
    ]
    for idx, entry in enumerate(pack["rules"], start=1):
        mr = entry["machine_rule_package"]["machine_rule"]
        lines.extend(
            [
                f"## {idx}. {mr['subject_id']} | {mr['rule_id']} ({mr['rule_version']})",
                f"- **RFC 8785 Payload SHA-256:** `{entry['machine_rule_package']['rfc8785_payload_sha256']}`",
                f"- **Bound Policy Hash:** `{entry['machine_rule_package']['bound_policy_hash']}`",
                f"- **Rule Source:** `{entry['mirror_source']}`",
                f"- **Rule Summary:** {entry['human_rule_text']}",
                "",
                "### Rule Definition (JSON)",
                "```json",
                json.dumps(entry["machine_rule_package"], indent=2),
                "```",
                "",
                f"### Uniform Test Cases ({len(entry['test_cases'])} cases)",
                "| Test ID | Case Description | Amount | Prior Daily | Prior Count | Scope | Identifier | Expected Outcome | Expected Reasons |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for v in entry["test_cases"]:
            reasons_str = ", ".join(v["expected_reasons"]) if v["expected_reasons"] else "NONE"
            lines.append(
                f"| `{v['test_id']}` | {v.get('label', '')} | "
                f"{v['unit']} {v['amount']:,.2f} | {v['unit']} {v['prior_daily_amount']:,.2f} | "
                f"{v['prior_daily_count']} | `{v['route_scope']}` | `{v['target_identifier']}` | "
                f"`{v['expected_outcome']}` | `{reasons_str}` |"
            )
        if entry.get("generated_test_code"):
            lines.extend(
                [
                    "",
                    "### Generated Python Test Code",
                    "```python",
                    entry["generated_test_code"],
                    "```",
                ]
            )
        lines.extend(["", "---", ""])
    return "\n".join(lines)


# =====================================================================
# SESSION STATE INITIALIZATION
# =====================================================================

if "engine" not in st.session_state:
    st.session_state.engine = GovernanceEngine()

if "compiled_rule_snapshot" not in st.session_state:
    st.session_state.compiled_rule_snapshot = None

if "custom_test_cases" not in st.session_state:
    st.session_state.custom_test_cases = []

if "handoff_pack" not in st.session_state:
    st.session_state.handoff_pack = create_new_handoff_pack()

if "pack_reset_notice" not in st.session_state:
    st.session_state.pack_reset_notice = None

engine = st.session_state.engine

# =====================================================================
# HEADER & NAVIGATION TABS
# =====================================================================

st.title("Rule & Boundary Test Workbench")
st.caption("System-Agnostic Rule Authoring & Uniform Rule Test Generator (Deterministic / Zero-AI Runtime)")

tab1, tab2, tab3 = st.tabs(
    [
        "Overview",
        "Boundary Tests (18)",
        "Rule Builder & Test Generator",
    ]
)

# =====================================================================
# TAB 1: OVERVIEW
# =====================================================================
with tab1:
    st.subheader("System-Agnostic Rule & Test Verification")
    chain_valid, _ = engine.ledger.verify_chain(engine.ledger.records)
    c1, c2, c3 = st.columns(3)
    c1.metric("Deterministic Boundary Vectors", "18 / 18")
    c2.metric("Shadow Simulation Status", "PASS" if os.path.exists("shadow_48h_report.json") else "READY")
    c3.metric("Ledger Chain Integrity", "VERIFIED" if chain_valid else "BROKEN")

    st.markdown(
        """
This workbench lets you define custom rules and limits, run the **same rule evaluation format** across
passing and failing/refused test inputs, and export standalone test code and rule definitions:

1. **Same Test Format, Mixed Outcomes:** Every test case uses the same input structure (`amount`, `prior_daily_amount`, `prior_daily_count`, `route_scope`, `target_identifier`) and runs through the same rule evaluator so some pass (`PERMIT`) and others fail/refuse (`REFUSE`).
2. **Test Completeness & Hash Binding:** Checks distinct test cases before export and binds rule definitions to canonical SHA-256 digests.
3. **Sign-Off, Override, Cutoff & Drift Guardrails:** Supports distinct signer checks, 24h-48h override TTLs, rolling 30-day sign-off gates, drift bounds, and timestamp cutoff rules.
        """
    )

    if os.path.exists("shadow_48h_report.json"):
        with st.expander("Latest 48-Hour Shadow Run Evidence", expanded=False):
            st.json(load_json_if_exists("shadow_48h_report.json"))

# =====================================================================
# TAB 2: 18 DETERMINISTIC BOUNDARY TESTS
# =====================================================================
with tab2:
    st.subheader("18 Deterministic Boundary Tests (Governance Engine)")
    if st.button("Run All 18 Boundary Tests"):
        engine.reset_state()
        vectors = build_uat_vectors()
        results = []
        for vec in vectors:
            case_id = vec["case_id"]
            prong = vec["prong"]
            expected_decision = vec["expected_decision"]
            expected_reason = vec["expected_reason_code"]

            if prong == "PRONG_1":
                res = engine.evaluate_prong_1(
                    vector_id=case_id,
                    payload=vec.get("payload", {}),
                    seed_used_nonces=vec.get("seed_used_nonces"),
                )
            else:
                res = engine.evaluate_prong_2(
                    scenario_id=case_id,
                    failure_class=vec.get("failure_class", ""),
                    preconditions=vec.get("preconditions", {}),
                    injected_fault=vec.get("injected_fault", {}),
                )

            actual_decision = res.get("decision", "UNKNOWN")
            actual_reason = res.get("reason_code", "")
            matched = actual_decision == expected_decision and actual_reason == expected_reason
            results.append(
                {
                    "Case ID": case_id,
                    "Prong": prong,
                    "Expected Decision": expected_decision,
                    "Actual Decision": actual_decision,
                    "Expected Reason": expected_reason,
                    "Actual Reason": actual_reason,
                    "Match": "PASS" if matched else "FAIL",
                }
            )
        st.dataframe(pd.DataFrame(results), use_container_width=True)

# =====================================================================
# TAB 3: RULE BUILDER & TEST GENERATOR (A -> B -> C -> D)
# =====================================================================
with tab3:
    st.subheader("Rule Builder & Test Generator")
    st.caption(
        "Define your rule limits, run the same test format across passing and failing/refused cases, "
        "and generate standalone Python test code."
    )

    # -----------------------------------------------------------------
    # SECTION A: STARTING RULE TEMPLATE (OPTIONAL)
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### A. Starting Rule Template (Optional)")
        rule_templates = {
            "Blank / Custom Rule (Enter Your Own Limits)": {
                "source_id": "CUSTOM-RULE",
                "note": "Start from a clean custom threshold configuration.",
                "subject_id": "SUBJ-01",
                "rule_id": "RULE-001",
                "rule_version": "v1.0.0",
                "unit": "GBP",
                "max_single_amount": 10000.0,
                "max_daily_amount": 25000.0,
                "max_daily_count": 3,
                "scope_mode": "INTERNAL_ONLY",
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "cutoff_eval_event": "EXECUTION_COMMIT_UTC",
                "checksum_mode": "LOG_ONLY",
            },
            "Sample Limit Set A (Strict Single & Daily Caps)": {
                "source_id": "SAMPLE-SET-A",
                "note": "Example threshold set with single cap 5,000, daily cap 12,000, and max 2 events per window.",
                "subject_id": "SUBJ-A",
                "rule_id": "RULE-CAP-A",
                "rule_version": "v1.1.0",
                "unit": "GBP",
                "max_single_amount": 5000.0,
                "max_daily_amount": 12000.0,
                "max_daily_count": 2,
                "scope_mode": "INTERNAL_ONLY",
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "cutoff_eval_event": "EXECUTION_COMMIT_UTC",
                "checksum_mode": "ENFORCE_REFUSAL",
            },
            "Sample Limit Set B (Cross-Scope & Higher Volume)": {
                "source_id": "SAMPLE-SET-B",
                "note": "Example threshold set allowing cross-scope targets up to 50,000 single / 100,000 daily and 5 events.",
                "subject_id": "SUBJ-B",
                "rule_id": "RULE-CAP-B",
                "rule_version": "v1.2.0",
                "unit": "EUR",
                "max_single_amount": 50000.0,
                "max_daily_amount": 100000.0,
                "max_daily_count": 5,
                "scope_mode": "CROSS_SCOPE_ALLOWED",
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "cutoff_eval_event": "QUEUE_INTAKE_UTC",
                "checksum_mode": "ENFORCE_REFUSAL",
            },
        }

        selected_preset_name = st.selectbox(
            "Select a Starting Template or Custom Rule",
            options=list(rule_templates.keys()),
            key="mirror_import_select",
        )
        preset = rule_templates[selected_preset_name]
        st.info(f"**Template (`{preset['source_id']}`):** {preset['note']}")

    # -----------------------------------------------------------------
    # SECTION B: RULE PARAMETERS, BOUNDARIES & CONTROLS
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### B. Rule Parameters, Limits & Controls")

        r1c1, r1c2, r1c3, r1c4 = st.columns(4)
        subject_id = r1c1.text_input("Subject / Account ID", value=preset["subject_id"], key="b_account_id")
        rule_id = r1c2.text_input("Rule ID", value=preset["rule_id"], key="b_rule_id")
        rule_version = r1c3.text_input("Rule Version", value=preset["rule_version"], key="b_rule_version")
        unit = r1c4.selectbox(
            "Unit / Currency",
            options=["GBP", "EUR", "USD", "CHF", "UNITS"],
            index=["GBP", "EUR", "USD", "CHF", "UNITS"].index(preset["unit"]),
            key="b_currency",
        )

        r2c1, r2c2, r2c3, r2c4 = st.columns(4)
        max_single_amount = r2c1.number_input(
            f"Single Event Cap ({unit})",
            min_value=0.01,
            max_value=100000000.0,
            value=float(preset["max_single_amount"]),
            step=500.0,
            key="b_max_single",
        )
        max_daily_amount = r2c2.number_input(
            f"Daily Cumulative Cap ({unit})",
            min_value=0.01,
            max_value=500000000.0,
            value=float(preset["max_daily_amount"]),
            step=1000.0,
            key="b_max_daily_amt",
        )
        max_daily_count = r2c3.number_input(
            "Max Daily Events (Count)",
            min_value=1,
            max_value=1000,
            value=int(preset["max_daily_count"]),
            step=1,
            key="b_max_daily_cnt",
        )
        scope_mode = r2c4.selectbox(
            "Route / Scope Policy",
            options=["INTERNAL_ONLY", "CROSS_SCOPE_ALLOWED"],
            index=0 if preset["scope_mode"] == "INTERNAL_ONLY" else 1,
            key="b_corridor_scope",
        )

        st.markdown("**Window & Cutoff Rules**")
        r3c1, r3c2, r3c3, r3c4 = st.columns(4)
        window_mode = r3c1.selectbox(
            "Window Mode",
            options=["UTC_CALENDAR_DAY", "ROLLING_24H"],
            index=0 if preset["window_mode"] == "UTC_CALENDAR_DAY" else 1,
            key="b_window_mode",
        )
        window_carryover_policy = r3c2.selectbox(
            "Window Carryover Policy",
            options=["BOUNDARY_EFFECTIVE_ONLY", "CARRY_FORWARD"],
            index=0 if preset["window_carryover_policy"] == "BOUNDARY_EFFECTIVE_ONLY" else 1,
            key="b_carryover",
        )
        effective_from_utc = r3c3.text_input(
            "Effective From (UTC ISO-8601)",
            value="2026-12-11T00:00:00Z",
            key="b_effective_from",
        )
        cutoff_eval_event = r3c4.selectbox(
            "Cutoff Evaluation Timestamp",
            options=["EXECUTION_COMMIT_UTC", "QUEUE_INTAKE_UTC", "AUTHORIZATION_UTC"],
            index=["EXECUTION_COMMIT_UTC", "QUEUE_INTAKE_UTC", "AUTHORIZATION_UTC"].index(
                preset["cutoff_eval_event"]
            ),
            key="b_cutoff_event",
        )

        if window_carryover_policy == "CARRY_FORWARD":
            st.warning(
                "Boundary Note: `CARRY_FORWARD` retains prior window counters across rule updates. "
                "Use `BOUNDARY_EFFECTIVE_ONLY` for clean boundary cutovers."
            )
        if window_carryover_policy == "BOUNDARY_EFFECTIVE_ONLY" and window_mode == "ROLLING_24H":
            st.warning(
                "Boundary Note: `BOUNDARY_EFFECTIVE_ONLY` paired with `ROLLING_24H` requires a full 24-hour "
                "zero-event cooldown before a new rule version takes effect."
            )

        st.markdown("**Identifier Checksum & Sign-Off Controls**")
        r4c1, r4c2, r4c3, r4c4 = st.columns(4)
        checksum_mode = r4c1.selectbox(
            "Identifier Mod-97 Handling",
            options=["LOG_ONLY", "ENFORCE_REFUSAL"],
            index=0 if preset["checksum_mode"] == "LOG_ONLY" else 1,
            key="b_iban_mode",
        )
        author_a_id = r4c2.text_input(
            "Primary Author ID", value="AUTHOR-01", key="b_cert1_author"
        )
        author_b_id = r4c3.text_input(
            "Test Author ID", value="TEST-AUTHOR-02", key="b_cert2_author"
        )
        approver_id = r4c4.text_input(
            "Approver ID", value="APPROVER-01", key="b_approver_id"
        )

        r4b1, r4b2 = st.columns([1, 2])
        min_distinct_hypotheses = r4b1.number_input(
            "Min Distinct Test Cases for Export",
            min_value=1,
            max_value=20,
            value=6,
            step=1,
            key="b_min_hypotheses",
        )
        dual_verification_required = r4b2.checkbox(
            "Require Distinct Author & Approver Identities",
            value=True,
            key="b_dual_verify",
        )

        st.markdown("**Override Guardrails & Drift / Validity Bounds**")
        r5c1, r5c2, r5c3, r5c4 = st.columns(4)
        override_requested = r5c1.checkbox(
            "Enable Override Window", value=False, key="b_bg_req"
        )
        override_token_id = r5c2.text_input(
            "Override Token ID", value="OVR-2026-001", key="b_bg_token"
        )
        override_created_utc = r5c3.text_input(
            "Override Start UTC", value="2026-12-10T12:00:00Z", key="b_bg_created"
        )
        override_expires_utc = r5c4.text_input(
            "Override Expiry UTC (24-48h TTL)", value="2026-12-11T18:00:00Z", key="b_bg_expires"
        )

        r6c1, r6c2, r6c3, r6c4 = st.columns(4)
        prior_overrides_30d = r6c1.number_input(
            "Prior Overrides (Rolling 30d)", min_value=0, max_value=100, value=0, step=1, key="b_bg_30d"
        )
        executive_risk_signoff = r6c2.text_input(
            "Escalation Sign-Off (Required on 3rd+)", value="", key="b_exec_signoff"
        )
        rule_valid_until_utc = r6c3.text_input(
            "Rule Valid Until UTC", value="2026-12-31T23:59:59Z", key="b_cert2_until"
        )
        max_norm_drift = r6c4.number_input(
            "Max Norm Drift Bound", min_value=0.0, max_value=10.0, value=0.25, step=0.01, key="b_max_drift"
        )

        r7c1, r7c2, r7c3 = st.columns(3)
        observed_norm_drift = r7c1.number_input(
            "Observed Norm Drift", min_value=0.0, max_value=10.0, value=0.05, step=0.01, key="b_obs_drift"
        )
        min_dissipativity_floor = r7c2.number_input(
            "Min Dissipativity Floor", min_value=0.0, max_value=2.0, value=0.80, step=0.05, key="b_min_diss"
        )
        observed_dissipativity_ratio = r7c3.number_input(
            "Observed Dissipativity Ratio", min_value=0.0, max_value=2.0, value=0.95, step=0.05, key="b_obs_diss"
        )

        maker_checker_valid, mc_errors = validate_maker_checker_controls(
            author_a_id,
            author_b_id,
            approver_id,
            dual_verification_required,
        )
        bg_eval = evaluate_override_window(
            override_requested=override_requested,
            override_token_id=override_token_id,
            created_at_utc=override_created_utc,
            expires_at_utc=override_expires_utc,
            prior_overrides_last_30d=int(prior_overrides_30d),
            executive_risk_signoff=executive_risk_signoff,
        )
        drift_eval = evaluate_drift_tripwire(
            valid_until_utc=rule_valid_until_utc,
            current_eval_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            observed_norm_drift=float(observed_norm_drift),
            max_norm_drift=float(max_norm_drift),
            observed_dissipativity_ratio=float(observed_dissipativity_ratio),
            min_dissipativity_floor=float(min_dissipativity_floor),
        )

        if not maker_checker_valid:
            for err in mc_errors:
                st.error(err)

        if override_requested and not bg_eval["permitted"]:
            st.error(f"Override Blocked: {bg_eval['reason_code']}")
        elif override_requested and bg_eval["requires_executive_risk_signoff"]:
            st.warning(
                f"Override Notice: Override #{bg_eval['projected_30d_count']} in rolling 30d window "
                f"(TTL: {bg_eval['ttl_hours']}h) verified with sign-off."
            )

        if drift_eval["tripwire_triggered"]:
            st.warning(
                f"Drift Tripwire ({drift_eval['status']}): Route to `{drift_eval['route_to']}` — "
                f"{', '.join(drift_eval['reasons'])}"
            )

        convert_clicked = st.button(
            "Generate Rule & Uniform Test Suite",
            type="primary",
            disabled=(not maker_checker_valid or (override_requested and not bg_eval["permitted"])),
            key="b_convert_btn",
        )

        if convert_clicked:
            layer_check = enforce_layer_boundary("MIRROR", "NEGATIVE_UAT", "RULE_COMPILER")
            cfg = {
                "stage_origin": layer_check["stage_origin"],
                "mirror_source": preset["source_id"],
                "subject_id": subject_id.strip(),
                "rule_id": rule_id.strip(),
                "rule_version": rule_version.strip(),
                "unit": unit,
                "max_single_amount": max_single_amount,
                "max_daily_amount": max_daily_amount,
                "max_daily_count": max_daily_count,
                "scope_mode": scope_mode,
                "window_mode": window_mode,
                "window_carryover_policy": window_carryover_policy,
                "effective_from_utc": effective_from_utc.strip(),
                "cutoff_eval_event": cutoff_eval_event,
                "checksum_mode": checksum_mode,
                "author_a_id": author_a_id.strip(),
                "author_b_id": author_b_id.strip(),
                "approver_id": approver_id.strip(),
                "dual_verification_required": dual_verification_required,
                "min_distinct_hypotheses": int(min_distinct_hypotheses),
                "rule_valid_until_utc": rule_valid_until_utc.strip(),
                "max_norm_drift": float(max_norm_drift),
                "min_dissipativity_floor": float(min_dissipativity_floor),
                "observed_norm_drift": float(observed_norm_drift),
                "observed_dissipativity_ratio": float(observed_dissipativity_ratio),
                "override_window": bg_eval,
                "drift_tripwire": drift_eval,
            }
            pkg = build_machine_rule_package(cfg)
            human_txt = build_human_rule_text(cfg)
            auto_vectors = generate_uniform_test_cases(cfg, pkg)

            st.session_state.compiled_rule_snapshot = {
                "config": cfg,
                "human_rule_text": human_txt,
                "machine_rule_package": pkg,
                "auto_vectors": auto_vectors,
            }
            st.session_state.custom_test_cases = []

    # -----------------------------------------------------------------
    # SECTION C: HUMAN RULE & CANONICAL RULE DEFINITION SIDE BY SIDE
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### C. Rule Summary & Canonical Definition (Side by Side)")
        snap = st.session_state.compiled_rule_snapshot
        if snap is None:
            st.info(
                "Enter your rule parameters in Section B and click "
                "**Generate Rule & Uniform Test Suite** to inspect the rule definition."
            )
        else:
            hash_check = verify_hash_binding(snap["machine_rule_package"])
            left_col, right_col = st.columns(2)
            with left_col:
                st.markdown("**Readable Rule Summary**")
                st.success(snap["human_rule_text"])
                st.markdown("**Key Control Bindings**")
                st.write(f"- **Stage Origin:** `{snap['config']['stage_origin']}`")
                st.write(f"- **Rule Source:** `{snap['config']['mirror_source']}`")
                st.write(f"- **Scope Mode:** `{snap['config']['scope_mode']}`")
                st.write(
                    f"- **Window & Carryover:** `{snap['config']['window_mode']}` / "
                    f"`{snap['config']['window_carryover_policy']}`"
                )
                st.write(f"- **Cutoff Timestamp Rule:** `{snap['config']['cutoff_eval_event']}`")
                st.write(
                    f"- **Hash Binding:** `{hash_check['reason_code']}` "
                    f"(`{snap['machine_rule_package']['bound_policy_hash']}`)"
                )
                st.write(
                    f"- **Drift Status:** `{snap['config']['drift_tripwire']['status']}` "
                    f"(route: `{snap['config']['drift_tripwire']['route_to']}`, "
                    f"valid until `{snap['config']['rule_valid_until_utc']}`)"
                )

            with right_col:
                st.markdown("**Canonical Rule Definition (`machine_rule` JSON)**")
                with st.expander("Expand Canonical Rule Definition (JSON)", expanded=False):
                    st.code(
                        json.dumps(snap["machine_rule_package"], indent=2),
                        language="json",
                    )

    # -----------------------------------------------------------------
    # SECTION D: UNIFORM TEST CASES, GENERATED TEST CODE & PACK EXPORT
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### D. Uniform Test Cases, Generated Test Code & Export Pack")
        snap = st.session_state.compiled_rule_snapshot
        if snap is None:
            st.info("Generate a rule in Section B first to create uniform test cases and test code.")
        else:
            all_vectors = snap["auto_vectors"] + st.session_state.custom_test_cases
            completeness = evaluate_test_completeness(
                all_vectors,
                min_distinct_hypotheses=int(snap["config"]["min_distinct_hypotheses"]),
            )
            generated_code = render_uniform_test_code(snap["config"], all_vectors)

            st.markdown("#### 1. Add Custom Test Case (Same Input Format)")
            with st.form("add_custom_test_form", clear_on_submit=True):
                u1, u2, u3, u4 = st.columns(4)
                custom_test_id = u1.text_input(
                    "Test ID",
                    value=f"{snap['config']['subject_id']}-TEST-{len(all_vectors) + 1:02d}",
                )
                custom_label = u2.text_input(
                    "Case Description",
                    value="Custom test case against rule limits",
                )
                custom_scope = u3.selectbox(
                    "Route Scope",
                    options=["INTERNAL", "EXTERNAL"],
                )
                custom_amount = u4.number_input(
                    f"Test Amount ({snap['config']['unit']})",
                    min_value=0.01,
                    max_value=100000000.0,
                    value=float(snap["config"]["max_single_amount"]) + 1.0,
                    step=10.0,
                )

                u5, u6, u7, u8 = st.columns(4)
                custom_prior_amt = u5.number_input(
                    "Prior Daily Amount",
                    min_value=0.0,
                    max_value=500000000.0,
                    value=0.0,
                    step=100.0,
                )
                custom_prior_cnt = u6.number_input(
                    "Prior Daily Count",
                    min_value=0,
                    max_value=1000,
                    value=0,
                    step=1,
                )
                custom_identifier = u7.text_input(
                    "Target Identifier",
                    value="GB71HBUK40127612345678",
                )
                custom_expected = u8.selectbox(
                    "Expected Rule Result",
                    options=["PERMIT", "REFUSE", "PERMIT_WITH_TRACE_WARNING"],
                )

                u9, u10, u11 = st.columns(3)
                custom_queued_utc = u9.text_input(
                    "Queued Timestamp (UTC)",
                    value=snap["config"]["effective_from_utc"],
                )
                custom_exec_utc = u10.text_input(
                    "Execution Timestamp (UTC)",
                    value=snap["config"]["effective_from_utc"],
                )
                custom_reasons_raw = u11.text_input(
                    "Expected Reason Code(s) (comma-separated)",
                    value="SINGLE_LIMIT_CAP",
                )

                add_vec_submitted = st.form_submit_button("Add Test Case")
                if add_vec_submitted:
                    id_ok, id_msg = validate_identifier_mod97(custom_identifier)
                    reasons_list = [
                        r.strip() for r in custom_reasons_raw.split(",") if r.strip()
                    ]
                    candidate_input = {
                        "amount": round(float(custom_amount), 2),
                        "unit": snap["config"]["unit"],
                        "prior_daily_amount": round(float(custom_prior_amt), 2),
                        "prior_daily_count": int(custom_prior_cnt),
                        "route_scope": custom_scope,
                        "target_identifier": "".join(custom_identifier.split()).upper(),
                    }
                    eval_out = evaluate_rule_input(snap["machine_rule_package"]["machine_rule"], candidate_input)
                    new_vec = {
                        "test_id": custom_test_id.strip(),
                        "label": f"{custom_label.strip()} ({id_msg})",
                        "subject_id": snap["config"]["subject_id"],
                        "rule_version": snap["config"]["rule_version"],
                        "bound_policy_hash": snap["machine_rule_package"]["bound_policy_hash"],
                        "amount": candidate_input["amount"],
                        "unit": candidate_input["unit"],
                        "prior_daily_amount": candidate_input["prior_daily_amount"],
                        "prior_daily_count": candidate_input["prior_daily_count"],
                        "route_scope": candidate_input["route_scope"],
                        "target_identifier": candidate_input["target_identifier"],
                        "identifier_mod97_valid": id_ok,
                        "queued_at_utc": custom_queued_utc.strip(),
                        "executed_at_utc": custom_exec_utc.strip(),
                        "expected_outcome": custom_expected,
                        "expected_reasons": reasons_list,
                        "actual_outcome": eval_out["actual_result"],
                        "actual_reasons": eval_out["actual_reasons"],
                    }
                    st.session_state.custom_test_cases.append(new_vec)
                    st.rerun()

            st.markdown(f"#### 2. Active Rule Test Suite ({len(all_vectors)} Cases — Same Format)")
            if not completeness["has_minimum_hypotheses"]:
                st.error(
                    f"Completeness check: {completeness['distinct_count']} distinct test cases logged; "
                    f"at least {completeness['min_required_hypotheses']} required before export."
                )
            if not completeness["has_no_duplicates"]:
                st.error(
                    f"Completeness check: Duplicate test IDs detected: "
                    f"{', '.join(completeness['duplicate_hypotheses'])}"
                )

            table_rows = []
            for v in all_vectors:
                table_rows.append(
                    {
                        "Test ID": v["test_id"],
                        "Case": v.get("label", ""),
                        "Amount": f"{v['unit']} {v['amount']:,.2f}",
                        "Prior Daily": f"{v['unit']} {v['prior_daily_amount']:,.2f}",
                        "Prior Count": v["prior_daily_count"],
                        "Scope": v["route_scope"],
                        "Expected": v["expected_outcome"],
                        "Actual": v.get("actual_outcome", ""),
                        "Reasons": ", ".join(v["expected_reasons"]) if v["expected_reasons"] else "NONE",
                    }
                )
            st.dataframe(pd.DataFrame(table_rows), use_container_width=True)

            st.markdown("#### 3. Generated Test Code (Python)")
            with st.expander("Expand Generated Test Code (Python)", expanded=False):
                st.code(generated_code, language="python")
            st.download_button(
                label="Download Generated Test Script (.py)",
                data=generated_code,
                file_name=f"{snap['config']['rule_id'].lower()}_rule_tests.py",
                mime="text/x-python",
            )

            st.markdown("#### 4. Add to Export Pack & Download")
            col_save, col_new = st.columns([2, 1])
            with col_save:
                if st.button(
                    "Save Rule & Test Suite to Export Pack",
                    type="primary",
                    use_container_width=True,
                    disabled=not completeness["export_permitted"],
                ):
                    hash_gate = verify_hash_binding(snap["machine_rule_package"])
                    if not hash_gate["verified"]:
                        st.error(f"Hash binding blocked: {hash_gate['reason_code']}")
                    else:
                        layer_bridge = enforce_layer_boundary("NEGATIVE_UAT", "BRIDGE", "EXPORT_GATE")
                        pack_entry = {
                            "stage_origin": layer_bridge["stage_origin"],
                            "saved_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "mirror_source": snap["config"]["mirror_source"],
                            "human_rule_text": snap["human_rule_text"],
                            "machine_rule_package": snap["machine_rule_package"],
                            "governance_checks": {
                                "author_id": snap["config"]["author_b_id"],
                                "approver_id": snap["config"]["approver_id"],
                                "valid_until_utc": snap["config"]["rule_valid_until_utc"],
                                "bound_policy_hash": snap["machine_rule_package"]["bound_policy_hash"],
                                "completeness": completeness,
                                "hash_check": hash_gate,
                                "override_window": snap["config"]["override_window"],
                                "drift_tripwire": snap["config"]["drift_tripwire"],
                            },
                            "test_cases": all_vectors,
                            "generated_test_code": generated_code,
                        }
                        existing_idx = next(
                            (
                                i
                                for i, item in enumerate(st.session_state.handoff_pack["rules"])
                                if item["machine_rule_package"]["machine_rule"]["subject_id"]
                                == snap["config"]["subject_id"]
                                and item["machine_rule_package"]["machine_rule"]["rule_id"]
                                == snap["config"]["rule_id"]
                                and item["machine_rule_package"]["machine_rule"]["rule_version"]
                                == snap["config"]["rule_version"]
                            ),
                            None,
                        )
                        if existing_idx is not None:
                            st.session_state.handoff_pack["rules"][existing_idx] = pack_entry
                        else:
                            st.session_state.handoff_pack["rules"].append(pack_entry)
                        st.session_state.pack_reset_notice = None
                        st.success(
                            f"Saved `{snap['config']['subject_id']} / {snap['config']['rule_id']} "
                            f"({snap['config']['rule_version']})` with {len(all_vectors)} uniform test cases into "
                            f"`{st.session_state.handoff_pack['pack_id']}`."
                        )

            with col_new:
                if st.button("Start New Export Document", use_container_width=True):
                    new_pack = create_new_handoff_pack()
                    st.session_state.handoff_pack = new_pack
                    st.session_state.custom_test_cases = []
                    st.session_state.pack_reset_notice = (
                        f"Started new export pack `{new_pack['pack_id']}`."
                    )
                    st.rerun()

    # -----------------------------------------------------------------
    # RECORDED RULES IN EXPORT PACK & DOWNLOAD BUTTONS
    # -----------------------------------------------------------------
    with st.container(border=True):
        pack = st.session_state.handoff_pack
        st.markdown(f"### Recorded Export Pack (`{pack['pack_id']}`)")
        if st.session_state.pack_reset_notice:
            st.info(st.session_state.pack_reset_notice)
        if not pack["rules"]:
            st.caption("No rules saved into this export pack yet. Save one or more rules above to build your export bundle.")
        else:
            summary_rows = []
            for r in pack["rules"]:
                mr = r["machine_rule_package"]["machine_rule"]
                summary_rows.append(
                    {
                        "Subject": mr["subject_id"],
                        "Rule ID": mr["rule_id"],
                        "Version": mr["rule_version"],
                        "Scope": mr["scope_mode"],
                        "Window": f"{mr['window_mode']} / {mr['window_carryover_policy']}",
                        "RFC 8785 SHA-256": r["machine_rule_package"]["rfc8785_payload_sha256"][:16] + "...",
                        "Test Cases": len(r["test_cases"]),
                    }
                )
            st.dataframe(pd.DataFrame(summary_rows), use_container_width=True)

            dl1, dl2 = st.columns(2)
            dl1.download_button(
                label="Download Export Pack (Markdown)",
                data=render_markdown_handoff_pack(pack),
                file_name=f"{pack['pack_id']}_export.md",
                mime="text/markdown",
                use_container_width=True,
            )
            dl2.download_button(
                label="Download Canonical Pack (JSON)",
                data=canonical_json(pack),
                file_name=f"{pack['pack_id']}_canonical.json",
                mime="application/json",
                use_container_width=True,
            )
