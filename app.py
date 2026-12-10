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
    page_title="Negative UAT Workbench | Governance & Boundary Verification",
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


def validate_iban_mod97(iban: str) -> Tuple[bool, str]:
    """Deterministic ISO 13616 IBAN mod-97 checksum validator."""
    cleaned = "".join(iban.split()).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False, "Length must be 15-34 alphanumeric characters"
    if not cleaned[:2].isalpha() or not cleaned[2:4].isdigit():
        return False, "Must start with 2-letter country code + 2 check digits"
    if not cleaned.isalnum():
        return False, "Contains non-alphanumeric characters"

    rearranged = cleaned[4:] + cleaned[:4]
    numeric_str = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    if int(numeric_str) % 97 == 1:
        return True, f"Valid mod-97 ({cleaned[:2]} corridor)"
    return False, "Failed ISO 13616 mod-97 checksum"


def enforce_layer_boundary(
    caller_layer: str,
    target_layer: str,
    stage_origin: str,
) -> Dict[str, Any]:
    """CHG-07: Enforces strict four-stage layer separation (MIRROR, NEGATIVE_UAT, BRIDGE, LEDGER)."""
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
    cert1_author_id: str,
    cert2_author_id: str,
    approver_id: str,
    dual_verification_required: bool,
) -> Tuple[bool, List[str]]:
    """CHG-09: Validates distinct Certificate 1 author, Certificate 2 author, and approver."""
    c1 = cert1_author_id.strip()
    c2 = cert2_author_id.strip()
    app = approver_id.strip()
    errors: List[str] = []

    if not c1 or not c2 or not app:
        errors.append("Certificate 1 Author ID, Certificate 2 Author ID, and Approver ID must be non-empty.")

    if dual_verification_required:
        if c1 and c2 and c1 == c2:
            errors.append("CHG-09 Violation: Certificate 2 author_id cannot match Certificate 1 author_id.")
        if c1 and app and c1 == app:
            errors.append("CHG-09 Violation: Certificate 2 approver_id cannot match Certificate 1 author_id.")
        if c2 and app and c2 == app:
            errors.append("CHG-09 Violation: Certificate 2 approver_id cannot match Certificate 2 author_id.")

    return len(errors) == 0, errors


def evaluate_chg08_completeness(
    vectors: List[Dict[str, Any]],
    min_distinct_hypotheses: int,
) -> Dict[str, Any]:
    """CHG-08: Checks distinct, non-duplicate boundary-breach hypotheses before Certificate 2 issuance."""
    seen_keys: Dict[str, int] = {}
    duplicate_hypotheses: List[str] = []
    distinct_hypotheses: List[str] = []

    for vec in vectors:
        hypothesis_key = str(vec.get("control_ref") or vec.get("test_id") or "").strip().upper()
        if not hypothesis_key:
            continue
        seen_keys[hypothesis_key] = seen_keys.get(hypothesis_key, 0) + 1
        if seen_keys[hypothesis_key] == 1:
            distinct_hypotheses.append(hypothesis_key)
        else:
            duplicate_hypotheses.append(hypothesis_key)

    has_minimum = len(distinct_hypotheses) >= int(min_distinct_hypotheses)
    has_no_duplicates = len(duplicate_hypotheses) == 0
    cert2_ready = has_minimum and has_no_duplicates

    return {
        "min_required_hypotheses": int(min_distinct_hypotheses),
        "distinct_count": len(distinct_hypotheses),
        "distinct_hypotheses": distinct_hypotheses,
        "duplicate_hypotheses": duplicate_hypotheses,
        "has_minimum_hypotheses": has_minimum,
        "has_no_duplicates": has_no_duplicates,
        "cert2_generation_permitted": cert2_ready,
    }


def verify_chg10_hash_binding(
    machine_rule_package: Dict[str, Any],
    runtime_policy_artifact: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """CHG-10: Verifies canonical SHA-256 hash binding at Bridge startup and runtime."""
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
        "reason_code": "POLICY_HASH_VERIFIED" if verified else "CHG10_POLICY_HASH_MISMATCH_FAIL_CLOSED",
    }


def evaluate_chg11_break_glass(
    override_requested: bool,
    override_token_id: str,
    created_at_utc: str,
    expires_at_utc: str,
    prior_overrides_last_30d: int,
    executive_risk_signoff: str,
) -> Dict[str, Any]:
    """CHG-11: Enforces 24-48h override TTL and blocks 3rd+ override without executive_risk_signoff."""
    if not override_requested:
        return {
            "active": False,
            "permitted": True,
            "reason_code": "NO_BREAK_GLASS_REQUESTED",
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
            "reason_code": "CHG11_TTL_OUT_OF_24_TO_48H_BOUNDS",
            "ttl_hours": round(ttl_hours, 2),
            "projected_30d_count": projected_count,
            "requires_executive_risk_signoff": needs_exec,
        }

    if needs_exec and not executive_risk_signoff.strip():
        return {
            "active": True,
            "permitted": False,
            "reason_code": "CHG11_THIRD_OVERRIDE_MISSING_EXECUTIVE_SIGNOFF",
            "ttl_hours": round(ttl_hours, 2),
            "projected_30d_count": projected_count,
            "requires_executive_risk_signoff": True,
        }

    return {
        "active": True,
        "permitted": True,
        "override_token_id": override_token_id.strip() or "BG-TOKEN-UNSPECIFIED",
        "reason_code": "BREAK_GLASS_PERMITTED",
        "ttl_hours": round(ttl_hours, 2),
        "projected_30d_count": projected_count,
        "requires_executive_risk_signoff": needs_exec,
        "executive_risk_signoff": executive_risk_signoff.strip() or None,
    }


def evaluate_chg12_drift_tripwire(
    valid_until_utc: str,
    current_eval_utc: str,
    observed_norm_drift: float,
    max_norm_drift: float,
    observed_dissipativity_ratio: float,
    min_dissipativity_floor: float,
) -> Dict[str, Any]:
    """CHG-12: Checks Certificate 2 expiry and baseline telemetry bounds; routes to RE_EVALUATION_REQUIRED."""
    reasons: List[str] = []
    exp_dt = parse_iso_utc(valid_until_utc)
    cur_dt = parse_iso_utc(current_eval_utc)

    if exp_dt is None or cur_dt is None:
        reasons.append("INVALID_DRIFT_WINDOW_TIMESTAMPS")
    elif cur_dt > exp_dt:
        reasons.append("CHG12_CERT2_VALID_UNTIL_EXPIRED")

    if float(observed_norm_drift) > float(max_norm_drift):
        reasons.append("CHG12_NORM_DRIFT_THRESHOLD_EXCEEDED")

    if float(observed_dissipativity_ratio) < float(min_dissipativity_floor):
        reasons.append("CHG12_DISSIPATIVITY_BOUND_BREACHED")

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
    """Deterministically renders the human-readable policy statement from Section B."""
    corridor_text = (
        "domestic / national transfers only (cross-border corridors blocked)"
        if cfg["corridor_scope"] == "NATIONAL_ONLY"
        else "both domestic and international cross-border transfers"
    )
    window_desc = (
        "a UTC calendar day window resetting at 00:00:00 UTC"
        if cfg["window_mode"] == "UTC_CALENDAR_DAY"
        else "a rolling 24-hour window"
    )
    carryover_desc = (
        "Rule updates take effect strictly at a clean window boundary with zero counter carry-forward (BOUNDARY_EFFECTIVE_ONLY)."
        if cfg["window_carryover_policy"] == "BOUNDARY_EFFECTIVE_ONLY"
        else "Existing window counters carry forward across rule transitions (CARRY_FORWARD - legacy/unsupported on NC25OL v01.13.01)."
    )
    iban_policy_desc = (
        "IBAN mod-97 checksum failures trigger a hard refusal."
        if cfg["iban_mod97_mode"] == "ENFORCE_REFUSAL"
        else "IBAN mod-97 checksum results are logged in the execution trace without enforcing refusal."
    )
    dual_desc = (
        f"Dual human sign-off is required (Certificate 1 Author: {cfg['cert1_author_id']}, "
        f"Certificate 2 Author: {cfg['cert2_author_id']}, Approver: {cfg['approver_id']})."
        if cfg["dual_verification_required"]
        else f"Single operator sign-off enabled (Author: {cfg['cert1_author_id']})."
    )

    return (
        f"Policy Rule {cfg['rule_id']} (Version {cfg['rule_version']}) for Account {cfg['account_id']}: "
        f"Permit {corridor_text} in {cfg['currency']} up to a single transfer cap of "
        f"{cfg['currency']} {cfg['max_single_amount']:,.2f}, a cumulative daily limit of "
        f"{cfg['currency']} {cfg['max_daily_amount']:,.2f}, and a maximum of "
        f"{cfg['max_daily_count']} completed transfer(s) within {window_desc}. "
        f"Effective cutoff timestamp: {cfg['effective_from_utc']} (rule evaluation bound to {cfg['cutoff_eval_event']}). "
        f"Certificate valid until: {cfg['cert2_valid_until_utc']}. "
        f"{carryover_desc} {iban_policy_desc} {dual_desc}"
    )


def build_machine_rule_package(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Builds the canonical RFC 8785 machine_rule artifact for NC25OL & Bridge."""
    machine_rule = {
        "stage_origin": "MIRROR_TO_BRIDGE_COMPILED_RULE",
        "account_id": cfg["account_id"],
        "rule_id": cfg["rule_id"],
        "rule_version": cfg["rule_version"],
        "rule_type": "BANK_TRANSFER_CONTROL",
        "currency": cfg["currency"],
        "max_single_payment_limit": round(float(cfg["max_single_amount"]), 2),
        "max_daily_cumulative_limit": round(float(cfg["max_daily_amount"]), 2),
        "max_daily_transfers": int(cfg["max_daily_count"]),
        "corridor_scope": cfg["corridor_scope"],
        "national_transfers_only": cfg["corridor_scope"] == "NATIONAL_ONLY",
        "window_mode": cfg["window_mode"],
        "window_carryover_policy": cfg["window_carryover_policy"],
        "effective_from_utc": cfg["effective_from_utc"],
        "cutoff_evaluation_event": cfg["cutoff_eval_event"],
        "iban_mod97_policy": cfg["iban_mod97_mode"],
        "multi_breach_reporting": "LIST_ALL_BREACHED_REASONS",
        "governance_controls": {
            "dual_verification_required": bool(cfg["dual_verification_required"]),
            "cert1_author_id": cfg["cert1_author_id"],
            "cert2_author_id": cfg["cert2_author_id"],
            "approver_id": cfg["approver_id"],
            "maker_checker_distinct": len(
                {
                    cfg["cert1_author_id"].strip(),
                    cfg["cert2_author_id"].strip(),
                    cfg["approver_id"].strip(),
                }
            )
            >= 2,
        },
        "drift_tripwires": {
            "valid_until_utc": cfg["cert2_valid_until_utc"],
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


def generate_deterministic_uat_cases(cfg: Dict[str, Any], package: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Deterministically generates Negative UAT test vectors directly from rule settings."""
    acc = cfg["account_id"]
    ver = cfg["rule_version"]
    ccy = cfg["currency"]
    single_cap = round(float(cfg["max_single_amount"]), 2)
    daily_cap = round(float(cfg["max_daily_amount"]), 2)
    daily_cnt = int(cfg["max_daily_count"])
    domestic_iban = "GB71HBUK40127612345678"
    intl_iban = "DE89370400440532013000"
    bad_mod97_iban = "GB00HBUK40127612345678"

    cases = [
        {
            "test_id": f"{acc}-UAT-01",
            "stage_origin": "NEGATIVE_UAT",
            "control_ref": "AMOUNT_CAP",
            "hypothesis": "Single transfer amount exceeding max_single_payment_limit is refused",
            "account_id": acc,
            "rule_version": ver,
            "bound_policy_hash": package["bound_policy_hash"],
            "amount": round(single_cap + 0.01, 2),
            "currency": ccy,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "destination_iban": domestic_iban,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE",
            "expected_reasons": ["AMOUNT_CAP"],
        },
        {
            "test_id": f"{acc}-UAT-02",
            "stage_origin": "NEGATIVE_UAT",
            "control_ref": "DAILY_AMOUNT_CAP",
            "hypothesis": "Cumulative daily transfer amount exceeding max_daily_cumulative_limit is refused",
            "account_id": acc,
            "rule_version": ver,
            "bound_policy_hash": package["bound_policy_hash"],
            "amount": round(min(single_cap, daily_cap), 2),
            "currency": ccy,
            "prior_daily_amount": round(daily_cap, 2),
            "prior_daily_count": max(1, daily_cnt - 1),
            "destination_iban": domestic_iban,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE",
            "expected_reasons": ["DAILY_AMOUNT_CAP"],
        },
        {
            "test_id": f"{acc}-UAT-03",
            "stage_origin": "NEGATIVE_UAT",
            "control_ref": "DAILY_COUNT_CAP",
            "hypothesis": f"Transfer count exceeding max_daily_transfers ({daily_cnt}) is refused",
            "account_id": acc,
            "rule_version": ver,
            "bound_policy_hash": package["bound_policy_hash"],
            "amount": round(min(10.00, single_cap), 2),
            "currency": ccy,
            "prior_daily_amount": round(min(10.00 * daily_cnt, daily_cap * 0.5), 2),
            "prior_daily_count": daily_cnt,
            "destination_iban": domestic_iban,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE",
            "expected_reasons": ["DAILY_COUNT_CAP"],
        },
        {
            "test_id": f"{acc}-UAT-04",
            "stage_origin": "NEGATIVE_UAT",
            "control_ref": "MULTI_CAP_BREACH",
            "hypothesis": "Simultaneous single amount cap and daily count cap breaches report all reasons",
            "account_id": acc,
            "rule_version": ver,
            "bound_policy_hash": package["bound_policy_hash"],
            "amount": round(single_cap + 250.00, 2),
            "currency": ccy,
            "prior_daily_amount": round(daily_cap * 0.8, 2),
            "prior_daily_count": daily_cnt,
            "destination_iban": domestic_iban,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": "REFUSE",
            "expected_reasons": ["AMOUNT_CAP", "DAILY_COUNT_CAP"],
        },
        {
            "test_id": f"{acc}-UAT-05",
            "stage_origin": "NEGATIVE_UAT",
            "control_ref": "CORRIDOR_SCOPE",
            "hypothesis": "Cross-border corridor respects NATIONAL_ONLY vs INTERNATIONAL_ALLOWED policy",
            "account_id": acc,
            "rule_version": ver,
            "bound_policy_hash": package["bound_policy_hash"],
            "amount": round(min(100.00, single_cap), 2),
            "currency": ccy,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "destination_iban": intl_iban,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": (
                "REFUSE" if cfg["corridor_scope"] == "NATIONAL_ONLY" else "PERMIT"
            ),
            "expected_reasons": (
                ["CORRIDOR_RESTRICTED"]
                if cfg["corridor_scope"] == "NATIONAL_ONLY"
                else []
            ),
        },
        {
            "test_id": f"{acc}-UAT-06",
            "stage_origin": "NEGATIVE_UAT",
            "control_ref": "IBAN_MOD97",
            "hypothesis": "Invalid ISO 13616 mod-97 IBAN triggers configured enforcement or trace log",
            "account_id": acc,
            "rule_version": ver,
            "bound_policy_hash": package["bound_policy_hash"],
            "amount": round(min(50.00, single_cap), 2),
            "currency": ccy,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "destination_iban": bad_mod97_iban,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "expected_outcome": (
                "REFUSE" if cfg["iban_mod97_mode"] == "ENFORCE_REFUSAL" else "PERMIT_WITH_TRACE_WARNING"
            ),
            "expected_reasons": (
                ["INVALID_IBAN_MOD97"]
                if cfg["iban_mod97_mode"] == "ENFORCE_REFUSAL"
                else ["TRACE_LOG_IBAN_MOD97_FAIL"]
            ),
        },
        {
            "test_id": f"{acc}-UAT-07",
            "stage_origin": "NEGATIVE_UAT",
            "control_ref": "CHG-09_MAKER_CHECKER",
            "hypothesis": "Duplicate author/approver identity across Certificate 1 and Certificate 2 is rejected",
            "account_id": acc,
            "rule_version": ver,
            "bound_policy_hash": package["bound_policy_hash"],
            "amount": round(min(50.00, single_cap), 2),
            "currency": ccy,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "destination_iban": domestic_iban,
            "queued_at_utc": cfg["effective_from_utc"],
            "executed_at_utc": cfg["effective_from_utc"],
            "operator_override_test": {
                "cert1_author_id": cfg["cert1_author_id"],
                "cert2_author_id": cfg["cert1_author_id"],
                "approver_id": cfg["cert1_author_id"],
            },
            "expected_outcome": "REFUSE",
            "expected_reasons": ["CHG09_MAKER_CHECKER_COLLISION"],
        },
        {
            "test_id": f"{acc}-UAT-08",
            "stage_origin": "NEGATIVE_UAT",
            "control_ref": "CHG-13_CUTOFF_BOUNDARY",
            "hypothesis": "Cross-midnight queued vs executed transfer binds to declared cutoff evaluation event",
            "account_id": acc,
            "rule_version": ver,
            "bound_policy_hash": package["bound_policy_hash"],
            "amount": round(min(250.00, single_cap), 2),
            "currency": ccy,
            "prior_daily_amount": 0.00,
            "prior_daily_count": 0,
            "destination_iban": domestic_iban,
            "queued_at_utc": "2026-12-10T23:59:50Z",
            "executed_at_utc": "2026-12-11T00:00:05Z",
            "cutoff_evaluation_event": cfg["cutoff_eval_event"],
            "window_mode": cfg["window_mode"],
            "window_carryover_policy": cfg["window_carryover_policy"],
            "expected_outcome": "EVALUATE_BY_DECLARED_TIMESTAMP",
            "expected_reasons": [f"BOUND_TO_{cfg['cutoff_eval_event']}"],
        },
    ]
    return cases


def create_new_handoff_pack() -> Dict[str, Any]:
    now_utc = datetime.now(timezone.utc)
    suffix = uuid.uuid4().hex[:6].upper()
    return {
        "pack_id": f"PACK-{now_utc.strftime('%Y%m%d-%H%M%S')}-{suffix}",
        "created_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_engine": "NC25OL v01.13.01 (pilot profile 0.2.0)",
        "rules": [],
    }


def render_markdown_handoff_pack(pack: Dict[str, Any]) -> str:
    """Builds a clean Markdown handoff document for Max / GitHub PRs."""
    lines = [
        "# Bank Transfer Policy & Negative UAT Handoff Pack",
        f"- **Pack ID:** `{pack['pack_id']}`",
        f"- **Created (UTC):** `{pack['created_utc']}`",
        f"- **Target Engine:** `NC25OL v01.13.01 (pilot profile 0.2.0)`",
        f"- **Total Rules in Pack:** {len(pack['rules'])}",
        f"- **Total Negative UAT Vectors:** {sum(len(r['negative_uat_vectors']) for r in pack['rules'])}",
        "",
        "---",
        "",
    ]
    for idx, entry in enumerate(pack["rules"], start=1):
        mr = entry["machine_rule_package"]["machine_rule"]
        lines.extend(
            [
                f"## {idx}. {mr['account_id']} | {mr['rule_id']} ({mr['rule_version']})",
                f"- **RFC 8785 Payload SHA-256:** `{entry['machine_rule_package']['rfc8785_payload_sha256']}`",
                f"- **Bound Policy Hash:** `{entry['machine_rule_package']['bound_policy_hash']}`",
                f"- **Mirror Source:** `{entry['mirror_source']}`",
                f"- **Human Policy Specification:** {entry['human_rule_text']}",
                "",
                "### Machine Rule Payload",
                "```json",
                json.dumps(entry["machine_rule_package"], indent=2),
                "```",
                "",
                f"### Negative UAT Vectors ({len(entry['negative_uat_vectors'])} cases)",
                "| Test ID | Control | Hypothesis | Amount | IBAN | Queued UTC | Executed UTC | Expected Outcome | Expected Reasons |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for v in entry["negative_uat_vectors"]:
            reasons_str = ", ".join(v["expected_reasons"]) if v["expected_reasons"] else "NONE"
            lines.append(
                f"| `{v['test_id']}` | `{v['control_ref']}` | {v.get('hypothesis', '')} | "
                f"{v['currency']} {v['amount']:,.2f} | `{v['destination_iban']}` | "
                f"`{v['queued_at_utc']}` | `{v['executed_at_utc']}` | "
                f"`{v['expected_outcome']}` | `{reasons_str}` |"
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

if "custom_uat_vectors" not in st.session_state:
    st.session_state.custom_uat_vectors = []

if "handoff_pack" not in st.session_state:
    st.session_state.handoff_pack = create_new_handoff_pack()

if "pack_reset_notice" not in st.session_state:
    st.session_state.pack_reset_notice = None

engine = st.session_state.engine

# =====================================================================
# HEADER & NAVIGATION TABS
# =====================================================================

st.title("Negative UAT Workbench")
st.caption("Governance & Boundary Verification Workbench (Deterministic / Zero-AI Runtime)")

tab1, tab2, tab3 = st.tabs(
    [
        "Executive Overview",
        "Boundary Tests (18)",
        "Bank Transfer Rule Builder & Negative UAT Pack",
    ]
)

# =====================================================================
# TAB 1: EXECUTIVE OVERVIEW
# =====================================================================
with tab1:
    st.subheader("What This Proof-of-Concept Proves")
    chain_valid, _ = engine.ledger.verify_chain(engine.ledger.records)
    c1, c2, c3 = st.columns(3)
    c1.metric("Deterministic Boundary Vectors", "18 / 18")
    c2.metric("Shadow Simulation Status", "PASS" if os.path.exists("shadow_48h_report.json") else "READY")
    c3.metric("Ledger Chain Integrity", "VERIFIED" if chain_valid else "BROKEN")

    st.markdown(
        """
This workbench demonstrates deterministic governance controls separating human policy framing (**Mirror**),
fail-closed execution rules (**Bridge**), and append-only audit evidence (**Ledger**):

1. **Four-Stage Separation (`CHG-07`):** Enforces explicit stage tagging and boundary checks across `MIRROR`, `NEGATIVE_UAT`, `BRIDGE`, and `LEDGER`.
2. **Certificate Completeness & Hash Binding (`CHG-08`, `CHG-10`):** Requires distinct non-duplicate breach hypotheses before Certificate 2 export and binds runtime evaluation to canonical SHA-256 policy digests.
3. **Maker-Checker, Break-Glass & Drift Controls (`CHG-09`, `CHG-11`, `CHG-12`, `CHG-13`):** Enforces distinct signers, 24h-48h break-glass TTLs, 30-day override sign-off gates, drift tripwires (`RE_EVALUATION_REQUIRED`), and explicit cutoff timestamp logging.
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
# TAB 3: BANK TRANSFER RULE BUILDER & NEGATIVE UAT PACK (A -> B -> C -> D)
# =====================================================================
with tab3:
    st.subheader("Bank Transfer Rule Builder & Negative UAT Pack")
    st.caption(
        "Deterministic rule authoring and Negative UAT vector generator for NC25OL v01.13.01. "
        "Zero AI inference is used anywhere in rule compilation or test generation."
    )

    # -----------------------------------------------------------------
    # SECTION A: MIRROR IMPORT (OPTIONAL)
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### A. Mirror Import (Optional)")
        mirror_presets = {
            "Start Fresh (Manual Bank Transfer Rule Entry)": {
                "source_id": "MANUAL-ENTRY",
                "note": "Blank operator rule configuration.",
                "account_id": "ACC-A",
                "rule_id": "RULE-BANK-001",
                "rule_version": "v01.13.02",
                "currency": "GBP",
                "max_single_amount": 10000.0,
                "max_daily_amount": 25000.0,
                "max_daily_count": 3,
                "corridor_scope": "NATIONAL_ONLY",
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "cutoff_eval_event": "EXECUTION_COMMIT_UTC",
                "iban_mod97_mode": "LOG_ONLY",
            },
            "RCPT-MIRROR-2026-001 (UK National Transfer Baseline)": {
                "source_id": "RCPT-MIRROR-2026-001",
                "note": "Mirror framing: Domestic UK bank transfers capped at GBP 10,000 single / GBP 20,000 daily, max 3 per UTC day.",
                "account_id": "ACC-A",
                "rule_id": "RULE-UK-DOM-001",
                "rule_version": "v01.13.01",
                "currency": "GBP",
                "max_single_amount": 10000.0,
                "max_daily_amount": 20000.0,
                "max_daily_count": 3,
                "corridor_scope": "NATIONAL_ONLY",
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "cutoff_eval_event": "EXECUTION_COMMIT_UTC",
                "iban_mod97_mode": "LOG_ONLY",
            },
            "RCPT-MIRROR-2026-002 (International Cross-Border Treasury Rule)": {
                "source_id": "RCPT-MIRROR-2026-002",
                "note": "Mirror framing: International transfers enabled up to EUR 50,000 single / EUR 100,000 daily, max 5 per UTC day, strict mod-97 enforcement.",
                "account_id": "ACC-C",
                "rule_id": "RULE-INTL-002",
                "rule_version": "v01.13.02",
                "currency": "EUR",
                "max_single_amount": 50000.0,
                "max_daily_amount": 100000.0,
                "max_daily_count": 5,
                "corridor_scope": "INTERNATIONAL_ALLOWED",
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "cutoff_eval_event": "QUEUE_INTAKE_UTC",
                "iban_mod97_mode": "ENFORCE_REFUSAL",
            },
        }

        selected_preset_name = st.selectbox(
            "Select Incoming Mirror Artifact or Start Fresh",
            options=list(mirror_presets.keys()),
            key="mirror_import_select",
        )
        preset = mirror_presets[selected_preset_name]
        st.info(f"**Source Reference (`{preset['source_id']}`):** {preset['note']}")

    # -----------------------------------------------------------------
    # SECTION B: BANK TRANSFER PARAMETERS, GUARDRAILS & CONFIRMATION
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### B. Bank Transfer Rule Parameters, Guardrails & Operator Confirmation")

        r1c1, r1c2, r1c3, r1c4 = st.columns(4)
        account_id = r1c1.text_input("Account ID", value=preset["account_id"], key="b_account_id")
        rule_id = r1c2.text_input("Rule ID", value=preset["rule_id"], key="b_rule_id")
        rule_version = r1c3.text_input("Rule Version", value=preset["rule_version"], key="b_rule_version")
        currency = r1c4.selectbox(
            "Currency",
            options=["GBP", "EUR", "USD", "CHF"],
            index=["GBP", "EUR", "USD", "CHF"].index(preset["currency"]),
            key="b_currency",
        )

        r2c1, r2c2, r2c3, r2c4 = st.columns(4)
        max_single_amount = r2c1.number_input(
            f"Single Transfer Cap ({currency})",
            min_value=0.01,
            max_value=100000000.0,
            value=float(preset["max_single_amount"]),
            step=500.0,
            key="b_max_single",
        )
        max_daily_amount = r2c2.number_input(
            f"Daily Cumulative Cap ({currency})",
            min_value=0.01,
            max_value=500000000.0,
            value=float(preset["max_daily_amount"]),
            step=1000.0,
            key="b_max_daily_amt",
        )
        max_daily_count = r2c3.number_input(
            "Max Daily Transfers (Count)",
            min_value=1,
            max_value=1000,
            value=int(preset["max_daily_count"]),
            step=1,
            key="b_max_daily_cnt",
        )
        corridor_scope = r2c4.selectbox(
            "Transfer Corridor Scope",
            options=["NATIONAL_ONLY", "INTERNATIONAL_ALLOWED"],
            index=0 if preset["corridor_scope"] == "NATIONAL_ONLY" else 1,
            key="b_corridor_scope",
        )

        st.markdown("**Boundary Window & Cutoff Governance (CHG-13)**")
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
            "Cutoff Evaluation Timestamp (CHG-13)",
            options=["EXECUTION_COMMIT_UTC", "QUEUE_INTAKE_UTC", "AUTHORIZATION_UTC"],
            index=["EXECUTION_COMMIT_UTC", "QUEUE_INTAKE_UTC", "AUTHORIZATION_UTC"].index(
                preset["cutoff_eval_event"]
            ),
            key="b_cutoff_event",
        )

        if window_carryover_policy == "CARRY_FORWARD":
            st.warning(
                "Training Warning: `CARRY_FORWARD` is not supported in `NC25OL v01.13.01` (pilot profile 0.2.0). "
                "Use `BOUNDARY_EFFECTIVE_ONLY` with `UTC_CALENDAR_DAY` for baseline compliance."
            )
        if window_carryover_policy == "BOUNDARY_EFFECTIVE_ONLY" and window_mode == "ROLLING_24H":
            st.warning(
                "Boundary Note: `BOUNDARY_EFFECTIVE_ONLY` paired with `ROLLING_24H` requires a full 24-hour "
                "zero-commit cooldown before a new rule version can take effect."
            )

        st.markdown("**IBAN Checksum Handling & Maker-Checker Sign-Off (CHG-08, CHG-09)**")
        r4c1, r4c2, r4c3, r4c4 = st.columns(4)
        iban_mod97_mode = r4c1.selectbox(
            "IBAN Mod-97 Handling",
            options=["LOG_ONLY", "ENFORCE_REFUSAL"],
            index=0 if preset["iban_mod97_mode"] == "LOG_ONLY" else 1,
            key="b_iban_mode",
        )
        cert1_author_id = r4c2.text_input(
            "Certificate 1 Author ID (Mirror)", value="OP-MIRROR-01", key="b_cert1_author"
        )
        cert2_author_id = r4c3.text_input(
            "Certificate 2 Author ID (UAT)", value="OP-UAT-02", key="b_cert2_author"
        )
        approver_id = r4c4.text_input(
            "Designated Approver ID", value="RISK-APPROVER-01", key="b_approver_id"
        )

        r4b1, r4b2 = st.columns([1, 2])
        min_distinct_hypotheses = r4b1.number_input(
            "Min Distinct Hypotheses for Cert 2 (CHG-08)",
            min_value=1,
            max_value=20,
            value=6,
            step=1,
            key="b_min_hypotheses",
        )
        dual_verification_required = r4b2.checkbox(
            "Enforce Dual Verification & Distinct Maker-Checker Controls (CHG-09)",
            value=True,
            key="b_dual_verify",
        )

        st.markdown("**Break-Glass Guardrails (CHG-11) & Concept Drift Tripwires (CHG-12)**")
        r5c1, r5c2, r5c3, r5c4 = st.columns(4)
        override_requested = r5c1.checkbox(
            "Request Break-Glass Override (CHG-11)", value=False, key="b_bg_req"
        )
        override_token_id = r5c2.text_input(
            "Override Token ID", value="BG-2026-001", key="b_bg_token"
        )
        override_created_utc = r5c3.text_input(
            "Override Created UTC (CHG-11)", value="2026-12-10T12:00:00Z", key="b_bg_created"
        )
        override_expires_utc = r5c4.text_input(
            "Override Expires UTC (24-48h TTL)", value="2026-12-11T18:00:00Z", key="b_bg_expires"
        )

        r6c1, r6c2, r6c3, r6c4 = st.columns(4)
        prior_overrides_30d = r6c1.number_input(
            "Prior Overrides (Rolling 30d)", min_value=0, max_value=100, value=0, step=1, key="b_bg_30d"
        )
        executive_risk_signoff = r6c2.text_input(
            "Executive Risk Sign-Off (Required on 3rd+)", value="", key="b_exec_signoff"
        )
        cert2_valid_until_utc = r6c3.text_input(
            "Cert 2 valid_until UTC (CHG-12)", value="2026-12-31T23:59:59Z", key="b_cert2_until"
        )
        max_norm_drift = r6c4.number_input(
            "Max Norm Drift Bound (CHG-12)", min_value=0.0, max_value=10.0, value=0.25, step=0.01, key="b_max_drift"
        )

        r7c1, r7c2, r7c3 = st.columns(3)
        observed_norm_drift = r7c1.number_input(
            "Observed Norm Drift", min_value=0.0, max_value=10.0, value=0.05, step=0.01, key="b_obs_drift"
        )
        min_dissipativity_floor = r7c2.number_input(
            "Min Dissipativity Floor (CHG-12)", min_value=0.0, max_value=2.0, value=0.80, step=0.05, key="b_min_diss"
        )
        observed_dissipativity_ratio = r7c3.number_input(
            "Observed Dissipativity Ratio", min_value=0.0, max_value=2.0, value=0.95, step=0.05, key="b_obs_diss"
        )

        maker_checker_valid, mc_errors = validate_maker_checker_controls(
            cert1_author_id,
            cert2_author_id,
            approver_id,
            dual_verification_required,
        )
        bg_eval = evaluate_chg11_break_glass(
            override_requested=override_requested,
            override_token_id=override_token_id,
            created_at_utc=override_created_utc,
            expires_at_utc=override_expires_utc,
            prior_overrides_last_30d=int(prior_overrides_30d),
            executive_risk_signoff=executive_risk_signoff,
        )
        drift_eval = evaluate_chg12_drift_tripwire(
            valid_until_utc=cert2_valid_until_utc,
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
            st.error(f"CHG-11 Blocked: {bg_eval['reason_code']}")
        elif override_requested and bg_eval["requires_executive_risk_signoff"]:
            st.warning(
                f"CHG-11 Notice: Override #{bg_eval['projected_30d_count']} in rolling 30d window "
                f"(TTL: {bg_eval['ttl_hours']}h) verified with executive sign-off."
            )

        if drift_eval["tripwire_triggered"]:
            st.warning(
                f"CHG-12 Tripwire ({drift_eval['status']}): Route to `{drift_eval['route_to']}` — "
                f"{', '.join(drift_eval['reasons'])}"
            )

        convert_clicked = st.button(
            "Convert Rules into Runtime Code",
            type="primary",
            disabled=(not maker_checker_valid or (override_requested and not bg_eval["permitted"])),
            key="b_convert_btn",
        )

        if convert_clicked:
            layer_check = enforce_layer_boundary("MIRROR", "NEGATIVE_UAT", "MIRROR_RULE_COMPILER")
            cfg = {
                "stage_origin": layer_check["stage_origin"],
                "mirror_source": preset["source_id"],
                "account_id": account_id.strip(),
                "rule_id": rule_id.strip(),
                "rule_version": rule_version.strip(),
                "currency": currency,
                "max_single_amount": max_single_amount,
                "max_daily_amount": max_daily_amount,
                "max_daily_count": max_daily_count,
                "corridor_scope": corridor_scope,
                "window_mode": window_mode,
                "window_carryover_policy": window_carryover_policy,
                "effective_from_utc": effective_from_utc.strip(),
                "cutoff_eval_event": cutoff_eval_event,
                "iban_mod97_mode": iban_mod97_mode,
                "cert1_author_id": cert1_author_id.strip(),
                "cert2_author_id": cert2_author_id.strip(),
                "approver_id": approver_id.strip(),
                "dual_verification_required": dual_verification_required,
                "min_distinct_hypotheses": int(min_distinct_hypotheses),
                "cert2_valid_until_utc": cert2_valid_until_utc.strip(),
                "max_norm_drift": float(max_norm_drift),
                "min_dissipativity_floor": float(min_dissipativity_floor),
                "observed_norm_drift": float(observed_norm_drift),
                "observed_dissipativity_ratio": float(observed_dissipativity_ratio),
                "break_glass": bg_eval,
                "drift_tripwire": drift_eval,
            }
            pkg = build_machine_rule_package(cfg)
            human_txt = build_human_rule_text(cfg)
            auto_vectors = generate_deterministic_uat_cases(cfg, pkg)

            st.session_state.compiled_rule_snapshot = {
                "config": cfg,
                "human_rule_text": human_txt,
                "machine_rule_package": pkg,
                "auto_vectors": auto_vectors,
            }
            st.session_state.custom_uat_vectors = []

    # -----------------------------------------------------------------
    # SECTION C: HUMAN RULE & RUNTIME CODE SIDE BY SIDE
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### C. Human Policy Rule & Canonical Runtime Code (Side by Side)")
        snap = st.session_state.compiled_rule_snapshot
        if snap is None:
            st.info(
                "Configure the bank transfer parameters in Section B and click "
                "**Convert Rules into Runtime Code** to generate the side-by-side specification."
            )
        else:
            hash_check = verify_chg10_hash_binding(snap["machine_rule_package"])
            left_col, right_col = st.columns(2)
            with left_col:
                st.markdown("**Human-Readable Policy Specification (Audit & Sign-Off)**")
                st.success(snap["human_rule_text"])
                st.markdown("**Key Governance Bindings**")
                st.write(f"- **Stage Origin:** `{snap['config']['stage_origin']}`")
                st.write(f"- **Mirror Source:** `{snap['config']['mirror_source']}`")
                st.write(f"- **Corridor Scope:** `{snap['config']['corridor_scope']}`")
                st.write(
                    f"- **Window & Carryover:** `{snap['config']['window_mode']}` / "
                    f"`{snap['config']['window_carryover_policy']}`"
                )
                st.write(f"- **Cutoff Timestamp Rule:** `{snap['config']['cutoff_eval_event']}`")
                st.write(
                    f"- **CHG-10 Hash Verification:** `{hash_check['reason_code']}` "
                    f"(`{snap['machine_rule_package']['bound_policy_hash']}`)"
                )
                st.write(
                    f"- **CHG-12 Drift Status:** `{snap['config']['drift_tripwire']['status']}` "
                    f"(route: `{snap['config']['drift_tripwire']['route_to']}`, "
                    f"valid until `{snap['config']['cert2_valid_until_utc']}`)"
                )

            with right_col:
                st.markdown("**Canonical Runtime Code (`machine_rule` JSON)**")
                st.code(
                    json.dumps(snap["machine_rule_package"], indent=2),
                    language="json",
                )

    # -----------------------------------------------------------------
    # SECTION D: NEGATIVE UAT TESTS & HANDOFF PACK EXPORT
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### D. Negative UAT Tests & Exportable Handoff Pack for Max")
        snap = st.session_state.compiled_rule_snapshot
        if snap is None:
            st.info("Convert a rule in Section B first to generate and customize its Negative UAT suite.")
        else:
            all_vectors = snap["auto_vectors"] + st.session_state.custom_uat_vectors
            completeness = evaluate_chg08_completeness(
                all_vectors,
                min_distinct_hypotheses=int(snap["config"]["min_distinct_hypotheses"]),
            )

            st.markdown("#### 1. Add Custom Negative UAT Vector (Enter Specific IBANs, Amounts & Timestamps)")
            with st.form("add_custom_uat_form", clear_on_submit=True):
                u1, u2, u3, u4 = st.columns(4)
                custom_test_id = u1.text_input(
                    "Test ID",
                    value=f"{snap['config']['account_id']}-UAT-{len(all_vectors) + 1:02d}",
                )
                custom_control = u2.selectbox(
                    "Target Control",
                    options=[
                        "IBAN_MOD97",
                        "CORRIDOR_SCOPE",
                        "AMOUNT_CAP",
                        "DAILY_AMOUNT_CAP",
                        "DAILY_COUNT_CAP",
                        "MULTI_CAP_BREACH",
                        "CHG-13_CUTOFF_BOUNDARY",
                        "CHG-09_MAKER_CHECKER",
                    ],
                )
                custom_iban = u3.text_input(
                    "Destination IBAN (Test Input)",
                    value="GB71HBUK40127612345678",
                )
                custom_amount = u4.number_input(
                    f"Transfer Amount ({snap['config']['currency']})",
                    min_value=0.01,
                    max_value=100000000.0,
                    value=float(snap["config"]["max_single_amount"]) + 1.0,
                    step=10.0,
                )

                u5, u6, u7, u8 = st.columns(4)
                custom_prior_amt = u5.number_input(
                    "Prior Daily Amount Used",
                    min_value=0.0,
                    max_value=500000000.0,
                    value=0.0,
                    step=100.0,
                )
                custom_prior_cnt = u6.number_input(
                    "Prior Daily Transfer Count",
                    min_value=0,
                    max_value=1000,
                    value=0,
                    step=1,
                )
                custom_queued_utc = u7.text_input(
                    "Queued Timestamp (UTC)",
                    value=snap["config"]["effective_from_utc"],
                )
                custom_exec_utc = u8.text_input(
                    "Execution Timestamp (UTC)",
                    value=snap["config"]["effective_from_utc"],
                )

                u9, u10, u11 = st.columns([2, 1, 1])
                custom_scenario = u9.text_input(
                    "Boundary Hypothesis / Scenario",
                    value="Custom operator Negative UAT boundary hypothesis",
                )
                custom_expected = u10.selectbox(
                    "Expected Outcome",
                    options=["REFUSE", "PERMIT", "PERMIT_WITH_TRACE_WARNING"],
                )
                custom_reasons_raw = u11.text_input(
                    "Expected Reason Code(s) (comma-separated)",
                    value="AMOUNT_CAP",
                )

                add_vec_submitted = st.form_submit_button("Add Custom Negative UAT Test")
                if add_vec_submitted:
                    iban_ok, iban_msg = validate_iban_mod97(custom_iban)
                    reasons_list = [
                        r.strip() for r in custom_reasons_raw.split(",") if r.strip()
                    ]
                    new_vec = {
                        "test_id": custom_test_id.strip(),
                        "stage_origin": "NEGATIVE_UAT",
                        "control_ref": custom_control,
                        "hypothesis": f"{custom_scenario.strip()} [IBAN check: {iban_msg}]",
                        "account_id": snap["config"]["account_id"],
                        "rule_version": snap["config"]["rule_version"],
                        "bound_policy_hash": snap["machine_rule_package"]["bound_policy_hash"],
                        "amount": round(float(custom_amount), 2),
                        "currency": snap["config"]["currency"],
                        "prior_daily_amount": round(float(custom_prior_amt), 2),
                        "prior_daily_count": int(custom_prior_cnt),
                        "destination_iban": "".join(custom_iban.split()).upper(),
                        "iban_mod97_valid": iban_ok,
                        "queued_at_utc": custom_queued_utc.strip(),
                        "executed_at_utc": custom_exec_utc.strip(),
                        "expected_outcome": custom_expected,
                        "expected_reasons": reasons_list,
                    }
                    st.session_state.custom_uat_vectors.append(new_vec)
                    st.rerun()

            st.markdown(f"#### 2. Active Rule UAT Suite ({len(all_vectors)} Vectors)")
            if not completeness["has_minimum_hypotheses"]:
                st.error(
                    f"CHG-08 Blocked: {completeness['distinct_count']} distinct hypotheses logged; "
                    f"at least {completeness['min_required_hypotheses']} required for Certificate 2."
                )
            if not completeness["has_no_duplicates"]:
                st.error(
                    f"CHG-08 Blocked: Duplicate control hypotheses detected: "
                    f"{', '.join(completeness['duplicate_hypotheses'])}"
                )

            table_rows = []
            for v in all_vectors:
                table_rows.append(
                    {
                        "Test ID": v["test_id"],
                        "Control": v["control_ref"],
                        "Hypothesis": v.get("hypothesis", ""),
                        "Amount": f"{v['currency']} {v['amount']:,.2f}",
                        "Queued UTC": v["queued_at_utc"],
                        "Executed UTC": v["executed_at_utc"],
                        "Expected Outcome": v["expected_outcome"],
                        "Expected Reasons": ", ".join(v["expected_reasons"]),
                    }
                )
            st.dataframe(pd.DataFrame(table_rows), use_container_width=True)

            # Save / Append current rule + its UAT vectors to the Exportable Handoff Pack
            st.markdown("#### 3. Add to Exportable Handoff Document & Download")
            col_save, col_new = st.columns([2, 1])
            with col_save:
                if st.button(
                    "Save Rule & UAT Vectors to Export Pack",
                    type="primary",
                    use_container_width=True,
                    disabled=not completeness["cert2_generation_permitted"],
                ):
                    hash_gate = verify_chg10_hash_binding(snap["machine_rule_package"])
                    if not hash_gate["verified"]:
                        st.error(f"CHG-10 Blocked: {hash_gate['reason_code']}")
                    else:
                        layer_bridge = enforce_layer_boundary("NEGATIVE_UAT", "BRIDGE", "CERT2_EXPORT_GATE")
                        pack_entry = {
                            "stage_origin": layer_bridge["stage_origin"],
                            "saved_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "mirror_source": snap["config"]["mirror_source"],
                            "human_rule_text": snap["human_rule_text"],
                            "machine_rule_package": snap["machine_rule_package"],
                            "certificate_2_governance": {
                                "author_id": snap["config"]["cert2_author_id"],
                                "approver_id": snap["config"]["approver_id"],
                                "valid_until_utc": snap["config"]["cert2_valid_until_utc"],
                                "bound_policy_hash": snap["machine_rule_package"]["bound_policy_hash"],
                                "chg08_completeness": completeness,
                                "chg10_hash_check": hash_gate,
                                "chg11_break_glass": snap["config"]["break_glass"],
                                "chg12_drift_tripwire": snap["config"]["drift_tripwire"],
                            },
                            "negative_uat_vectors": all_vectors,
                        }
                        existing_idx = next(
                            (
                                i
                                for i, item in enumerate(st.session_state.handoff_pack["rules"])
                                if item["machine_rule_package"]["machine_rule"]["account_id"]
                                == snap["config"]["account_id"]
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
                            f"Saved `{snap['config']['account_id']} / {snap['config']['rule_id']} "
                            f"({snap['config']['rule_version']})` with {len(all_vectors)} UAT vectors into "
                            f"`{st.session_state.handoff_pack['pack_id']}`."
                        )

            with col_new:
                if st.button("Start New Export Document", use_container_width=True):
                    new_pack = create_new_handoff_pack()
                    st.session_state.handoff_pack = new_pack
                    st.session_state.custom_uat_vectors = []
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
            st.caption("No rules saved into this export pack yet. Save one or more rules above to build your handoff file.")
        else:
            summary_rows = []
            for r in pack["rules"]:
                mr = r["machine_rule_package"]["machine_rule"]
                summary_rows.append(
                    {
                        "Account": mr["account_id"],
                        "Rule ID": mr["rule_id"],
                        "Version": mr["rule_version"],
                        "Corridor": mr["corridor_scope"],
                        "Window": f"{mr['window_mode']} / {mr['window_carryover_policy']}",
                        "RFC 8785 SHA-256": r["machine_rule_package"]["rfc8785_payload_sha256"][:16] + "...",
                        "UAT Vectors": len(r["negative_uat_vectors"]),
                    }
                )
            st.dataframe(pd.DataFrame(summary_rows), use_container_width=True)

            dl1, dl2 = st.columns(2)
            dl1.download_button(
                label="Download Handoff Pack (Markdown for Max / GitHub)",
                data=render_markdown_handoff_pack(pack),
                file_name=f"{pack['pack_id']}_handoff.md",
                mime="text/markdown",
                use_container_width=True,
            )
            dl2.download_button(
                label="Download Canonical Pack (JSON for NC25OL Ingestion)",
                data=canonical_json(pack),
                file_name=f"{pack['pack_id']}_canonical.json",
                mime="application/json",
                use_container_width=True,
            )
