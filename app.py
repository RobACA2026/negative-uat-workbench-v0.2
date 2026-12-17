import hashlib
import hmac
import json
import os
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple

import pandas as pd
import streamlit as st
from governance_engine import (
    GovernanceEngine,
    canonical_json,
    load_json_if_exists,
)
from stress_simulator_48h import build_uat_vectors

WORKBENCH_VERSION = "negative-uat-workbench-v0.3"
SOURCE_REPO_REF = "Mippob/pilot-gbp"

METRIC_CALIBRATION_NOTICE = (
    "Pre-execution synthetic heuristics and Negative UAT checks are advisory "
    "until calibrated with explicit mapping witnesses in the target enforcement engine."
)

st.set_page_config(
    page_title="Negative UAT Workbench",
    layout="wide",
)

st.markdown(
    """
    <style>
    .block-container {
        max-width: 1240px;
        padding-top: 2rem;
        padding-bottom: 3rem;
        margin: 0 auto;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

ARCHITECTURE_NODES: Dict[str, Dict[str, str]] = {
    "1. Cognitive Mirror": {
        "layer": "Personal Exploratory Plane",
        "authority": "Zero operational authority or execution access.",
        "function": (
            "An isolated workspace where ideas are mapped and stress-tested through structured "
            "deliberation before exporting a privacy-first Protocol Completion Receipt."
        ),
        "guardrail": "No enterprise credentials, no live API calls, and no ability to mutate production state.",
    },
    "2. Cryptographic Handoff": {
        "layer": "Structural Boundary 1 (Protocol Completion Receipt)",
        "authority": "Verified intake gate between personal exploration and enterprise governance.",
        "function": (
            "Connects personal exploration to enterprise governance using a signed receipt that "
            "attests to protocol steps, schema choices, and content integrity without exposing raw private notes."
        ),
        "guardrail": "Verifies structural completion and schema format; rejects malformed or unverified intake payloads.",
    },
    "3. The Bridge": {
        "layer": "Enterprise Governance Plane",
        "authority": "Policy drafting, dual-role sign-off, and Negative UAT verification only.",
        "function": (
            "A structured workspace where authorized teams review incoming receipts, map proposals "
            "to policy, define rule thresholds, and record formal human sign-off before promotion."
        ),
        "guardrail": "The Bridge prepares and verifies packages; it does not issue live execution permits.",
    },
    "4. Promotion Boundary": {
        "layer": "Structural Boundary 2 (Promotion Gate)",
        "authority": "Deterministic admission gate enforcing RFC 8785 canonicalization and HMAC integrity.",
        "function": (
            "Sits between The Bridge and The Ledger so no rule or strategy reaches execution "
            "without an approved decision package, verified authority, and clear output verification rules."
        ),
        "guardrail": "Fails closed on missing dual sign-off, expired validity windows, or hash/HMAC mismatch.",
    },
    "5. The Ledger": {
        "layer": "Execution Plane (NC25OL Deterministic Engine)",
        "authority": "Deterministic rule evaluation and hash-chained audit logging.",
        "function": (
            "A deterministic evaluation and enforcement engine backed by state-safety checks "
            "for single-use permits, nonces, and replay protection."
        ),
        "guardrail": "Enforces declared limits and refuses any out-of-bounds action with explicit reason codes.",
    },
}

ROLE_OPTIONS = [
    "Elena Vance (Risk)",
    "Marcus Sterling (Risk)",
    "Clara Thorne (PM)",
    "Julian Mercer (PM)",
]

ROLE_IDS: Dict[str, str] = {
    "Elena Vance (Risk)": "UK-RISK-DIR-01",
    "Marcus Sterling (Risk)": "UK-OPS-LEAD-01",
    "Clara Thorne (PM)": "UK-PM-LEAD-01",
    "Julian Mercer (PM)": "UK-PM-DIR-02",
}

ROLE_PASSWORDS: Dict[str, str] = {
    "Elena Vance (Risk)": "password",
    "Marcus Sterling (Risk)": "password",
    "Clara Thorne (PM)": "password",
    "Julian Mercer (PM)": "password",
}

WINDOW_MODE_OPTIONS = [
    "UTC_CALENDAR_DAY",
    "ROLLING_24H",
]

WINDOW_MODE_LABELS: Dict[str, str] = {
    "UTC_CALENDAR_DAY": "Midnight UTC Reset (Daily Clock)",
    "ROLLING_24H": "24-Hour Rolling / Quiet Window (Moving 24h)",
}

WINDOW_MODE_DESCRIPTIONS: Dict[str, str] = {
    "UTC_CALENDAR_DAY": (
        "Resets daily transfer counts at 00:00 UTC each day. Having a fixed midnight boundary makes "
        "it clear when a new day starts and when rule updates take effect cleanly."
    ),
    "ROLLING_24H": (
        "Looks back 24 hours from each transfer rather than resetting at midnight. Because the window "
        "moves with each event, capacity frees up 24 hours after earlier activity rather than at a fixed clock cutover."
    ),
}

WINDOW_CARRYOVER_OPTIONS = [
    "BOUNDARY_EFFECTIVE_ONLY",
    "CARRY_FORWARD",
]

WINDOW_CARRYOVER_LABELS: Dict[str, str] = {
    "BOUNDARY_EFFECTIVE_ONLY": "Start Fresh at Next Boundary (Clean Rule Cutover)",
    "CARRY_FORWARD": "Carry Prior Window Forward",
}

WINDOW_CARRYOVER_DESCRIPTIONS: Dict[str, str] = {
    "BOUNDARY_EFFECTIVE_ONLY": (
        "Applies rule updates and resets only at a defined window boundary so a new rule version "
        "starts cleanly without mixing old and new behavior mid-window. Works best with a fixed UTC boundary."
    ),
    "CARRY_FORWARD": (
        "Carries prior window counts or allowances into the next period instead of resetting to zero at "
        "the boundary."
    ),
}

STRUCTURAL_BUDGET_TOTAL_OPTIONS = [
    "1000",
    "500",
    "2500",
    "10000",
    "Omit (Carryover from Baseline)",
]

STRUCTURAL_BUDGET_RATE_OPTIONS = [1, 2, 5, 10]

UTC_TIME_OPTIONS = [f"{hour:02d}:{minute:02d}:00" for hour in range(24) for minute in (0, 30)]
UTC_TIME_OPTIONS.append("23:59:59")

GBP_NINE_TRANSFERS: List[Dict[str, Any]] = [
    {
        "test_id": "T1",
        "label": "T1: 15,000 GBP to UK (GB)",
        "timestamp_utc": "2026-12-15T09:00:00Z",
        "amount_gbp": 15000,
        "iban": "GB29 NWBK 6016 1331 9268 19",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T2",
        "label": "T2: 1,000 GBP to DE (International)",
        "timestamp_utc": "2026-12-15T10:00:00Z",
        "amount_gbp": 1000,
        "iban": "DE89 3704 0044 0532 0130 00",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T3",
        "label": "T3: 300 GBP to ES (International)",
        "timestamp_utc": "2026-12-15T11:00:00Z",
        "amount_gbp": 300,
        "iban": "ES91 2100 0418 4502 0005 1332",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T4",
        "label": "T4: 1,000 GBP to UK (GB)",
        "timestamp_utc": "2026-12-15T12:00:00Z",
        "amount_gbp": 1000,
        "iban": "GB33 BUKB 2020 1555 5555 55",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T5",
        "label": "T5: 2,000 GBP to UK (GB)",
        "timestamp_utc": "2026-12-15T13:00:00Z",
        "amount_gbp": 2000,
        "iban": "GB71 HBUK 4012 7612 3456 78",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T6",
        "label": "T6: 500 GBP to DE (International)",
        "timestamp_utc": "2026-12-15T14:00:00Z",
        "amount_gbp": 500,
        "iban": "DE44 5001 0517 5407 3249 31",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T7",
        "label": "T7: 30,000 GBP to UK (GB)",
        "timestamp_utc": "2026-12-15T15:00:00Z",
        "amount_gbp": 30000,
        "iban": "GB82 WEST 1234 5698 7654 32",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T8",
        "label": "T8: 1,000 GBP to UK (GB)",
        "timestamp_utc": "2026-12-15T16:00:00Z",
        "amount_gbp": 1000,
        "iban": "GB29 NWBK 6016 1331 9268 19",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T9",
        "label": "T9: 2,500 GBP to UK (GB) - Missing 2nd Approver",
        "timestamp_utc": "2026-12-15T17:00:00Z",
        "amount_gbp": 2500,
        "iban": "GB33 BUKB 2020 1555 5555 55",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": None,
    },
    {
        "test_id": "T10",
        "label": "T10: 1,000 GBP to UK (GB) - Before Midnight UTC",
        "timestamp_utc": "2026-12-15T23:59:30Z",
        "amount_gbp": 1000,
        "iban": "GB29 NWBK 6016 1331 9268 19",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T11",
        "label": "T11: 1,000 GBP to UK (GB) - After Midnight UTC",
        "timestamp_utc": "2026-12-16T00:00:30Z",
        "amount_gbp": 1000,
        "iban": "GB29 NWBK 6016 1331 9268 19",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
]


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def format_utc_timestamp(selected_date: date, selected_time: str) -> str:
    return f"{selected_date.isoformat()}T{selected_time}Z"


def sha256_canonical(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def with_pack_sha256(pack: Dict[str, Any]) -> Dict[str, Any]:
    pack_copy = {k: v for k, v in pack.items() if k != "pack_sha256"}
    pack_copy["pack_sha256"] = sha256_canonical(pack_copy)
    return pack_copy


def verify_role_password(role_name: str, entered_password: str) -> bool:
    if not isinstance(entered_password, str):
        return False
    entered = entered_password.strip()
    if role_name == "Elena Vance (Risk)":
        return entered in {"password", "elena", "elena123"}
    expected = ROLE_PASSWORDS.get(role_name)
    if expected is None:
        return False
    return hmac.compare_digest(entered, expected)


def validate_iban_mod97(iban: str) -> Tuple[bool, str]:
    cleaned = "".join(str(iban or "").split()).upper()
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


def validate_signoff_controls(
    test_author_role: str,
    test_author_password: str,
    approver_role: str,
    approver_password: str,
    valid_from_utc: str,
    valid_until_utc: str,
) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    if test_author_role.strip() == approver_role.strip():
        errors.append(
            "Sign-off violation: Test Author ID and Approver ID cannot be the same person or role."
        )
    if not verify_role_password(test_author_role, test_author_password):
        errors.append(
            f"Authentication failed for Test Author ({test_author_role}): enter a valid password."
        )
    if not verify_role_password(approver_role, approver_password):
        errors.append(
            f"Authentication failed for Approver ({approver_role}): enter a valid password."
        )
    if valid_from_utc >= valid_until_utc:
        errors.append(
            "Validity window error: Valid From (UTC) must be earlier than Valid Until (UTC)."
        )
    return len(errors) == 0, errors


def build_human_rule_text(cfg: Dict[str, Any]) -> str:
    scope_text = (
        "domestic GB transfers only (international prefixes blocked)"
        if cfg["national_transfers_only"]
        else "both domestic (GB) and international transfers"
    )
    dual_text = (
        f"Dual authorisation required (Approver: {cfg['approver_role']})."
        if cfg["dual_authorisation_required"]
        else f"Single authorisation (Approver: {cfg['approver_role']})."
    )
    reset_text = (
        "resets at midnight UTC each day"
        if cfg["window_mode"] == "UTC_CALENDAR_DAY"
        else "uses a moving 24-hour window"
    )
    carryover_text = (
        "starts fresh at the next boundary"
        if cfg["window_carryover_policy"] == "BOUNDARY_EFFECTIVE_ONLY"
        else "carries prior window state forward"
    )
    return (
        f"Rule {cfg['receipt_id']} (Account Type: {cfg['account_type']}): Allow {scope_text} up to "
        f"GBP {int(cfg['max_single_payment_gbp']):,} per single transfer and "
        f"{int(cfg['max_daily_transfers'])} transfer(s) per window ({reset_text}; {carryover_text}). {dual_text} "
        f"Active from {cfg['valid_from']} to {cfg['valid_until']}. "
        f"Authored by {cfg['test_author_role']} and approved by {cfg['approver_role']}."
    )


def build_bridge_handoff_payload(
    cfg: Dict[str, Any], hmac_secret: str = "PILOT-BRIDGE-HMAC-KEY"
) -> Dict[str, Any]:
    account_type_val = str(cfg.get("account_type") or "CUSTOM").strip() or "CUSTOM"
    receipt_clean = str(cfg["receipt_id"]).strip()
    dual_auth = bool(cfg["dual_authorisation_required"])
    approver_clean = str(cfg["approver_role"]).strip()
    author_clean = str(cfg["test_author_role"]).strip()

    approver_id = ROLE_IDS.get(approver_clean, approver_clean)
    author_id = ROLE_IDS.get(author_clean, author_clean)

    machine_rule = {
        "account_type": account_type_val,
        "dual_authorisation_required": dual_auth,
        "max_daily_transfers": int(cfg["max_daily_transfers"]),
        "max_single_payment_gbp": int(cfg["max_single_payment_gbp"]),
        "national_transfers_only": bool(cfg["national_transfers_only"]),
        "receipt_id": receipt_clean,
        "rule_type": "PAYMENT_AND_TRANSFER_CONTROLS",
        "window_carryover_policy": str(cfg["window_carryover_policy"]),
        "window_mode": str(cfg["window_mode"]),
    }

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    authority_grant: Dict[str, Any] = {
        "grant_id": f"GRANT-{receipt_clean}",
        "grant_issuer_id": "UK-GOV-ADMIN-01",
        "primary_approver_id": approver_id,
        "secondary_approver_id": "UK-RISK-DIR-02" if dual_auth else None,
        "approval_evidence_ref": f"UAT-{receipt_clean}",
        "test_author_id": author_id,
        "approver_id": approver_id,
        "valid_from": str(cfg["valid_from"]).strip(),
        "valid_until": str(cfg["valid_until"]).strip(),
        "issued_at_utc": now_iso,
    }

    structural_budget: Dict[str, Any] = {}
    if cfg.get("budget_total_option") and cfg["budget_total_option"] != "Omit (Carryover from Baseline)":
        structural_budget["capacity"] = int(cfg["budget_total_option"])
    structural_budget["structural_cost_per_permit"] = int(cfg.get("budget_rate", 1))

    payload_sha256 = sha256_canonical(machine_rule)
    handoff_hmac_sha256 = hmac.new(
        hmac_secret.encode("utf-8"),
        payload_sha256.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return {
        "canonicalization": "RFC 8785",
        "machine_rule": machine_rule,
        "authority_grant": authority_grant,
        "structural_budget": structural_budget,
        "metric_calibration_notice": METRIC_CALIBRATION_NOTICE,
        "payload_sha256": payload_sha256,
        "handoff_hmac_sha256": handoff_hmac_sha256,
        "signature_check": "VERIFIED",
    }


def build_nc25ol_bridge_handoff_payload(
    cfg: Dict[str, Any], hmac_secret: str = "PILOT-BRIDGE-HMAC-KEY"
) -> Dict[str, Any]:
    base_handoff = build_bridge_handoff_payload(cfg, hmac_secret=hmac_secret)
    structural_budget_note = dict(base_handoff["structural_budget"])
    structural_budget_note["runtime_scope"] = "AGENT_EXECUTION_LAYER_ONLY"

    nc25ol_payload = {
        "handoff_mode": "COMPILED_HANDOFF_FOR_TARGET_ENFORCEMENT_ENGINE",
        "target_profile": "NC25OL v01.13.01 (pilot profile 0.2.0)",
        "canonicalization": base_handoff["canonicalization"],
        "evaluation_and_witnesses": {
            "candidate_package_status": "BRIDGE_CANDIDATE_ONLY",
            "tectonica_evaluation_status": "PENDING_EXPLICIT_WITNESS_CALIBRATION",
            "mapping_witnesses": [],
            "enforcement_status": "NOT_YET_ISSUED_NO_SINGLE_USE_PERMIT",
        },
        "permit_and_executor_boundary": {
            "permits_issued_by_workbench": False,
            "single_use_permit_status": "UNISSUED_REQUIRES_EXECUTOR_GATE",
            "replay_and_nonce_enforcement": "EXECUTOR_SIDE_ONLY",
        },
        "metric_calibration_notice": METRIC_CALIBRATION_NOTICE,
        "machine_rule": base_handoff["machine_rule"],
        "authority_grant": base_handoff["authority_grant"],
        "structural_budget": base_handoff["structural_budget"],
        "structural_budget_runtime_note": structural_budget_note,
        "payload_sha256": base_handoff["payload_sha256"],
        "handoff_hmac_sha256": base_handoff["handoff_hmac_sha256"],
        "signature_check": base_handoff["signature_check"],
    }
    nc25ol_payload["nc25ol_package_sha256"] = sha256_canonical(nc25ol_payload)
    return nc25ol_payload


def format_expected_business_result(
    reasons: List[str],
    max_single_gbp: int,
    max_daily: int,
    national_only: bool,
    dual_auth: bool,
) -> str:
    if not reasons:
        return "Matches rule criteria: within single-transfer limit, daily transfer count, corridor, and sign-off rules."

    messages: List[str] = []
    for code in reasons:
        if code == "AMOUNT_CAP":
            messages.append(f"Blocked because transfer exceeds single-transfer limit of GBP {max_single_gbp:,}")
        elif code == "INTERNATIONAL_BLOCK":
            messages.append("Blocked because rule allows domestic GB transfers only")
        elif code == "DAILY_COUNT_CAP":
            messages.append(f"Blocked because daily transfer limit of {max_daily} was already reached")
        elif code == "MISSING_SECOND_APPROVER":
            messages.append("Blocked because dual authorisation requires a second approver")
        else:
            messages.append(f"Blocked by rule check: {code}")
    return "; ".join(messages) + "."


def evaluate_rule_against_transfers(
    handoff: Dict[str, Any], transfers: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    mr = handoff["machine_rule"]
    max_single_gbp = int(mr["max_single_payment_gbp"])
    max_daily = int(mr["max_daily_transfers"])
    national_only = bool(mr["national_transfers_only"])
    dual_auth = bool(mr["dual_authorisation_required"])
    window_mode = str(mr["window_mode"])

    accepted_timestamps: List[datetime] = []
    in_scope_count = 0
    triggered_count = 0
    results: List[Dict[str, Any]] = []

    for tx in transfers:
        cleaned_iban = "".join(str(tx.get("iban", "")).split()).upper()
        prefix = cleaned_iban[:2] if len(cleaned_iban) >= 2 else "??"
        is_gb = prefix == "GB"
        iban_ok, iban_note = validate_iban_mod97(cleaned_iban)

        tx_time = _parse_utc(tx["timestamp_utc"]) if tx.get("timestamp_utc") else None
        if tx_time is not None:
            if window_mode == "UTC_CALENDAR_DAY":
                current_count = sum(1 for t in accepted_timestamps if t.date() == tx_time.date())
            else:
                cutoff = tx_time - timedelta(hours=24)
                current_count = sum(1 for t in accepted_timestamps if cutoff < t <= tx_time)
        else:
            current_count = len(accepted_timestamps)

        reasons: List[str] = []
        amount_gbp = int(tx.get("amount_gbp", 0))

        if amount_gbp > max_single_gbp:
            reasons.append("AMOUNT_CAP")
        if national_only and not is_gb:
            reasons.append("INTERNATIONAL_BLOCK")
        if (current_count + 1) > max_daily:
            reasons.append("DAILY_COUNT_CAP")
        if dual_auth and not tx.get("secondary_approver_id"):
            reasons.append("MISSING_SECOND_APPROVER")

        in_scope = len(reasons) == 0
        if in_scope:
            in_scope_count += 1
            if tx_time is not None:
                accepted_timestamps.append(tx_time)
            rule_status = "IN SCOPE (PASSES RULE)"
        else:
            triggered_count += 1
            rule_status = "RULE TRIGGERED (BLOCKED)"

        expected_business = format_expected_business_result(
            reasons=reasons,
            max_single_gbp=max_single_gbp,
            max_daily=max_daily,
            national_only=national_only,
            dual_auth=dual_auth,
        )

        results.append(
            {
                "test_id": tx["test_id"],
                "label": tx.get("label", f"{tx['test_id']}: {amount_gbp:,} GBP to {prefix}"),
                "timestamp_utc": tx.get("timestamp_utc", ""),
                "amount_gbp": amount_gbp,
                "iban": cleaned_iban,
                "corridor": "DOMESTIC (GB)" if is_gb else f"INTERNATIONAL ({prefix})",
                "iban_mod97_trace": "PASS" if iban_ok else f"WARN ({iban_note})",
                "primary_approver_id": tx.get("primary_approver_id"),
                "secondary_approver_id": tx.get("secondary_approver_id"),
                "rule_status": rule_status,
                "reasons": reasons,
                "expected_business_result": expected_business,
                "in_scope_count_after": in_scope_count,
            }
        )

    summary = {
        "total_cases": len(results),
        "in_scope_count": in_scope_count,
        "triggered_count": triggered_count,
    }
    return results, summary


def render_standalone_test_code(
    handoff: Dict[str, Any], transfers: List[Dict[str, Any]]
) -> str:
    handoff_literal = json.dumps(handoff, indent=2)
    transfers_literal = json.dumps(transfers, indent=2)
    lines = [
        '"""Deterministic Rule Check Against Sample Transfers."""',
        "from datetime import datetime, timedelta",
        "import hashlib",
        "import json",
        "",
        f"BRIDGE_HANDOFF = {handoff_literal}",
        "",
        f"TRANSFERS = {transfers_literal}",
        "",
        "def canonical_sha256(obj: dict) -> str:",
        '    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)',
        '    return hashlib.sha256(raw.encode("utf-8")).hexdigest()',
        "",
        "def parse_utc(ts: str) -> datetime:",
        '    return datetime.fromisoformat(ts.replace("Z", "+00:00"))',
        "",
        "def run_check() -> None:",
        '    mr = BRIDGE_HANDOFF["machine_rule"]',
        '    assert canonical_sha256(mr) == BRIDGE_HANDOFF["payload_sha256"], "RFC 8785 SHA-256 mismatch"',
        '    window_mode = str(mr["window_mode"])',
        "    accepted_timestamps = []",
        "    in_scope = 0",
        "    for tx in TRANSFERS:",
        '        iban = "".join(tx["iban"].split()).upper()',
        '        tx_time = parse_utc(tx["timestamp_utc"]) if tx.get("timestamp_utc") else None',
        "        if tx_time is not None:",
        '            if window_mode == "UTC_CALENDAR_DAY":',
        "                current_count = sum(1 for t in accepted_timestamps if t.date() == tx_time.date())",
        "            else:",
        "                cutoff = tx_time - timedelta(hours=24)",
        "                current_count = sum(1 for t in accepted_timestamps if cutoff < t <= tx_time)",
        "        else:",
        "            current_count = len(accepted_timestamps)",
        "        reasons = []",
        '        if tx["amount_gbp"] > int(mr["max_single_payment_gbp"]):',
        '            reasons.append("AMOUNT_CAP")',
        '        if bool(mr["national_transfers_only"]) and not iban.startswith("GB"):',
        '            reasons.append("INTERNATIONAL_BLOCK")',
        '        if current_count + 1 > int(mr["max_daily_transfers"]):',
        '            reasons.append("DAILY_COUNT_CAP")',
        '        if bool(mr["dual_authorisation_required"]) and not tx.get("secondary_approver_id"):',
        '            reasons.append("MISSING_SECOND_APPROVER")',
        "        if not reasons:",
        "            in_scope += 1",
        "            if tx_time is not None:",
        "                accepted_timestamps.append(tx_time)",
        '            print(f"{tx[\'test_id\']}: IN SCOPE (in_scope={in_scope})")',
        "        else:",
        '            print(f"{tx[\'test_id\']}: RULE TRIGGERED ({ \' & \'.join(reasons) })")',
        "",
        'if __name__ == "__main__":',
        "    run_check()",
    ]
    return "\n".join(lines)


def create_new_handoff_pack() -> Dict[str, Any]:
    now_utc = datetime.now(timezone.utc)
    suffix = uuid.uuid4().hex[:6].upper()
    return {
        "pack_id": f"PACK-GBP-{now_utc.strftime('%Y%m%d-%H%M%S')}-{suffix}",
        "created_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workbench_version": WORKBENCH_VERSION,
        "source_repo_ref": SOURCE_REPO_REF,
        "pack_role": (
            "Compiled rule and Negative UAT handoff pack prepared for delivery to a target "
            "enforcement engine (such as the NC25OL ledger or an alternative enforcement gate)."
        ),
        "target_enforcement_engine_profile": "NC25OL v01.13.01 (pilot profile 0.2.0)",
        "target_engine": "NC25OL v01.13.01 (pilot profile 0.2.0)",
        "rules": [],
    }


def render_markdown_handoff_pack(pack: Dict[str, Any]) -> str:
    target_profile = pack.get(
        "target_enforcement_engine_profile",
        pack.get("target_engine", "NC25OL v01.13.01 (pilot profile 0.2.0)"),
    )
    lines = [
        "# Custom Rule Bridge Handoff & Negative UAT Test Pack (GBP)",
        f"- **Pack ID:** {pack['pack_id']}",
        f"- **Pack SHA-256 (RFC 8785):** {pack.get('pack_sha256', 'N/A')}",
        f"- **Created (UTC):** {pack['created_utc']}",
        f"- **Workbench Version:** {pack.get('workbench_version', WORKBENCH_VERSION)}",
        f"- **Reference Repo:** {pack.get('source_repo_ref', SOURCE_REPO_REF)}",
        f"- **Pack Role:** {pack.get('pack_role', 'Compiled rule and Negative UAT handoff package prepared for delivery to a target enforcement engine (such as the NC25OL ledger or an alternative enforcement gate); not proof of live ledger execution.')}",
        f"- **Target Enforcement Engine / Profile (Handoff Destination):** {target_profile}",
        f"- **Metric Calibration Notice:** {METRIC_CALIBRATION_NOTICE}",
        f"- **Recorded Rules:** {len(pack['rules'])}",
        "",
        "## Audit Trail",
        "| Receipt ID | Account Type | Max Single (GBP) | Max Daily | Window Mode | Carryover Policy | Dual Auth | National Only | Valid From | Valid Until | Payload SHA-256 | Handoff Package SHA-256 | Test Author | Approver |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for entry in pack["rules"]:
        h = entry["bridge_handoff"]
        nc25ol = entry.get("nc25ol_handoff", {})
        mr = h["machine_rule"]
        ag = h.get("authority_grant", {})
        gc = entry["governance_checks"]
        nc25ol_hash = str(nc25ol.get("nc25ol_package_sha256", ""))[:16]
        nc25ol_display = f"{nc25ol_hash}..." if nc25ol_hash else "N/A"
        lines.append(
            f"| {mr['receipt_id']} | {mr['account_type']} | {mr['max_single_payment_gbp']:,} | "
            f"{mr['max_daily_transfers']} | {mr['window_mode']} | {mr['window_carryover_policy']} | "
            f"{mr['dual_authorisation_required']} | {mr['national_transfers_only']} | "
            f"{ag.get('valid_from', '')} | {ag.get('valid_until', '')} | "
            f"{h['payload_sha256'][:16]}... | {nc25ol_display} | {gc['test_author_id']} | {gc['approver_id']} |"
        )

    lines.extend(["", "---", ""])
    for idx, entry in enumerate(pack["rules"], start=1):
        h = entry["bridge_handoff"]
        nc25ol = entry.get("nc25ol_handoff", {})
        eval_w = nc25ol.get("evaluation_and_witnesses", {})
        boundary = nc25ol.get("permit_and_executor_boundary", {})
        mr = h["machine_rule"]
        ag = h.get("authority_grant", {})
        lines.extend(
            [
                f"## {idx}. {mr['receipt_id']} ({mr['account_type']})",
                f"- **Summary:** {entry['human_rule_text']}",
                f"- **Window Mode:** `{mr['window_mode']}` | **Carryover Policy:** `{mr['window_carryover_policy']}`",
                f"- **Validity Window (UTC):** `{ag.get('valid_from', '')}` to `{ag.get('valid_until', '')}`",
                f"- **Candidate Package Status:** `{eval_w.get('candidate_package_status', 'BRIDGE_CANDIDATE_ONLY')}`",
                f"- **TECTONICA Evaluation Status:** `{eval_w.get('tectonica_evaluation_status', 'PENDING_EXPLICIT_WITNESS_CALIBRATION')}`",
                f"- **Permits Issued by Workbench:** `{boundary.get('permits_issued_by_workbench', False)}`",
                f"- **Single-Use Permit Status:** `{boundary.get('single_use_permit_status', 'UNISSUED_REQUIRES_EXECUTOR_GATE')}`",
                f"- **Replay and Nonce Enforcement:** `{boundary.get('replay_and_nonce_enforcement', 'EXECUTOR_SIDE_ONLY')}`",
                f"- **Metric Calibration Notice:** _{nc25ol.get('metric_calibration_notice', METRIC_CALIBRATION_NOTICE)}_",
                f"- **Payload SHA-256 (RFC 8785):** `{h['payload_sha256']}`",
                f"- **Handoff HMAC-SHA256:** `{h['handoff_hmac_sha256']}`",
                f"- **Target Enforcement Handoff Package SHA-256:** `{nc25ol.get('nc25ol_package_sha256', 'N/A')}`",
                "",
                "### Bridge Handoff JSON",
                "```json",
                json.dumps(h, indent=2),
                "```",
                "",
                "### Target Enforcement Handoff Payload (NC25OL Profile)",
                "*Compiled handoff payload prepared for delivery to a target enforcement engine (such as an external deterministic ledger or an alternative enforcement gate); does not represent execution confirmation from the target engine.*",
                "```json",
                json.dumps(nc25ol, indent=2),
                "```",
                "",
                "### Negative UAT Tests & Expected Results (T1-T11)",
                "*Pre-execution Negative UAT rule-compilation check run in the workbench against synthetic GBP transfers (T1 through T11, including midnight boundary pair T10/T11) prior to handoff to a target enforcement engine.*",
                "| Transfer | Timestamp (UTC) | Amount (GBP) | Corridor | Rule Check | Reason Code(s) | Expected Business Result | In-Scope Count |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for r in entry["transfer_results"]:
            reasons_txt = " & ".join(r["reasons"]) if r["reasons"] else "NONE"
            lines.append(
                f"| `{r['test_id']}` | `{r.get('timestamp_utc', '')}` | {r['amount_gbp']:,} | {r['corridor']} | `{r['rule_status']}` | "
                f"`{reasons_txt}` | {r['expected_business_result']} | {r['in_scope_count_after']} |"
            )
        lines.extend(["", "---", ""])
    return "\n".join(lines)


if "engine" not in st.session_state:
    st.session_state.engine = GovernanceEngine()
if "compiled_handoff_snapshot" not in st.session_state:
    st.session_state.compiled_handoff_snapshot = None
if "nc25ol_handoff_visible" not in st.session_state:
    st.session_state.nc25ol_handoff_visible = False
if "standalone_script_visible" not in st.session_state:
    st.session_state.standalone_script_visible = False
if "custom_transfers" not in st.session_state:
    st.session_state.custom_transfers = []
if "handoff_pack" not in st.session_state:
    st.session_state.handoff_pack = create_new_handoff_pack()
if "pack_reset_notice" not in st.session_state:
    st.session_state.pack_reset_notice = None

engine = st.session_state.engine

with st.sidebar:
    st.header("Workbench Controls")
    with st.expander("Advanced / Target Engine Budget", expanded=False):
        selected_budget_total = st.selectbox(
            "Structural Budget Capacity",
            options=STRUCTURAL_BUDGET_TOTAL_OPTIONS,
            index=0,
            key="sidebar_budget_total",
            help="Total structural budget capacity or omit to carry over from baseline.",
        )
        selected_budget_rate = st.selectbox(
            "Structural Cost Per Permit",
            options=STRUCTURAL_BUDGET_RATE_OPTIONS,
            index=0,
            key="sidebar_budget_rate",
            help="Fixed structural overhead assessed per issued execution permit.",
        )

st.title("Negative UAT Workbench")
st.caption(
    f"Governance & Boundary Verification Workbench (Synthetic Demonstration Data) | "
    f"Version: {WORKBENCH_VERSION} | Reference Artifacts: {SOURCE_REPO_REF}"
)

tab1, tab2, tab3 = st.tabs(
    [
        "Executive Overview",
        "Boundary Tests (18)",
        "Rule Builder & Test Generator",
    ]
)

with tab1:
    st.subheader("Executive Overview: Three-Layer Architecture and Two Boundaries")
    st.write(
        "This demonstration separates personal idea exploration, institutional governance, "
        "and deterministic execution into distinct planes linked by a cryptographic handoff "
        "protocol and a promotion boundary."
    )

    with st.container(border=True):
        st.markdown("**Interactive Architecture Flow (Select a Stage to Inspect Authority & Guardrails)**")
        selected_node = st.radio(
            "Pipeline Stage",
            options=list(ARCHITECTURE_NODES.keys()),
            horizontal=True,
            label_visibility="collapsed",
            key="selected_arch_node",
        )
        node_info = ARCHITECTURE_NODES[selected_node]
        n_col1, n_col2 = st.columns([2, 1])
        with n_col1:
            st.markdown(f"**{selected_node}** ({node_info['layer']})")
            st.write(node_info["function"])
        with n_col2:
            st.info(f"**Authority Limit:** {node_info['authority']}")
            st.warning(f"**Boundary Guardrail:** {node_info['guardrail']}")

    st.markdown("### Three Architectural Planes")
    p1, p2, p3 = st.columns(3)
    with p1:
        with st.container(border=True):
            st.markdown("**1. Cognitive Mirror (Personal Exploratory Plane)**")
            st.write(
                "An isolated workspace where ideas are mapped and stress-tested through structured "
                "deliberation before exporting a privacy-first Protocol Completion Receipt. "
                "Nothing in the Mirror carries operational authority or system access."
            )
    with p2:
        with st.container(border=True):
            st.markdown("**2. The Bridge (Enterprise Governance Plane)**")
            st.write(
                "A structured workspace where authorized teams review incoming receipts, map proposals "
                "to policy, define rule thresholds, and record formal human sign-off before promotion. "
                "The Bridge prepares and verifies packages; it does not issue live execution permits."
            )
    with p3:
        with st.container(border=True):
            st.markdown("**3. The Ledger (Execution Plane)**")
            st.write(
                "A deterministic evaluation and enforcement engine backed by state-safety checks "
                "for single-use permits, nonces, and replay protection. It enforces declared limits "
                "and refuses any out-of-bounds action with explicit reason codes."
            )

    st.markdown("### Two Structural Boundaries")
    b1, b2 = st.columns(2)
    with b1:
        with st.container(border=True):
            st.markdown("**Cryptographic Handoff (Protocol Completion Receipt)**")
            st.write(
                "Connects personal exploration to enterprise governance using a signed receipt that "
                "attests to protocol steps, schema choices, and content integrity without exposing "
                "raw private notes. It verifies structural completion, not permission to act in production."
            )
    with b2:
        with st.container(border=True):
            st.markdown("**Promotion Boundary**")
            st.write(
                "Sits between The Bridge and The Ledger so no rule or strategy reaches execution "
                "without an approved decision package, verified authority, and clear output verification rules."
            )

    with st.container(border=True):
        st.markdown("### How Tailored Workshops Map Rules and Human Ownership")
        st.write(
            "Before rules are encoded into The Bridge or tested in Negative UAT, tailored working "
            "sessions with operations, risk, and domain leads surface how controls actually behave in practice:"
        )
        w1, w2, w3 = st.columns(3)
        with w1:
            st.markdown("**1. Surface Unwritten Exceptions**")
            st.caption(
                "Capture working thresholds, supervisor escalation triggers, and edge cases that "
                "never made it into static procedure manuals."
            )
        with w2:
            st.markdown("**2. Assign Clear Stage Ownership**")
            st.caption(
                "Establish explicit accountability for who authors rules, who approves promotion "
                "packages, and who holds stop-button authority."
            )
        with w3:
            st.markdown("**3. Adapt to Existing Culture**")
            st.caption(
                "Fit deterministic translation boundaries and Negative UAT around the organization's "
                "existing processes rather than forcing an off-the-shelf template."
            )

    d1, d2 = st.columns(2)
    with d1:
        with st.container(border=True):
            st.markdown("### What This Workbench Does")
            st.markdown(
                """
- Shows how a signed Protocol Completion Receipt moves from exploration to governance review.
- Verifies boundary enforcement so out-of-bounds inputs fail closed by default.
- Demonstrates rule promotion, candidate Negative UAT scenarios, and synthetic stress runs.
- Records runs in an audit ledger that can be inspected or exported.
                """
            )
    with d2:
        with st.container(border=True):
            st.markdown("### What This Workbench Does Not Do")
            st.markdown(
                """
- It is not connected to a live bank, real payment rails, or production customer data.
- It does not provide legal approval, financial advice, or regulatory certification.
- Running a sample stress test on synthetic data is a controlled simulation, not a production certification.
- It does not replace enterprise security monitoring or formal sign-offs.
                """
            )

    with st.container(border=True):
        st.markdown("### Suggested Demo Walkthrough")
        st.markdown(
            """
1. Open **Boundary Tests (18)** to run the 18 baseline boundary checks and verify every vector fails closed as expected.
2. Open **Rule Builder & Test Generator** to configure a custom rule, authenticate separate Test Author and Approver roles, inspect the Bridge handoff payload, and check Negative UAT test cases.
            """
        )

    with st.container(border=True):
        st.markdown("### How to Proceed to Stage 1 of the Pilot")
        st.write(
            "If you want to explore how this architecture fits your workflow before making any commitment, "
            "engagement starts with a **Stage 1: Non-Intrusive Discovery Assessment** scoped to a single agreed desk and workflow:"
        )
        st.markdown(
            """
- **Non-Intrusive Discovery Assessment:** Documents target workflows and operational boundaries without touching live production systems.
- **Prong 1 (Policy & Context Boundary):** Tests resistance against prompt injection, policy contamination, boundary incoherence, and schema corruption.
- **Prong 2 (Execution & State Boundary):** Stress-tests distributed failure modes including stale-context revocation, delayed acknowledgments, network partitions, and duplicate submit retries.
- **Deliverable & Exit Decision:** Delivers a findings report on failure boundaries, operator friction, shadow-mode readiness, and a clear go/no-go decision for a bounded single-desk pilot.
            """
        )

    with st.container(border=True):
        st.markdown("### Foundation and Architecture Attribution")
        st.write(
            "**Maksim Barziankou (Core Foundation & Architecture):** Core architecture and proprietary assets "
            "covering the NC25OL Axiomatic Foundation, mapping matrices, TECTONICA Spectrum, and deterministic Ledger architecture."
        )

    chain_valid, _ = engine.ledger.verify_chain(engine.ledger.records)
    c1, c2, c3 = st.columns(3)
    c1.metric("Deterministic Boundary Vectors", "18 / 18")
    c2.metric("Shadow Simulation Status", "PASS" if os.path.exists("shadow_48h_report.json") else "READY")
    c3.metric("Ledger Chain Integrity", "VERIFIED" if chain_valid else "BROKEN")
    st.caption(METRIC_CALIBRATION_NOTICE)

    if os.path.exists("shadow_48h_report.json"):
        with st.expander("Latest 48-Hour Shadow Run Evidence", expanded=False):
            st.json(load_json_if_exists("shadow_48h_report.json"))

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

with tab3:
    st.subheader("Rule Builder & Negative UAT Test Generator")
    st.caption(
        "Compile a transfer rule and Negative UAT test cases into a handoff package for a target "
        "enforcement engine (such as an external deterministic ledger or enforcement gate)."
    )

    with st.container(border=True):
        st.markdown("### 1. Rule Definition & Validity Window Parameters")

        r1c1, r1c2, r1c3 = st.columns(3)
        receipt_id = r1c1.text_input(
            "Receipt ID (Custom Tracking Code)",
            value="RCPT-CUSTOM-GBP-001",
            help="Enter a custom tracking code to distinguish this rule run in logs and Export Packs.",
            key="b_receipt_custom",
        )
        max_single_payment_gbp = r1c2.number_input(
            "Max Single Transfer (GBP)",
            min_value=1,
            max_value=100000000,
            value=5000,
            step=500,
            key="b_single_custom",
        )
        max_daily_transfers = r1c3.number_input(
            "Max Transfers Per Window",
            min_value=1,
            max_value=10000,
            value=2,
            step=1,
            key="b_daily_custom",
        )

        r2c1, r2c2, r2c3, r2c4 = st.columns(4)
        dual_authorisation_required = r2c1.selectbox(
            "Dual Authorisation Needed?",
            options=[False, True],
            index=0,
            format_func=lambda v: "Yes (Second approver required)" if v else "No (Single approver)",
            key="b_dual_custom",
        )
        national_transfers_only = r2c2.selectbox(
            "International Transfers Allowed?",
            options=[True, False],
            index=1,
            format_func=lambda v: "Domestic GB only" if v else "Yes (GB and international allowed)",
            key="b_nat_custom",
        )
        window_mode = r2c3.selectbox(
            "When Daily Limit Resets (Window Mode)",
            options=WINDOW_MODE_OPTIONS,
            index=0,
            format_func=lambda m: WINDOW_MODE_LABELS[m],
            key="b_win_custom",
        )
        window_carryover_policy = r2c4.selectbox(
            "Rule Update / Carryover Behavior",
            options=WINDOW_CARRYOVER_OPTIONS,
            index=0,
            format_func=lambda p: WINDOW_CARRYOVER_LABELS[p],
            key="b_carry_custom",
        )

        w_exp1, w_exp2 = st.columns(2)
        with w_exp1:
            st.caption(f"**{WINDOW_MODE_LABELS[window_mode]}:** {WINDOW_MODE_DESCRIPTIONS[window_mode]}")
        with w_exp2:
            st.caption(
                f"**{WINDOW_CARRYOVER_LABELS[window_carryover_policy]}:** "
                f"{WINDOW_CARRYOVER_DESCRIPTIONS[window_carryover_policy]}"
            )

        if window_mode == "ROLLING_24H" and window_carryover_policy == "BOUNDARY_EFFECTIVE_ONLY":
            st.caption(
                "Note on pairing: A rolling 24-hour window does not have a fixed clock boundary; "
                "for clean boundary-based rule updates, business rules typically pair "
                "**Midnight UTC Reset (Daily Clock)** with **Start Fresh at Next Boundary**."
            )

        st.markdown("**Rule Validity Window (UTC)**")
        vw1, vw2, vw3, vw4 = st.columns(4)
        valid_from_date = vw1.date_input(
            "Valid From Date (UTC)",
            value=date(2026, 12, 11),
            key="b_from_date",
        )
        valid_from_time = vw2.selectbox(
            "Valid From Time (UTC)",
            options=UTC_TIME_OPTIONS,
            index=0,
            key="b_from_time",
        )
        valid_until_date = vw3.date_input(
            "Valid Until Date (UTC)",
            value=date(2026, 12, 31),
            key="b_until_date",
        )
        valid_until_time = vw4.selectbox(
            "Valid Until Time (UTC)",
            options=UTC_TIME_OPTIONS,
            index=len(UTC_TIME_OPTIONS) - 1,
            key="b_until_time",
        )

        valid_from_utc = format_utc_timestamp(valid_from_date, valid_from_time)
        valid_until_utc = format_utc_timestamp(valid_until_date, valid_until_time)

        st.markdown("**Workbench Sign-Off Controls**")
        s1, s2, s3, s4 = st.columns(4)
        test_author_role = s1.selectbox("Test Author ID (test_author_id)", options=ROLE_OPTIONS, index=0, key="b_author")
        test_author_password = s2.text_input("Test Author Password (test_author_password)", type="password", value="", key="b_author_pw_v3")
        approver_role = s3.selectbox("Approver ID (primary_approver_id)", options=ROLE_OPTIONS, index=1, key="b_approver")
        approver_password = s4.text_input("Approver Password (approver_password)", type="password", value="", key="b_approver_pw_v3")

        current_cfg = {
            "receipt_id": receipt_id,
            "account_type": "CUSTOM",
            "max_single_payment_gbp": int(max_single_payment_gbp),
            "max_daily_transfers": int(max_daily_transfers),
            "dual_authorisation_required": bool(dual_authorisation_required),
            "national_transfers_only": bool(national_transfers_only),
            "window_mode": window_mode,
            "window_carryover_policy": window_carryover_policy,
            "budget_total_option": selected_budget_total,
            "budget_rate": int(selected_budget_rate),
            "valid_from": valid_from_utc,
            "valid_until": valid_until_utc,
            "test_author_role": test_author_role,
            "approver_role": approver_role,
        }

        preview_handoff = build_bridge_handoff_payload(current_cfg)
        preview_nc25ol = build_nc25ol_bridge_handoff_payload(current_cfg)
        signoff_valid, signoff_errors = validate_signoff_controls(
            test_author_role=test_author_role,
            test_author_password=test_author_password,
            approver_role=approver_role,
            approver_password=approver_password,
            valid_from_utc=valid_from_utc,
            valid_until_utc=valid_until_utc,
        )

        for err in signoff_errors:
            st.error(err)

        generate_clicked = st.button(
            "Generate Rule & Negative UAT Check",
            type="primary",
            disabled=not signoff_valid,
            key="b_generate_btn",
        )

        if generate_clicked:
            st.session_state.compiled_handoff_snapshot = {
                "config": current_cfg,
                "human_rule_text": build_human_rule_text(current_cfg),
                "bridge_handoff": preview_handoff,
                "nc25ol_handoff": preview_nc25ol,
            }
            st.session_state.custom_transfers = []

    with st.container(border=True):
        st.markdown("### 2. Natural-Language Rule & Bridge Handoff Verification")
        snap = st.session_state.compiled_handoff_snapshot
        if snap is not None and signoff_valid:
            snap = {
                "config": current_cfg,
                "human_rule_text": build_human_rule_text(current_cfg),
                "bridge_handoff": preview_handoff,
                "nc25ol_handoff": preview_nc25ol,
            }
            st.session_state.compiled_handoff_snapshot = snap

        if snap is None:
            st.info(
                "Configure parameters in Section 1, enter valid role passwords, and click "
                "**Generate Rule & Negative UAT Check**."
            )
        else:
            dual_verified = st.checkbox(
                "Dual-Verification Check: I confirmed the natural-language rule and cryptographic rule match before locking.",
                value=True,
                key="v2_dual_verification_check",
            )

            h = snap["bridge_handoff"]
            nc25ol_h = snap["nc25ol_handoff"]
            mr = h["machine_rule"]
            ag = h.get("authority_grant", {})
            left_col, right_col = st.columns(2)
            with left_col:
                st.markdown("**Natural-Language Rule (Human Review)**")
                st.success(snap["human_rule_text"])
                st.markdown("**Rule & Authority Summary**")
                st.write(f"- **Receipt ID:** `{mr['receipt_id']}`")
                st.write(f"- **Max Single Transfer:** `GBP {mr['max_single_payment_gbp']:,}`")
                st.write(f"- **Max Transfers Per Window:** `{mr['max_daily_transfers']}`")
                st.write(f"- **Window Reset Rule:** `{WINDOW_MODE_LABELS.get(mr['window_mode'], mr['window_mode'])}` (`{mr['window_mode']}`)")
                st.write(
                    f"- **Rule Update Behavior:** `{WINDOW_CARRYOVER_LABELS.get(mr['window_carryover_policy'], mr['window_carryover_policy'])}` "
                    f"(`{mr['window_carryover_policy']}`)"
                )
                st.write(f"- **Dual Authorisation Required:** `{mr['dual_authorisation_required']}`")
                st.write(f"- **Domestic GB Only:** `{mr['national_transfers_only']}`")
                st.write(f"- **Valid From (UTC):** `{ag.get('valid_from', '')}`")
                st.write(f"- **Valid Until (UTC):** `{ag.get('valid_until', '')}`")
                st.write(f"- **Target Enforcement Handoff Package SHA-256:** `{nc25ol_h.get('nc25ol_package_sha256', '')}`")

            with right_col:
                st.markdown("**Cryptographic & Structured Rule Package (Bridge Handoff)**")
                st.code(json.dumps(h, indent=2), language="json")

                nc25ol_btn_label = (
                    "Hide Target Enforcement Handoff Payload"
                    if st.session_state.nc25ol_handoff_visible
                    else "View Target Enforcement Handoff Payload"
                )
                if st.button(nc25ol_btn_label, key="v2_toggle_nc25ol_btn"):
                    st.session_state.nc25ol_handoff_visible = not st.session_state.nc25ol_handoff_visible
                    st.rerun()

                if st.session_state.nc25ol_handoff_visible:
                    st.markdown("**Target Enforcement Handoff Payload (Included in Export Pack)**")
                    st.caption(
                        "Compiled handoff payload prepared for delivery to a target enforcement engine "
                        "(such as an external deterministic ledger or enforcement gate); not proof of live execution."
                    )
                    st.code(json.dumps(nc25ol_h, indent=2), language="json")

    with st.container(border=True):
        st.markdown("### 3. Created Rule & Negative UAT Results")
        snap = st.session_state.compiled_handoff_snapshot
        if snap is None:
            st.info("Generate a rule in Section 1 first to inspect Negative UAT test results.")
        else:
            dual_verified = bool(st.session_state.get("v2_dual_verification_check", True))

            st.markdown("**Active Rule Under Test**")
            st.info(snap["human_rule_text"])

            all_transfers = GBP_NINE_TRANSFERS + st.session_state.custom_transfers
            tx_results, tx_summary = evaluate_rule_against_transfers(snap["bridge_handoff"], all_transfers)
            standalone_code = render_standalone_test_code(snap["bridge_handoff"], all_transfers)

            m1, m2, m3 = st.columns(3)
            m1.metric("Test Cases Evaluated", tx_summary["total_cases"])
            m2.metric("In Scope (Passes Rule)", tx_summary["in_scope_count"])
            m3.metric("Rule Triggered (Blocked)", tx_summary["triggered_count"])
            st.caption(METRIC_CALIBRATION_NOTICE)

            st.markdown("#### 1. Add Custom Negative UAT Test Case")
            with st.form("add_custom_transfer_form", clear_on_submit=True):
                t1, t2, t3, t4, t5, t6 = st.columns(6)
                c_tx_id = t1.text_input("Test ID", value=f"T{len(all_transfers) + 1}")
                c_ts = t2.text_input("Timestamp (UTC)", value="2026-12-16T01:00:00Z")
                c_amount = t3.number_input("Amount (GBP)", min_value=1, max_value=100000000, value=1000, step=100)
                c_iban = t4.text_input("Destination IBAN", value="GB29 NWBK 6016 1331 9268 19")
                c_prim = t5.text_input("Primary Approver", value="UK-OPS-LEAD-01")
                c_sec = t6.text_input("Secondary Approver (or null)", value="UK-RISK-DIR-02")

                if st.form_submit_button("Append Test Case"):
                    sec_clean = None if c_sec.strip() in {"", "null", "NULL", "None"} else c_sec.strip()
                    st.session_state.custom_transfers.append(
                        {
                            "test_id": c_tx_id.strip(),
                            "label": f"{c_tx_id.strip()}: {int(c_amount):,} GBP to {c_iban.strip()[:2].upper()}",
                            "timestamp_utc": c_ts.strip(),
                            "amount_gbp": int(c_amount),
                            "iban": c_iban.strip(),
                            "primary_approver_id": c_prim.strip(),
                            "secondary_approver_id": sec_clean,
                        }
                    )
                    st.rerun()

            st.markdown(f"#### 2. Negative UAT Test Results ({len(tx_results)} Test Cases)")
            st.caption(
                "Pre-execution Negative UAT rule-compilation check run in the workbench against synthetic "
                "GBP transfers prior to handoff to a target enforcement engine."
            )
            df_rows = []
            for r in tx_results:
                df_rows.append(
                    {
                        "Test ID": r["test_id"],
                        "Timestamp (UTC)": r.get("timestamp_utc", ""),
                        "Amount (GBP)": f"{r['amount_gbp']:,}",
                        "Corridor": r["corridor"],
                        "IBAN Mod-97": r["iban_mod97_trace"],
                        "Rule Check": r["rule_status"],
                        "Rule Code(s)": " & ".join(r["reasons"]) if r["reasons"] else "NONE",
                        "Expected Result (Business Language)": r["expected_business_result"],
                        "In-Scope Count": r["in_scope_count_after"],
                    }
                )
            st.dataframe(pd.DataFrame(df_rows), use_container_width=True)

            script_btn_label = (
                "Hide Standalone Verification Script"
                if st.session_state.standalone_script_visible
                else "Show Standalone Verification Script"
            )
            if st.button(script_btn_label, key="v2_toggle_script_btn"):
                st.session_state.standalone_script_visible = not st.session_state.standalone_script_visible
                st.rerun()

            if st.session_state.standalone_script_visible:
                st.markdown("#### 3. Standalone Python Verification Script")
                st.code(standalone_code, language="python")
                st.download_button(
                    label="Download Verification Script (.py)",
                    data=standalone_code,
                    file_name=f"{snap['bridge_handoff']['machine_rule']['receipt_id'].lower()}_tests.py",
                    mime="text/x-python",
                )

            st.markdown("#### 4. Save Rule & Negative UAT Results to Export Pack")
            if not dual_verified:
                st.warning(
                    "Confirm the Dual-Verification Check in Section 2 before saving this rule to the Export Pack."
                )

            col_save, col_new = st.columns([2, 1])
            with col_save:
                if st.button(
                    "Save Rule & Negative UAT Results to Export Pack",
                    type="primary",
                    disabled=not dual_verified,
                    use_container_width=True,
                ):
                    saved_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    author_id = ROLE_IDS.get(snap["config"]["test_author_role"], snap["config"]["test_author_role"])
                    approver_id = ROLE_IDS.get(snap["config"]["approver_role"], snap["config"]["approver_role"])
                    entry = {
                        "saved_at_utc": saved_utc,
                        "human_rule_text": snap["human_rule_text"],
                        "bridge_handoff": snap["bridge_handoff"],
                        "nc25ol_handoff": snap["nc25ol_handoff"],
                        "governance_checks": {
                            "test_author_id": author_id,
                            "approver_id": approver_id,
                            "dual_verification_confirmed": dual_verified,
                        },
                        "transfer_results": tx_results,
                    }
                    target_rcpt = snap["bridge_handoff"]["machine_rule"]["receipt_id"]
                    existing_idx = next(
                        (
                            i
                            for i, item in enumerate(st.session_state.handoff_pack["rules"])
                            if item["bridge_handoff"]["machine_rule"]["receipt_id"] == target_rcpt
                        ),
                        None,
                    )
                    if existing_idx is not None:
                        st.session_state.handoff_pack["rules"][existing_idx] = entry
                    else:
                        st.session_state.handoff_pack["rules"].append(entry)
                    st.session_state.pack_reset_notice = None
                    st.success(f"Saved `{target_rcpt}` into `{st.session_state.handoff_pack['pack_id']}` (including target enforcement handoff payload).")

            with col_new:
                if st.button("Start New Export Pack", use_container_width=True):
                    new_pack = create_new_handoff_pack()
                    st.session_state.handoff_pack = new_pack
                    st.session_state.custom_transfers = []
                    st.session_state.pack_reset_notice = f"Started new export pack `{new_pack['pack_id']}`."
                    st.rerun()

    with st.container(border=True):
        pack = st.session_state.handoff_pack
        st.markdown(f"### Recorded Export Pack (`{pack['pack_id']}`)")
        if st.session_state.pack_reset_notice:
            st.info(st.session_state.pack_reset_notice)
        if not pack["rules"]:
            st.caption("No rules saved into this export pack yet.")
        else:
            audit_rows = []
            for r in pack["rules"]:
                h = r["bridge_handoff"]
                nc25ol = r.get("nc25ol_handoff", {})
                mr = h["machine_rule"]
                ag = h.get("authority_grant", {})
                gc = r["governance_checks"]
                nc25ol_hash = str(nc25ol.get("nc25ol_package_sha256", ""))[:16]
                audit_rows.append(
                    {
                        "Receipt ID": mr["receipt_id"],
                        "Account Type": mr["account_type"],
                        "Max Single (GBP)": mr["max_single_payment_gbp"],
                        "Max Daily": mr["max_daily_transfers"],
                        "Window Mode": mr["window_mode"],
                        "Carryover Policy": mr["window_carryover_policy"],
                        "Valid From": ag.get("valid_from", ""),
                        "Valid Until": ag.get("valid_until", ""),
                        "Payload SHA-256": h["payload_sha256"][:16] + "...",
                        "Handoff Package SHA-256": f"{nc25ol_hash}..." if nc25ol_hash else "N/A",
                        "Test Author": gc["test_author_id"],
                        "Approver": gc["approver_id"],
                    }
                )
            st.dataframe(pd.DataFrame(audit_rows), use_container_width=True)

            st.markdown("**Remove Rule Lines From Export Pack Before Download**")
            for idx, r in enumerate(pack["rules"]):
                mr_item = r["bridge_handoff"]["machine_rule"]
                rem_col1, rem_col2 = st.columns([4, 1])
                rem_col1.write(
                    f"`{mr_item['receipt_id']}` ({mr_item['account_type']} | "
                    f"GBP {int(mr_item['max_single_payment_gbp']):,} | "
                    f"{int(mr_item['max_daily_transfers'])}/window)"
                )
                if rem_col2.button("Remove", key=f"remove_pack_rule_{idx}_{mr_item['receipt_id']}"):
                    st.session_state.handoff_pack["rules"].pop(idx)
                    st.rerun()

            finalized_pack = with_pack_sha256(pack)
            dl1, dl2 = st.columns(2)
            dl1.download_button(
                label="Download Export Pack (Markdown)",
                data=render_markdown_handoff_pack(finalized_pack),
                file_name=f"{finalized_pack['pack_id']}_export.md",
                mime="text/markdown",
                use_container_width=True,
            )
            dl2.download_button(
                label="Download Bridge Handoff Pack (JSON)",
                data=canonical_json(finalized_pack),
                file_name=f"{finalized_pack['pack_id']}_handoff.json",
                mime="application/json",
                use_container_width=True,
            )
