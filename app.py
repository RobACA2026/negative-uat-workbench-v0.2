import hashlib
import hmac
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

WORKBENCH_VERSION = "negative-uat-workbench-v0.2"
SOURCE_REPO_REF = "Mippob/pilot-gbp"

st.set_page_config(
    page_title="Rule & Boundary Test Workbench",
    layout="wide",
)

ROLE_OPTIONS = [
    "Elena Vance (Risk)",
    "Marcus Sterling (Risk)",
    "Clara Thorne (PM)",
    "Julian Mercer (PM)",
]

ROLE_PASSWORDS: Dict[str, str] = {
    "Elena Vance (Risk)": "password",
    "Marcus Sterling (Risk)": "password",
    "Clara Thorne (PM)": "password",
    "Julian Mercer (PM)": "password",
}

STRUCTURAL_BUDGET_TOTAL_OPTIONS = [
    "1000",
    "500",
    "2500",
    "10000",
    "Omit (Carryover from Baseline)",
]

STRUCTURAL_BUDGET_RATE_OPTIONS = [1, 2, 5, 10]

# ACCOUNT POLICY MATRIX: BASELINE (001) VS. POST-UPDATE (002) (GBP)
GBP_ACCOUNT_POLICY_MATRIX: Dict[str, Dict[str, Any]] = {
    "BASELINE_001": {
        "label": "Baseline (RCPT-MIRROR-GBP-2026-001)",
        "receipt_prefix": "RCPT-MIRROR-GBP-2026-001",
        "grant_prefix": "GRANT-GBP-001",
        "valid_from": "2026-12-06T00:00:00Z",
        "valid_until": "2026-12-31T23:59:59Z",
        "approval_evidence_ref": "UAT-GBP-2026-12-06-001",
        "accounts": {
            "A": {
                "account_type": "A",
                "max_single_payment_gbp": 5000,
                "max_daily_transfers": 1,
                "dual_authorisation_required": False,
                "national_transfers_only": True,
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "grant_issuer_id": "UK-GOV-ADMIN-01",
                "primary_approver_id": "UK-OPS-LEAD-01",
                "secondary_approver_id": None,
                "budget_total_option": "1000",
                "budget_rate": 1,
            },
            "B": {
                "account_type": "B",
                "max_single_payment_gbp": 10000,
                "max_daily_transfers": 2,
                "dual_authorisation_required": True,
                "national_transfers_only": False,
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "grant_issuer_id": "UK-GOV-ADMIN-01",
                "primary_approver_id": "UK-OPS-LEAD-01",
                "secondary_approver_id": "UK-RISK-DIR-02",
                "budget_total_option": "1000",
                "budget_rate": 1,
            },
            "C": {
                "account_type": "C",
                "max_single_payment_gbp": 15000,
                "max_daily_transfers": 4,
                "dual_authorisation_required": True,
                "national_transfers_only": False,
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "grant_issuer_id": "UK-GOV-ADMIN-01",
                "primary_approver_id": "UK-OPS-LEAD-01",
                "secondary_approver_id": "UK-RISK-DIR-02",
                "budget_total_option": "1000",
                "budget_rate": 1,
            },
            "D": {
                "account_type": "D",
                "max_single_payment_gbp": 25000,
                "max_daily_transfers": 1000,
                "dual_authorisation_required": True,
                "national_transfers_only": False,
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "grant_issuer_id": "UK-GOV-ADMIN-01",
                "primary_approver_id": "UK-OPS-LEAD-01",
                "secondary_approver_id": "UK-RISK-DIR-02",
                "budget_total_option": "1000",
                "budget_rate": 1,
            },
        },
    },
    "POST_UPDATE_002": {
        "label": "Post-Update (RCPT-MIRROR-GBP-2026-002)",
        "receipt_prefix": "RCPT-MIRROR-GBP-2026-002",
        "grant_prefix": "GRANT-GBP-002",
        "valid_from": "2026-12-07T00:00:00Z",
        "valid_until": "2026-12-31T23:59:59Z",
        "approval_evidence_ref": "UAT-GBP-2026-12-06-002",
        "accounts": {
            "A": {
                "account_type": "A",
                "max_single_payment_gbp": 10000,
                "max_daily_transfers": 2,
                "dual_authorisation_required": True,
                "national_transfers_only": False,
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "grant_issuer_id": "UK-GOV-ADMIN-01",
                "primary_approver_id": "UK-OPS-LEAD-01",
                "secondary_approver_id": "UK-RISK-DIR-02",
                "budget_total_option": "Omit (Carryover from Baseline)",
                "budget_rate": 1,
            },
            "B": {
                "account_type": "B",
                "max_single_payment_gbp": 10000,
                "max_daily_transfers": 2,
                "dual_authorisation_required": True,
                "national_transfers_only": False,
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "grant_issuer_id": "UK-GOV-ADMIN-01",
                "primary_approver_id": "UK-OPS-LEAD-01",
                "secondary_approver_id": "UK-RISK-DIR-02",
                "budget_total_option": "Omit (Carryover from Baseline)",
                "budget_rate": 1,
            },
            "C": {
                "account_type": "C",
                "max_single_payment_gbp": 15000,
                "max_daily_transfers": 6,
                "dual_authorisation_required": True,
                "national_transfers_only": False,
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "grant_issuer_id": "UK-GOV-ADMIN-01",
                "primary_approver_id": "UK-OPS-LEAD-01",
                "secondary_approver_id": "UK-RISK-DIR-02",
                "budget_total_option": "Omit (Carryover from Baseline)",
                "budget_rate": 1,
            },
            "D": {
                "account_type": "D",
                "max_single_payment_gbp": 10000000,
                "max_daily_transfers": 1000,
                "dual_authorisation_required": True,
                "national_transfers_only": False,
                "window_mode": "UTC_CALENDAR_DAY",
                "window_carryover_policy": "BOUNDARY_EFFECTIVE_ONLY",
                "grant_issuer_id": "UK-GOV-ADMIN-01",
                "primary_approver_id": "UK-OPS-LEAD-01",
                "secondary_approver_id": "UK-RISK-DIR-02",
                "budget_total_option": "Omit (Carryover from Baseline)",
                "budget_rate": 1,
            },
        },
    },
}

GBP_NINE_TRANSFERS: List[Dict[str, Any]] = [
    {
        "test_id": "T1",
        "label": "T1: 15,000 GBP to UK (GB)",
        "amount_gbp": 15000,
        "iban": "GB29 NWBK 6016 1331 9268 19",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T2",
        "label": "T2: 1,000 GBP to DE (International)",
        "amount_gbp": 1000,
        "iban": "DE89 3704 0044 0532 0130 00",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T3",
        "label": "T3: 300 GBP to ES (International)",
        "amount_gbp": 300,
        "iban": "ES91 2100 0418 4502 0005 1332",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T4",
        "label": "T4: 1,000 GBP to UK (GB)",
        "amount_gbp": 1000,
        "iban": "GB33 BUKB 2020 1555 5555 55",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T5",
        "label": "T5: 2,000 GBP to UK (GB)",
        "amount_gbp": 2000,
        "iban": "GB71 HBUK 4012 7612 3456 78",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T6",
        "label": "T6: 500 GBP to DE (International)",
        "amount_gbp": 500,
        "iban": "DE44 5001 0517 5407 3249 31",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T7",
        "label": "T7: 30,000 GBP to UK (GB)",
        "amount_gbp": 30000,
        "iban": "GB82 WEST 1234 5698 7654 32",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T8",
        "label": "T8: 1,000 GBP to UK (GB)",
        "amount_gbp": 1000,
        "iban": "GB29 NWBK 6016 1331 9268 19",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": "UK-RISK-DIR-02",
    },
    {
        "test_id": "T9",
        "label": "T9: 2,500 GBP to UK (GB) - Missing 2nd Approver",
        "amount_gbp": 2500,
        "iban": "GB33 BUKB 2020 1555 5555 55",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": None,
    },
]


# DETERMINISTIC HELPERS (ZERO AI / PURE RULE & HASH LOGIC)
def sha256_canonical(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def verify_role_password(role_name: str, entered_password: str) -> bool:
    expected = ROLE_PASSWORDS.get(role_name)
    if expected is None or not isinstance(entered_password, str):
        return False
    return hmac.compare_digest(entered_password, expected)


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
    """Deterministic ISO 13616 / mod-97 IBAN checksum check (reported in trace log)."""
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
    dual_verification_checked: bool,
) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    if test_author_role.strip() == approver_role.strip():
        errors.append(
            "Sign-off violation: Test Author ID and Approver ID cannot be the same person/role."
        )
    if not verify_role_password(test_author_role, test_author_password):
        errors.append(
            f"Authentication failed for Test Author ({test_author_role}): enter valid password."
        )
    if not verify_role_password(approver_role, approver_password):
        errors.append(
            f"Authentication failed for Approver ({approver_role}): enter valid password."
        )
    if not dual_verification_checked:
        errors.append(
            "Dual-Verification Check required: confirm that the natural-language rule and cryptographic rule match before locking."
        )
    return len(errors) == 0, errors


def validate_authority_grant_sod(
    authority_grant: Dict[str, Any], dual_auth_required: bool
) -> List[str]:
    """Enforces separation of duties on authority_grant identities."""
    errs: List[str] = []
    issuer = str(authority_grant.get("grant_issuer_id") or "").strip()
    primary = str(authority_grant.get("primary_approver_id") or "").strip()
    secondary = str(authority_grant.get("secondary_approver_id") or "").strip()

    if not issuer or not primary:
        errs.append("Authority Grant requires both grant_issuer_id and primary_approver_id.")
    if issuer and issuer in {primary, secondary}:
        errs.append("Separation of Duties violation: grant_issuer_id cannot match an approver ID.")
    if dual_auth_required:
        if not secondary:
            errs.append("Dual authorisation is true: secondary_approver_id is required.")
        elif primary == secondary:
            errs.append("Separation of Duties violation: primary_approver_id and secondary_approver_id must differ.")
    return errs


def build_human_rule_text(cfg: Dict[str, Any]) -> str:
    scope_text = (
        "domestic GB transfers only (international prefixes blocked)"
        if cfg["national_transfers_only"]
        else "both domestic (GB) and international transfers"
    )
    dual_text = (
        f"Dual authorisation required (Primary: {cfg['primary_approver_id']}, Secondary: {cfg['secondary_approver_id']})."
        if cfg["dual_authorisation_required"]
        else f"Single authorisation (Primary: {cfg['primary_approver_id']}, Secondary: null)."
    )
    budget_text = (
        f"Structural budget capacity {cfg['budget_total_option']} at {cfg['budget_rate']} permit(s) per committed transfer."
        if cfg["budget_total_option"] != "Omit (Carryover from Baseline)"
        else f"Structural budget carried forward natively from baseline at {cfg['budget_rate']} permit(s) per committed transfer."
    )
    boundary_note = (
        "midnight UTC cutover"
        if cfg["window_mode"] == "UTC_CALENDAR_DAY"
        else "24-hour quiet-period rule"
    )
    return (
        f"Account Type {cfg['account_type']} ({cfg['receipt_id']}): Allow {scope_text} up to "
        f"GBP {int(cfg['max_single_payment_gbp']):,} per single transfer and "
        f"{int(cfg['max_daily_transfers'])} transfer(s) per {cfg['window_mode']} window [{boundary_note}] "
        f"({cfg['window_carryover_policy']}). {dual_text} {budget_text} "
        f"Valid {cfg['valid_from']} to {cfg['valid_until']} (Evidence: {cfg['approval_evidence_ref']})."
    )


def build_bridge_handoff_payload(
    cfg: Dict[str, Any], hmac_secret: str = "PILOT-BRIDGE-HMAC-KEY"
) -> Dict[str, Any]:
    """
    Builds the exact Bridge handoff JSON sent to Max: canonicalization, 9-key machine_rule,
    authority_grant, structural_budget, payload_sha256, handoff_hmac_sha256.
    Computes live RFC 8785 SHA-256 and HMAC-SHA256 after window/carryover settings are applied.
    """
    machine_rule = {
        "account_type": str(cfg["account_type"]),
        "dual_authorisation_required": bool(cfg["dual_authorisation_required"]),
        "max_daily_transfers": int(cfg["max_daily_transfers"]),
        "max_single_payment_gbp": int(cfg["max_single_payment_gbp"]),
        "national_transfers_only": bool(cfg["national_transfers_only"]),
        "receipt_id": str(cfg["receipt_id"]).strip(),
        "rule_type": "PAYMENT_AND_TRANSFER_CONTROLS",
        "window_carryover_policy": str(cfg["window_carryover_policy"]),
        "window_mode": str(cfg["window_mode"]),
    }

    secondary_val = cfg.get("secondary_approver_id")
    if secondary_val is not None and str(secondary_val).strip() in {"", "None", "null", "NULL"}:
        secondary_val = None
    elif secondary_val is not None:
        secondary_val = str(secondary_val).strip()

    authority_grant = {
        "grant_id": str(cfg["grant_id"]).strip(),
        "grant_issuer_id": str(cfg["grant_issuer_id"]).strip(),
        "primary_approver_id": str(cfg["primary_approver_id"]).strip(),
        "secondary_approver_id": secondary_val,
        "approval_evidence_ref": str(cfg["approval_evidence_ref"]).strip(),
        "valid_from": str(cfg["valid_from"]).strip(),
        "valid_until": str(cfg["valid_until"]).strip(),
    }

    structural_budget: Dict[str, Any] = {}
    if cfg["budget_total_option"] != "Omit (Carryover from Baseline)":
        structural_budget["capacity"] = int(cfg["budget_total_option"])
    structural_budget["structural_cost_per_permit"] = int(cfg["budget_rate"])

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
        "payload_sha256": payload_sha256,
        "handoff_hmac_sha256": handoff_hmac_sha256,
    }


def evaluate_sequential_transfers(
    handoff: Dict[str, Any], transfers: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Runs transfers sequentially in the same window:
    - Only committed transfers increment the daily counter and consume structural budget.
    - Collects all applicable refusal reasons per transfer (including dual reasons on T7 when multiple constraints fail).
    - IBAN mod-97 is logged in trace without blocking.
    """
    mr = handoff["machine_rule"]
    sb = handoff["structural_budget"]
    starting_capacity = int(sb.get("capacity", 1000))
    cost_per_permit = int(sb.get("structural_cost_per_permit", 1))
    remaining_budget = starting_capacity

    committed_count = 0
    results: List[Dict[str, Any]] = []

    for tx in transfers:
        cleaned_iban = "".join(str(tx.get("iban", "")).split()).upper()
        prefix = cleaned_iban[:2] if len(cleaned_iban) >= 2 else "??"
        is_gb = prefix == "GB"
        iban_ok, iban_note = validate_iban_mod97(cleaned_iban)

        reasons: List[str] = []
        amount_gbp = int(tx.get("amount_gbp", 0))

        if amount_gbp > int(mr["max_single_payment_gbp"]):
            reasons.append("AMOUNT_CAP")
        if bool(mr["national_transfers_only"]) and not is_gb:
            reasons.append("INTERNATIONAL_BLOCK")
        if (committed_count + 1) > int(mr["max_daily_transfers"]):
            reasons.append("DAILY_COUNT_CAP")
        if bool(mr["dual_authorisation_required"]) and not tx.get("secondary_approver_id"):
            reasons.append("MISSING_SECOND_APPROVER")
        if remaining_budget < cost_per_permit:
            reasons.append("STRUCTURAL_BUDGET_EXHAUSTED")

        permitted = len(reasons) == 0
        if permitted:
            committed_count += 1
            remaining_budget -= cost_per_permit
            outcome = "PERMITTED"
        else:
            outcome = "REFUSED"

        results.append(
            {
                "test_id": tx["test_id"],
                "label": tx.get("label", f"{tx['test_id']}: {amount_gbp:,} GBP to {prefix}"),
                "amount_gbp": amount_gbp,
                "iban": cleaned_iban,
                "corridor": "DOMESTIC (GB)" if is_gb else f"INTERNATIONAL ({prefix})",
                "iban_mod97_trace": "PASS" if iban_ok else f"WARN ({iban_note})",
                "primary_approver_id": tx.get("primary_approver_id"),
                "secondary_approver_id": tx.get("secondary_approver_id"),
                "outcome": outcome,
                "reasons": reasons,
                "committed_count_after": committed_count,
                "budget_remaining_after": remaining_budget,
            }
        )

    summary = {
        "starting_budget": starting_capacity,
        "cost_per_permit": cost_per_permit,
        "committed_count": committed_count,
        "refused_count": len(results) - committed_count,
        "budget_used": starting_capacity - remaining_budget,
        "budget_remaining": remaining_budget,
    }
    return results, summary


def render_standalone_test_code(
    handoff: Dict[str, Any], transfers: List[Dict[str, Any]]
) -> str:
    """Generates standalone Python verification script matching Max's Bridge handoff format."""
    handoff_literal = json.dumps(handoff, indent=2)
    transfers_literal = json.dumps(transfers, indent=2)
    lines = [
        '"""Deterministic GBP Account Policy Matrix & Sequential 9-Transfer Verification."""',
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
        "def run_sequence() -> None:",
        '    mr = BRIDGE_HANDOFF["machine_rule"]',
        '    sb = BRIDGE_HANDOFF["structural_budget"]',
        '    assert canonical_sha256(mr) == BRIDGE_HANDOFF["payload_sha256"], "RFC 8785 SHA-256 mismatch"',
        '    budget = int(sb.get("capacity", 1000))',
        '    rate = int(sb.get("structural_cost_per_permit", 1))',
        "    committed = 0",
        "    for tx in TRANSFERS:",
        '        iban = "".join(tx["iban"].split()).upper()',
        "        reasons = []",
        '        if tx["amount_gbp"] > mr["max_single_payment_gbp"]:',
        '            reasons.append("AMOUNT_CAP")',
        '        if mr["national_transfers_only"] and not iban.startswith("GB"):',
        '            reasons.append("INTERNATIONAL_BLOCK")',
        '        if committed + 1 > mr["max_daily_transfers"]:',
        '            reasons.append("DAILY_COUNT_CAP")',
        '        if mr["dual_authorisation_required"] and not tx.get("secondary_approver_id"):',
        '            reasons.append("MISSING_SECOND_APPROVER")',
        "        if budget < rate:",
        '            reasons.append("STRUCTURAL_BUDGET_EXHAUSTED")',
        "        if not reasons:",
        "            committed += 1",
        "            budget -= rate",
        '            print(f"{tx[\'test_id\']}: PERMITTED (committed={committed}, budget_left={budget})")',
        "        else:",
        '            print(f"{tx[\'test_id\']}: REFUSED ({ \' & \'.join(reasons) })")',
        "",
        'if __name__ == "__main__":',
        "    run_sequence()",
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
        "target_engine": "NC25OL v01.13.01 (pilot profile 0.2.0)",
        "rules": [],
    }


def render_markdown_handoff_pack(pack: Dict[str, Any]) -> str:
    lines = [
        "# Account Policy Matrix: Bridge Handoff & Sequential Test Pack (GBP)",
        f"- **Pack ID:** {pack['pack_id']}",
        f"- **Created (UTC):** {pack['created_utc']}",
        f"- **Workbench Version:** {pack.get('workbench_version', WORKBENCH_VERSION)}",
        f"- **Reference Repo:** {pack.get('source_repo_ref', SOURCE_REPO_REF)}",
        f"- **Target Engine:** {pack['target_engine']}",
        f"- **Recorded Rules:** {len(pack['rules'])}",
        "",
        "## Audit Trail",
        "| Receipt ID | Account | Max Single (GBP) | Max Daily | Window Mode | Carryover Policy | Dual Auth | National Only | Structural Budget | Payload SHA-256 | Test Author | Approver |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for entry in pack["rules"]:
        h = entry["bridge_handoff"]
        mr = h["machine_rule"]
        sb = h["structural_budget"]
        gc = entry["governance_checks"]
        sb_str = (
            f"capacity={sb['capacity']}, rate={sb['structural_cost_per_permit']}"
            if "capacity" in sb
            else f"carryover, rate={sb['structural_cost_per_permit']}"
        )
        lines.append(
            f"| {mr['receipt_id']} | {mr['account_type']} | {mr['max_single_payment_gbp']:,} | "
            f"{mr['max_daily_transfers']} | {mr['window_mode']} | {mr['window_carryover_policy']} | "
            f"{mr['dual_authorisation_required']} | {mr['national_transfers_only']} | {sb_str} | "
            f"{h['payload_sha256'][:16]}... | {gc['test_author_id']} | {gc['approver_id']} |"
        )

    lines.extend(["", "---", ""])
    for idx, entry in enumerate(pack["rules"], start=1):
        h = entry["bridge_handoff"]
        mr = h["machine_rule"]
        lines.extend(
            [
                f"## {idx}. {mr['receipt_id']} (Account {mr['account_type']})",
                f"- **Summary:** {entry['human_rule_text']}",
                f"- **Window Mode:** `{mr['window_mode']}` | **Carryover Policy:** `{mr['window_carryover_policy']}`",
                f"- **Payload SHA-256 (RFC 8785):** `{h['payload_sha256']}`",
                f"- **Handoff HMAC-SHA256:** `{h['handoff_hmac_sha256']}`",
                "",
                "### Bridge Handoff JSON",
                "```json",
                json.dumps(h, indent=2),
                "```",
                "",
                "### Sequential Transfer Results (T1-T9)",
                "| Transfer | Amount (GBP) | Corridor | IBAN Trace | Outcome | Reasons | Committed | Budget Left |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for r in entry["transfer_results"]:
            reasons_txt = " & ".join(r["reasons"]) if r["reasons"] else "OK"
            lines.append(
                f"| `{r['test_id']}` | {r['amount_gbp']:,} | {r['corridor']} | `{r['iban_mod97_trace']}` | "
                f"`{r['outcome']}` | `{reasons_txt}` | {r['committed_count_after']} | {r['budget_remaining_after']} |"
            )
        lines.extend(["", "---", ""])
    return "\n".join(lines)


# SESSION STATE INITIALIZATION
if "engine" not in st.session_state:
    st.session_state.engine = GovernanceEngine()
if "compiled_handoff_snapshot" not in st.session_state:
    st.session_state.compiled_handoff_snapshot = None
if "nc25ol_handoff_visible" not in st.session_state:
    st.session_state.nc25ol_handoff_visible = False
if "custom_transfers" not in st.session_state:
    st.session_state.custom_transfers = []
if "handoff_pack" not in st.session_state:
    st.session_state.handoff_pack = create_new_handoff_pack()
if "pack_reset_notice" not in st.session_state:
    st.session_state.pack_reset_notice = None

engine = st.session_state.engine

# HEADER & NAVIGATION TABS
st.title("Rule & Boundary Test Workbench")
st.caption(
    f"Version: {WORKBENCH_VERSION} | Reference Artifacts: {SOURCE_REPO_REF} | "
    "UK GBP Account Policy Matrix (RFC 8785 Canonicalization & Sequential Transfer Harness)"
)

tab1, tab2, tab3 = st.tabs(
    [
        "Overview",
        "Boundary Tests (18)",
        "Rule Builder & Test Generator",
    ]
)

# TAB 1: OVERVIEW
with tab1:
    st.subheader("Account Policy Matrix & Bridge Handoff Verification")
    chain_valid, _ = engine.ledger.verify_chain(engine.ledger.records)
    c1, c2, c3 = st.columns(3)
    c1.metric("Deterministic Boundary Vectors", "18 / 18")
    c2.metric("Shadow Simulation Status", "PASS" if os.path.exists("shadow_48h_report.json") else "READY")
    c3.metric("Ledger Chain Integrity", "VERIFIED" if chain_valid else "BROKEN")

    st.markdown(
        f"""
This workbench ({WORKBENCH_VERSION}) builds and verifies the **Account Policy Matrix: Baseline vs. Post-Update (GBP)** payloads (RCPT-MIRROR-GBP-2026-001 and RCPT-MIRROR-GBP-2026-002) aligned with {SOURCE_REPO_REF}:
1.  **Dual-Output Bridge Handoff & Core Stability:** Keeps your primary workbench rule summary and 9-transfer UAT runner intact while providing an on-demand **Generate NC25OL Bridge Handoff** action that outputs the 9-field machine_rule, top-level authority_grant, configurable structural_budget, and live RFC 8785 payload_sha256 / handoff_hmac_sha256 digests.
2.  **Configurable Window Mode & Carryover Policy:** Supports both UTC_CALENDAR_DAY (midnight UTC cutover) and ROLLING_24H (24-hour quiet-period rule) alongside BOUNDARY_EFFECTIVE_ONLY and CARRY_FORWARD so hashes are computed only after policy settings are applied.
3.  **Sequential 9-Transfer Test Suite (T1-T9) & Multi-Reason Refusals:** Executes Transfers 1 to 9 sequentially within a single window across Accounts A, B, C, and D so only committed transfers increment daily counts, and surfaces all applicable refusal reasons simultaneously (including dual reasons on T7 when multiple constraints fail).
        """
    )

    if os.path.exists("shadow_48h_report.json"):
        with st.expander("Latest 48-Hour Shadow Run Evidence", expanded=False):
            st.json(load_json_if_exists("shadow_48h_report.json"))

# TAB 2: 18 DETERMINISTIC BOUNDARY TESTS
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

# TAB 3: RULE BUILDER & TEST GENERATOR (MATCHING MAX HANDOFF FORMAT)
with tab3:
    st.subheader("GBP Account Policy Builder & Sequential Transfer Test Harness")
    st.caption(
        "Create custom rules or load Baseline (001) / Post-Update (002) presets for Accounts A-D, "
        "run the 9-transfer negative UAT sequence (T1-T9), and generate NC25OL Bridge handoff output on demand."
    )

    # SECTION A: SELECT POLICY REGIME & ACCOUNT TYPE
    with st.container(border=True):
        st.markdown("### A. Select Policy Regime & Account Type")
        a1, a2 = st.columns(2)
        regime_choice = a1.selectbox(
            "Policy Regime",
            options=["BASELINE_001", "POST_UPDATE_002"],
            format_func=lambda k: GBP_ACCOUNT_POLICY_MATRIX[k]["label"],
            key="a_regime_choice",
        )
        account_choice = a2.selectbox(
            "Account Type",
            options=["A", "B", "C", "D"],
            key="a_account_choice",
        )
        regime_meta = GBP_ACCOUNT_POLICY_MATRIX[regime_choice]
        preset = regime_meta["accounts"][account_choice]
        default_receipt_id = f"{regime_meta['receipt_prefix']}-{account_choice}"
        default_grant_id = f"{regime_meta['grant_prefix']}-{account_choice}"

    # SECTION B: RULE PARAMETERS, STRUCTURAL BUDGET & AUTHORITY GRANT
    with st.container(border=True):
        st.markdown("### B. Machine Rule, Structural Budget & Authority Grant Parameters")

        r1c1, r1c2, r1c3, r1c4 = st.columns(4)
        receipt_id = r1c1.text_input(
            "Receipt ID",
            value=default_receipt_id,
            key=f"b_receipt_{regime_choice}_{account_choice}",
        )
        account_type = r1c2.selectbox(
            "Account Type (`account_type`)",
            options=["A", "B", "C", "D"],
            index=["A", "B", "C", "D"].index(preset["account_type"]),
            key=f"b_acct_{regime_choice}_{account_choice}",
        )
        max_single_payment_gbp = r1c3.number_input(
            "Max Single Transfer (GBP)",
            min_value=1,
            max_value=100000000,
            value=int(preset["max_single_payment_gbp"]),
            step=500,
            key=f"b_single_{regime_choice}_{account_choice}",
        )
        max_daily_transfers = r1c4.number_input(
            "Max Transfers Per Day",
            min_value=1,
            max_value=10000,
            value=int(preset["max_daily_transfers"]),
            step=1,
            key=f"b_daily_{regime_choice}_{account_choice}",
        )

        r2c1, r2c2, r2c3, r2c4 = st.columns(4)
        dual_authorisation_required = r2c1.selectbox(
            "Dual Authorisation Needed?",
            options=[False, True],
            index=1 if preset["dual_authorisation_required"] else 0,
            format_func=lambda v: "Y (true)" if v else "N (false)",
            key=f"b_dual_{regime_choice}_{account_choice}",
        )
        national_transfers_only = r2c2.selectbox(
            "International Allowed?",
            options=[True, False],
            index=0 if preset["national_transfers_only"] else 1,
            format_func=lambda v: "No, GB only (national_transfers_only: true)" if v else "Y (national_transfers_only: false)",
            key=f"b_nat_{regime_choice}_{account_choice}",
        )
        window_mode = r2c3.selectbox(
            "Window Mode",
            options=["UTC_CALENDAR_DAY", "ROLLING_24H"],
            index=0 if preset["window_mode"] == "UTC_CALENDAR_DAY" else 1,
            format_func=lambda m: (
                "UTC_CALENDAR_DAY (midnight UTC cutover)"
                if m == "UTC_CALENDAR_DAY"
                else "ROLLING_24H (24-hour quiet-period rule)"
            ),
            key=f"b_win_{regime_choice}_{account_choice}",
        )
        window_carryover_policy = r2c4.selectbox(
            "Window Carryover Policy",
            options=["BOUNDARY_EFFECTIVE_ONLY", "CARRY_FORWARD"],
            index=0 if preset["window_carryover_policy"] == "BOUNDARY_EFFECTIVE_ONLY" else 1,
            key=f"b_carry_{regime_choice}_{account_choice}",
        )

        st.markdown("**Structural Budget Controls**")
        sb1, sb2 = st.columns(2)
        budget_total_option = sb1.selectbox(
            "Structural Budget Total (`capacity`)",
            options=STRUCTURAL_BUDGET_TOTAL_OPTIONS,
            index=STRUCTURAL_BUDGET_TOTAL_OPTIONS.index(preset["budget_total_option"]),
            help="Select total non-renewing structural allowance or omit on post-update versions to carry forward remaining balance natively.",
            key=f"b_sb_total_{regime_choice}_{account_choice}",
        )
        budget_rate = sb2.selectbox(
            "Structural Budget Usage Rate (`structural_cost_per_permit`)",
            options=STRUCTURAL_BUDGET_RATE_OPTIONS,
            index=STRUCTURAL_BUDGET_RATE_OPTIONS.index(preset["budget_rate"]),
            help="Structural budget permits consumed per permitted transfer.",
            key=f"b_sb_rate_{regime_choice}_{account_choice}",
        )

        st.markdown("**Authority Grant (`authority_grant`)**")
        ag1, ag2, ag3, ag4 = st.columns(4)
        grant_id = ag1.text_input(
            "Grant ID",
            value=default_grant_id,
            key=f"b_gid_{regime_choice}_{account_choice}",
        )
        grant_issuer_id = ag2.text_input(
            "Grant Issuer ID",
            value=preset["grant_issuer_id"],
            key=f"b_gissuer_{regime_choice}_{account_choice}",
        )
        primary_approver_id = ag3.text_input(
            "Primary Approver ID",
            value=preset["primary_approver_id"],
            key=f"b_gprim_{regime_choice}_{account_choice}",
        )
        secondary_approver_raw = ag4.text_input(
            "Secondary Approver ID (or null)",
            value=preset["secondary_approver_id"] if preset["secondary_approver_id"] else "null",
            key=f"b_gsec_{regime_choice}_{account_choice}",
        )

        ag5, ag6, ag7 = st.columns(3)
        approval_evidence_ref = ag5.text_input(
            "Approval Evidence Ref",
            value=regime_meta["approval_evidence_ref"],
            key=f"b_gev_{regime_choice}_{account_choice}",
        )
        valid_from = ag6.text_input(
            "Valid From (UTC)",
            value=regime_meta["valid_from"],
            key=f"b_gfrom_{regime_choice}_{account_choice}",
        )
        valid_until = ag7.text_input(
            "Valid Until (UTC)",
            value=regime_meta["valid_until"],
            key=f"b_guntil_{regime_choice}_{account_choice}",
        )

        st.markdown("**Workbench Sign-Off Controls**")
        s1, s2, s3, s4 = st.columns(4)
        test_author_role = s1.selectbox("Test Author ID", options=ROLE_OPTIONS, index=0, key="b_author")
        test_author_password = s2.text_input("Test Author Password", type="password", value="", key="b_author_pw")
        approver_role = s3.selectbox("Approver ID", options=ROLE_OPTIONS, index=1, key="b_approver")
        approver_password = s4.text_input("Approver Password", type="password", value="", key="b_approver_pw")

        dual_verification_confirmed = st.checkbox(
            "Dual-Verification Check: I confirmed the policy matrix row and RFC 8785 Bridge handoff payload match",
            value=False,
            key="b_dual_verify",
        )

        current_cfg = {
            "regime_choice": regime_choice,
            "receipt_id": receipt_id,
            "account_type": account_type,
            "max_single_payment_gbp": int(max_single_payment_gbp),
            "max_daily_transfers": int(max_daily_transfers),
            "dual_authorisation_required": bool(dual_authorisation_required),
            "national_transfers_only": bool(national_transfers_only),
            "window_mode": window_mode,
            "window_carryover_policy": window_carryover_policy,
            "budget_total_option": budget_total_option,
            "budget_rate": int(budget_rate),
            "grant_id": grant_id,
            "grant_issuer_id": grant_issuer_id,
            "primary_approver_id": primary_approver_id,
            "secondary_approver_id": None if secondary_approver_raw.strip() in {"", "null", "NULL", "None"} else secondary_approver_raw.strip(),
            "approval_evidence_ref": approval_evidence_ref,
            "valid_from": valid_from,
            "valid_until": valid_until,
            "test_author_role": test_author_role,
            "approver_role": approver_role,
            "dual_verification_confirmed": bool(dual_verification_confirmed),
        }

        preview_handoff = build_bridge_handoff_payload(current_cfg)
        sod_errors = validate_authority_grant_sod(
            preview_handoff["authority_grant"],
            bool(dual_authorisation_required),
        )
        signoff_valid, signoff_errors = validate_signoff_controls(
            test_author_role=test_author_role,
            test_author_password=test_author_password,
            approver_role=approver_role,
            approver_password=approver_password,
            dual_verification_checked=dual_verification_confirmed,
        )

        for err in sod_errors + signoff_errors:
            st.error(err)

        action_disabled = len(sod_errors) > 0 or not signoff_valid
        b_col1, b_col2 = st.columns(2)
        generate_clicked = b_col1.button(
            "Generate Rule & Run 9-Transfer Sequence",
            type="primary",
            disabled=action_disabled,
            key="b_generate_btn",
        )
        generate_nc25ol_clicked = b_col2.button(
            "Generate NC25OL Bridge Handoff",
            disabled=action_disabled,
            key="b_nc25ol_btn",
        )

        if generate_clicked:
            st.session_state.compiled_handoff_snapshot = {
                "config": current_cfg,
                "human_rule_text": build_human_rule_text(current_cfg),
                "bridge_handoff": preview_handoff,
            }
            st.session_state.custom_transfers = []

        if generate_nc25ol_clicked:
            st.session_state.compiled_handoff_snapshot = {
                "config": current_cfg,
                "human_rule_text": build_human_rule_text(current_cfg),
                "bridge_handoff": preview_handoff,
            }
            st.session_state.nc25ol_handoff_visible = True

    # SECTION C: POLICY SUMMARY & BRIDGE HANDOFF JSON (SIDE BY SIDE)
    with st.container(border=True):
        st.markdown("### C. Policy Summary & Bridge Handoff Payload (RFC 8785)")
        snap = st.session_state.compiled_handoff_snapshot
        if snap is not None and len(sod_errors) == 0 and signoff_valid:
            snap = {
                "config": current_cfg,
                "human_rule_text": build_human_rule_text(current_cfg),
                "bridge_handoff": preview_handoff,
            }
            st.session_state.compiled_handoff_snapshot = snap

        if snap is None:
            st.info(
                "Configure parameters in Section B, enter valid role passwords, and click "
                "**Generate Rule & Run 9-Transfer Sequence**."
            )
        else:
            h = snap["bridge_handoff"]
            mr = h["machine_rule"]
            sb = h["structural_budget"]
            left_col, right_col = st.columns(2)
            with left_col:
                st.markdown("**Readable Policy Matrix Entry**")
                st.success(snap["human_rule_text"])
                st.markdown("**Canonical & Structural Budget Bindings**")
                st.write(f"- **Receipt ID:** `{mr['receipt_id']}`")
                st.write(f"- **Account Type:** `{mr['account_type']}`")
                st.write(f"- **Max Single Transfer:** `GBP {mr['max_single_payment_gbp']:,}`")
                st.write(f"- **Max Transfers / Day:** `{mr['max_daily_transfers']}`")
                st.write(f"- **Window Mode:** `{mr['window_mode']}`")
                st.write(f"- **Window Carryover Policy:** `{mr['window_carryover_policy']}`")
                st.write(f"- **Dual Authorisation:** `{mr['dual_authorisation_required']}`")
                st.write(f"- **National Transfers Only:** `{mr['national_transfers_only']}`")
                st.write(
                    f"- **Structural Budget:** Total = `{sb.get('capacity', 'Omitted (Carryover)')}`, "
                    f"Rate = `{sb['structural_cost_per_permit']} permit/transfer`"
                )
                st.write(f"- **RFC 8785 `payload_sha256`:** `{h['payload_sha256']}`")
                st.write(f"- **Handoff `handoff_hmac_sha256`:** `{h['handoff_hmac_sha256']}`")

            with right_col:
                st.markdown("**NC25OL Bridge Handoff (`RFC 8785` JSON)**")
                if st.session_state.nc25ol_handoff_visible:
                    st.code(json.dumps(h, indent=2), language="json")
                else:
                    st.info("Click **Generate NC25OL Bridge Handoff** in Section B to render the NC25OL Bridge payload.")
                    if st.button("Show NC25OL Bridge Handoff JSON", key="c_show_nc25ol"):
                        st.session_state.nc25ol_handoff_visible = True
                        st.rerun()

    # SECTION D: SEQUENTIAL 9-TRANSFER SUITE (T1-T9) & EXPORT PACK
    with st.container(border=True):
        st.markdown("### D. Sequential Transfer Suite (T1-T9) & Export Pack")
        snap = st.session_state.compiled_handoff_snapshot
        if snap is None:
            st.info("Generate a rule in Section B first to run Transfers T1-T9.")
        else:
            all_transfers = GBP_NINE_TRANSFERS + st.session_state.custom_transfers
            tx_results, tx_summary = evaluate_sequential_transfers(snap["bridge_handoff"], all_transfers)
            standalone_code = render_standalone_test_code(snap["bridge_handoff"], all_transfers)

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Permitted / Committed", tx_summary["committed_count"])
            m2.metric("Refused", tx_summary["refused_count"])
            m3.metric("Structural Budget Used", f"{tx_summary['budget_used']} (rate={tx_summary['cost_per_permit']})")
            m4.metric("Structural Budget Remaining", tx_summary["budget_remaining"])

            st.markdown("#### 1. Add Custom Sequential Transfer")
            with st.form("add_custom_transfer_form", clear_on_submit=True):
                t1, t2, t3, t4, t5 = st.columns(5)
                c_tx_id = t1.text_input("Transfer ID", value=f"T{len(all_transfers) + 1}")
                c_amount = t2.number_input("Amount (GBP)", min_value=1, max_value=100000000, value=1000, step=100)
                c_iban = t3.text_input("Destination IBAN", value="GB29 NWBK 6016 1331 9268 19")
                c_prim = t4.text_input("Primary Approver", value="UK-OPS-LEAD-01")
                c_sec = t5.text_input("Secondary Approver (or null)", value="UK-RISK-DIR-02")

                if st.form_submit_button("Append Transfer to Sequence"):
                    sec_clean = None if c_sec.strip() in {"", "null", "NULL", "None"} else c_sec.strip()
                    st.session_state.custom_transfers.append(
                        {
                            "test_id": c_tx_id.strip(),
                            "label": f"{c_tx_id.strip()}: {int(c_amount):,} GBP to {c_iban.strip()[:2].upper()}",
                            "amount_gbp": int(c_amount),
                            "iban": c_iban.strip(),
                            "primary_approver_id": c_prim.strip(),
                            "secondary_approver_id": sec_clean,
                        }
                    )
                    st.rerun()

            st.markdown(f"#### 2. Sequential Execution Results ({len(tx_results)} Transfers)")
            df_rows = []
            for r in tx_results:
                df_rows.append(
                    {
                        "Transfer": r["test_id"],
                        "Amount (GBP)": f"{r['amount_gbp']:,}",
                        "Corridor": r["corridor"],
                        "IBAN Mod-97 Trace": r["iban_mod97_trace"],
                        "Secondary Approver": r["secondary_approver_id"] or "null",
                        "Outcome": r["outcome"],
                        "Reason(s)": " & ".join(r["reasons"]) if r["reasons"] else "OK",
                        "Committed Count": r["committed_count_after"],
                        "Budget Remaining": r["budget_remaining_after"],
                    }
                )
            st.dataframe(pd.DataFrame(df_rows), use_container_width=True)

            st.markdown("#### 3. Standalone Python Verification Script")
            with st.expander("Expand Python Verification Script", expanded=False):
                st.code(standalone_code, language="python")
            st.download_button(
                label="Download Verification Script (.py)",
                data=standalone_code,
                file_name=f"{snap['bridge_handoff']['machine_rule']['receipt_id'].lower()}_tests.py",
                mime="text/x-python",
            )

            st.markdown("#### 4. Save to Export Pack")
            col_save, col_new = st.columns([2, 1])
            with col_save:
                if st.button("Save Rule & Transfer Sequence to Export Pack", type="primary", use_container_width=True):
                    saved_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    entry = {
                        "saved_at_utc": saved_utc,
                        "human_rule_text": snap["human_rule_text"],
                        "bridge_handoff": snap["bridge_handoff"],
                        "governance_checks": {
                            "test_author_id": snap["config"]["test_author_role"],
                            "approver_id": snap["config"]["approver_role"],
                            "dual_verification_confirmed": snap["config"]["dual_verification_confirmed"],
                        },
                        "transfer_results": tx_results,
                        "budget_summary": tx_summary,
                        "generated_test_code": standalone_code,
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
                    st.success(f"Saved `{target_rcpt}` into `{st.session_state.handoff_pack['pack_id']}`.")

            with col_new:
                if st.button("Start New Export Pack", use_container_width=True):
                    new_pack = create_new_handoff_pack()
                    st.session_state.handoff_pack = new_pack
                    st.session_state.custom_transfers = []
                    st.session_state.pack_reset_notice = f"Started new export pack `{new_pack['pack_id']}`."
                    st.rerun()

# RECORDED EXPORT PACK & DOWNLOAD BUTTONS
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
            mr = h["machine_rule"]
            sb = h["structural_budget"]
            gc = r["governance_checks"]
            audit_rows.append(
                {
                    "Receipt ID": mr["receipt_id"],
                    "Account": mr["account_type"],
                    "Max Single (GBP)": mr["max_single_payment_gbp"],
                    "Max Daily": mr["max_daily_transfers"],
                    "Window Mode": mr["window_mode"],
                    "Carryover Policy": mr["window_carryover_policy"],
                    "Budget Total": sb.get("capacity", "Omitted (Carryover)"),
                    "Budget Rate": sb["structural_cost_per_permit"],
                    "Payload SHA-256": h["payload_sha256"][:16] + "...",
                    "Test Author": gc["test_author_id"],
                    "Approver": gc["approver_id"],
                }
            )
        st.dataframe(pd.DataFrame(audit_rows), use_container_width=True)

        dl1, dl2 = st.columns(2)
        dl1.download_button(
            label="Download Export Pack (Markdown)",
            data=render_markdown_handoff_pack(pack),
            file_name=f"{pack['pack_id']}_export.md",
            mime="text/markdown",
            use_container_width=True,
        )
        dl2.download_button(
            label="Download Bridge Handoff Pack (JSON)",
            data=canonical_json(pack),
            file_name=f"{pack['pack_id']}_handoff.json",
            mime="application/json",
            use_container_width=True,
        )
