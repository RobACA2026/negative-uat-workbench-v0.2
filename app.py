import hashlib
import hmac
import json
import os
import uuid
from datetime import date, datetime, timezone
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
    page_title="Negative UAT Workbench",
    layout="wide",
)

# Item 02: Constrain maximum content width so wide monitors remain comfortable to scan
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
        "layer": "Execution Plane (NC2.5 Deterministic Engine)",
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

UTC_TIME_OPTIONS = [f"{hour:02d}:{minute:02d}:00" for hour in range(24) for minute in (0, 30)]
UTC_TIME_OPTIONS.append("23:59:59")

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


def format_utc_timestamp(selected_date: date, selected_time: str) -> str:
    return f"{selected_date.isoformat()}T{selected_time}Z"


def sha256_canonical(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def verify_role_password(role_name: str, entered_password: str) -> bool:
    expected = ROLE_PASSWORDS.get(role_name)
    if expected is None or not isinstance(entered_password, str):
        return False
    return hmac.compare_digest(entered_password, expected)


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
        f"Rule {cfg['receipt_id']} (Account Type: {cfg['account_type']}): Allow {scope_text} up to "
        f"GBP {int(cfg['max_single_payment_gbp']):,} per single transfer and "
        f"{int(cfg['max_daily_transfers'])} transfer(s) per {cfg['window_mode']} window [{boundary_note}] "
        f"({cfg['window_carryover_policy']}). {dual_text} {budget_text} "
        f"Active from {cfg['valid_from']} to {cfg['valid_until']}. "
        f"Authored by {cfg['test_author_role']} and approved by {cfg['approver_role']}."
    )


def build_bridge_handoff_payload(
    cfg: Dict[str, Any], hmac_secret: str = "PILOT-BRIDGE-HMAC-KEY"
) -> Dict[str, Any]:
    account_type_val = str(cfg.get("account_type") or "CUSTOM").strip() or "CUSTOM"
    machine_rule = {
        "account_type": account_type_val,
        "dual_authorisation_required": bool(cfg["dual_authorisation_required"]),
        "max_daily_transfers": int(cfg["max_daily_transfers"]),
        "max_single_payment_gbp": int(cfg["max_single_payment_gbp"]),
        "national_transfers_only": bool(cfg["national_transfers_only"]),
        "receipt_id": str(cfg["receipt_id"]).strip(),
        "rule_type": "PAYMENT_AND_TRANSFER_CONTROLS",
        "window_carryover_policy": str(cfg["window_carryover_policy"]),
        "window_mode": str(cfg["window_mode"]),
    }

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    authority_grant = {
        "grant_id": f"GRANT-{str(cfg['receipt_id']).strip()}",
        "test_author_id": str(cfg["test_author_role"]).strip(),
        "approver_id": str(cfg["approver_role"]).strip(),
        "valid_from": str(cfg["valid_from"]).strip(),
        "valid_until": str(cfg["valid_until"]).strip(),
        "issued_at_utc": now_iso,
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
    handoff_literal = json.dumps(handoff, indent=2)
    transfers_literal = json.dumps(transfers, indent=2)
    lines = [
        '"""Deterministic Rule & Sequential 9-Transfer Verification."""',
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
        "# Custom Rule Bridge Handoff & Sequential Test Pack (GBP)",
        f"- **Pack ID:** {pack['pack_id']}",
        f"- **Created (UTC):** {pack['created_utc']}",
        f"- **Workbench Version:** {pack.get('workbench_version', WORKBENCH_VERSION)}",
        f"- **Reference Repo:** {pack.get('source_repo_ref', SOURCE_REPO_REF)}",
        f"- **Target Engine:** {pack['target_engine']}",
        f"- **Recorded Rules:** {len(pack['rules'])}",
        "",
        "## Audit Trail",
        "| Receipt ID | Account Type | Max Single (GBP) | Max Daily | Window Mode | Carryover Policy | Dual Auth | National Only | Structural Budget | Valid From | Valid Until | Payload SHA-256 | Test Author | Approver |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for entry in pack["rules"]:
        h = entry["bridge_handoff"]
        mr = h["machine_rule"]
        sb = h["structural_budget"]
        ag = h.get("authority_grant", {})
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
            f"{ag.get('valid_from', '')} | {ag.get('valid_until', '')} | "
            f"{h['payload_sha256'][:16]}... | {gc['test_author_id']} | {gc['approver_id']} |"
        )

    lines.extend(["", "---", ""])
    for idx, entry in enumerate(pack["rules"], start=1):
        h = entry["bridge_handoff"]
        mr = h["machine_rule"]
        ag = h.get("authority_grant", {})
        lines.extend(
            [
                f"## {idx}. {mr['receipt_id']} ({mr['account_type']})",
                f"- **Summary:** {entry['human_rule_text']}",
                f"- **Window Mode:** `{mr['window_mode']}` | **Carryover Policy:** `{mr['window_carryover_policy']}`",
                f"- **Validity Window (UTC):** `{ag.get('valid_from', '')}` to `{ag.get('valid_until', '')}`",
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
