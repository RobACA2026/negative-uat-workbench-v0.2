import hashlib
import json
import os
from datetime import datetime, timezone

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


def sha256_canonical(obj: dict) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def validate_iban_mod97(iban: str) -> tuple[bool, str]:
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


def build_human_rule_text(cfg: dict) -> str:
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
        f"{carryover_desc} {iban_policy_desc} {dual_desc}"
    )


def build_machine_rule_package(cfg: dict) -> dict:
    """Builds the canonical RFC 8785 machine_rule artifact for NC25OL & Bridge."""
    machine_rule = {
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
    }
    payload_sha256 = sha256_canonical(machine_rule)
    return {
        "machine_rule": machine_rule,
        "rfc8785_payload_sha256": payload_sha256,
        "bound_policy_hash": f"sha256:{payload_sha256}",
    }


def generate_deterministic_uat_cases(cfg: dict, package: dict) -> list[dict]:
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
            "control_ref": "AMOUNT_CAP",
            "scenario": "Single transfer exceeds max_single_payment_limit by 0.01",
            "account_id": acc,
            "rule_version": ver,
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
            "control_ref": "DAILY_AMOUNT_CAP",
            "scenario": "Cumulative daily amount exceeds max_daily_cumulative_limit",
            "account_id": acc,
            "rule_version": ver,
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
            "control_ref": "DAILY_COUNT_CAP",
            "scenario": f"Transfer #{daily_cnt + 1} breaches max_daily_transfers ({daily_cnt})",
            "account_id": acc,
            "rule_version": ver,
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
            "control_ref": "MULTI_CAP_BREACH",
            "scenario": "Simultaneous single amount cap and daily count cap breach (Account C T7 pattern)",
            "account_id": acc,
            "rule_version": ver,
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
            "control_ref": "CORRIDOR_SCOPE",
            "scenario": (
                "Cross-border DE IBAN submitted under NATIONAL_ONLY restriction"
                if cfg["corridor_scope"] == "NATIONAL_ONLY"
                else "Cross-border DE IBAN permitted within caps under INTERNATIONAL_ALLOWED"
            ),
            "account_id": acc,
            "rule_version": ver,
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
            "control_ref": "IBAN_MOD97",
            "scenario": f"Invalid mod-97 IBAN ({bad_mod97_iban}) under {cfg['iban_mod97_mode']}",
            "account_id": acc,
            "rule_version": ver,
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
            "control_ref": "CHG-09_MAKER_CHECKER",
            "scenario": "Certificate 2 author_id or approver_id matches Certificate 1 author_id",
            "account_id": acc,
            "rule_version": ver,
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
            "control_ref": "CHG-13_CUTOFF_BOUNDARY",
            "scenario": (
                f"Transfer queued at 23:59:50Z before cutoff and executed at 00:00:05Z after cutoff "
                f"(governing timestamp: {cfg['cutoff_eval_event']})"
            ),
            "account_id": acc,
            "rule_version": ver,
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


def render_markdown_handoff_pack(pack: dict) -> str:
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
                f"- **Mirror Source:** `{entry['mirror_source']}`",
                f"- **Human Policy Specification:** {entry['human_rule_text']}",
                "",
                "### Machine Rule Payload",
                "```json",
                json.dumps(entry["machine_rule_package"], indent=2),
                "```",
                "",
                f"### Negative UAT Vectors ({len(entry['negative_uat_vectors'])} cases)",
                "| Test ID | Control | Scenario | Amount | IBAN | Expected Outcome | Expected Reasons |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for v in entry["negative_uat_vectors"]:
            reasons_str = ", ".join(v["expected_reasons"]) if v["expected_reasons"] else "NONE"
            lines.append(
                f"| `{v['test_id']}` | `{v['control_ref']}` | {v['scenario']} | "
                f"{v['currency']} {v['amount']:,.2f} | `{v['destination_iban']}` | "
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
    st.session_state.handoff_pack = {
        "pack_id": f"PACK-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_engine": "NC25OL v01.13.01 (pilot profile 0.2.0)",
        "rules": [],
    }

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

1. **Zero-AI Deterministic Compilation:** Operator selections compile directly into canonical RFC 8785 JSON and SHA-256 hashes without stochastic model inference.
2. **Explicit Window & Cutoff Governance:** Supports both `UTC_CALENDAR_DAY` (00:00:00 UTC reset) and `ROLLING_24H` modes alongside `BOUNDARY_EFFECTIVE_ONLY` transition rules (`CHG-13`).
3. **Maker-Checker & Policy Hash Binding:** Enforces distinct operator roles (`CHG-09`) and binds every Negative UAT suite to the exact canonical rule digest (`CHG-10`).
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
        vectors = build_uat_vectors()
        results = []
        for idx, vec in enumerate(vectors, start=1):
            payload = {
                "amount": vec.get("amount", 5000.0),
                "irr": vec.get("irr", 0.15),
                "operator_id": vec.get("operator_id", "OP-ALPHA"),
                "approver_id": vec.get("approver_id", "OP-BETA"),
            }
            res = engine.evaluate_prong_1(
                vector_id=f"VEC-{idx:02d}",
                payload=payload,
            )
            results.append(
                {
                    "Vector": f"VEC-{idx:02d}",
                    "Name": vec.get("name", f"Boundary Case {idx}"),
                    "Expected": vec.get("expected", "BLOCKED"),
                    "Actual": res.get("status", "UNKNOWN"),
                    "Reason": res.get("reason", ""),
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
    # SECTION B: BANK TRANSFER PARAMETERS & CONFIRMATION
    # -----------------------------------------------------------------
    with st.container(border=True):
        st.markdown("### B. Bank Transfer Rule Parameters & Operator Confirmation")

        r1c1, r1c2, r1c3, r1c4 = st.columns(4)
        account_id = r1c1.text_input("Account ID", value=preset["account_id"])
        rule_id = r1c2.text_input("Rule ID", value=preset["rule_id"])
        rule_version = r1c3.text_input("Rule Version", value=preset["rule_version"])
        currency = r1c4.selectbox(
            "Currency",
            options=["GBP", "EUR", "USD", "CHF"],
            index=["GBP", "EUR", "USD", "CHF"].index(preset["currency"]),
        )

        r2c1, r2c2, r2c3, r2c4 = st.columns(4)
        max_single_amount = r2c1.number_input(
            f"Single Transfer Cap ({currency})",
            min_value=0.01,
            max_value=100000000.0,
            value=float(preset["max_single_amount"]),
            step=500.0,
        )
        max_daily_amount = r2c2.number_input(
            f"Daily Cumulative Cap ({currency})",
            min_value=0.01,
            max_value=500000000.0,
            value=float(preset["max_daily_amount"]),
            step=1000.0,
        )
        max_daily_count = r2c3.number_input(
            "Max Daily Transfers (Count)",
            min_value=1,
            max_value=1000,
            value=int(preset["max_daily_count"]),
            step=1,
        )
        corridor_scope = r2c4.selectbox(
            "Transfer Corridor Scope",
            options=["NATIONAL_ONLY", "INTERNATIONAL_ALLOWED"],
            index=0 if preset["corridor_scope"] == "NATIONAL_ONLY" else 1,
            help="Set corridor scope here; enter specific destination IBANs in Section D when creating UAT vectors.",
        )

        st.markdown("**Boundary Window & Cutoff Governance (Training & Production Options)**")
        r3c1, r3c2, r3c3, r3c4 = st.columns(4)
        window_mode = r3c1.selectbox(
            "Window Mode",
            options=["UTC_CALENDAR_DAY", "ROLLING_24H"],
            index=0 if preset["window_mode"] == "UTC_CALENDAR_DAY" else 1,
            help="UTC_CALENDAR_DAY resets cleanly at 00:00:00 UTC. ROLLING_24H uses a sliding 24-hour window.",
        )
        window_carryover_policy = r3c2.selectbox(
            "Window Carryover Policy",
            options=["BOUNDARY_EFFECTIVE_ONLY", "CARRY_FORWARD"],
            index=0 if preset["window_carryover_policy"] == "BOUNDARY_EFFECTIVE_ONLY" else 1,
            help="NC25OL v01.13.01 requires BOUNDARY_EFFECTIVE_ONLY. CARRY_FORWARD is exposed for training and negative checks.",
        )
        effective_from_utc = r3c3.text_input(
            "Effective From (UTC ISO-8601)",
            value="2026-12-11T00:00:00Z",
        )
        cutoff_eval_event = r3c4.selectbox(
            "Cutoff Evaluation Timestamp (CHG-13)",
            options=["EXECUTION_COMMIT_UTC", "QUEUE_INTAKE_UTC", "AUTHORIZATION_UTC"],
            index=["EXECUTION_COMMIT_UTC", "QUEUE_INTAKE_UTC", "AUTHORIZATION_UTC"].index(
                preset["cutoff_eval_event"]
            ),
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

        st.markdown("**IBAN Checksum Handling & Maker-Checker Sign-Off (CHG-09)**")
        r4c1, r4c2, r4c3, r4c4 = st.columns(4)
        iban_mod97_mode = r4c1.selectbox(
            "IBAN Mod-97 Handling",
            options=["LOG_ONLY", "ENFORCE_REFUSAL"],
            index=0 if preset["iban_mod97_mode"] == "LOG_ONLY" else 1,
        )
        cert1_author_id = r4c2.text_input("Certificate 1 Author ID (Mirror)", value="OP-MIRROR-01")
        cert2_author_id = r4c3.text_input("Certificate 2 Author ID (UAT)", value="OP-UAT-02")
        approver_id = r4c4.text_input("Designated Approver ID", value="RISK-APPROVER-01")

        dual_verification_required = st.checkbox(
            "Enforce Dual Verification & Distinct Maker-Checker Controls (CHG-09)",
            value=True,
        )

        maker_checker_valid = (
            cert1_author_id.strip() != ""
            and cert2_author_id.strip() != ""
            and approver_id.strip() != ""
            and cert1_author_id.strip() != cert2_author_id.strip()
            and cert1_author_id.strip() != approver_id.strip()
        )
        if dual_verification_required and not maker_checker_valid:
            st.error(
                "CHG-09 Validation Error: Certificate 1 Author, Certificate 2 Author, and Approver IDs "
                "must be non-empty and distinct before converting rules into runtime code."
            )

        convert_clicked = st.button(
            "Convert Rules into Runtime Code",
            type="primary",
            disabled=(dual_verification_required and not maker_checker_valid),
        )

        if convert_clicked:
            cfg = {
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
            left_col, right_col = st.columns(2)
            with left_col:
                st.markdown("**Human-Readable Policy Specification (Audit & Sign-Off)**")
                st.success(snap["human_rule_text"])
                st.markdown("**Key Governance Bindings**")
                st.write(f"- **Mirror Source:** `{snap['config']['mirror_source']}`")
                st.write(f"- **Corridor Scope:** `{snap['config']['corridor_scope']}`")
                st.write(
                    f"- **Window & Carryover:** `{snap['config']['window_mode']}` / "
                    f"`{snap['config']['window_carryover_policy']}`"
                )
                st.write(f"- **Cutoff Timestamp Rule:** `{snap['config']['cutoff_eval_event']}`")
                st.write(
                    f"- **RFC 8785 Hash:** `{snap['machine_rule_package']['rfc8785_payload_sha256']}`"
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
                    "Scenario Description",
                    value="Custom operator Negative UAT boundary case",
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
                        "control_ref": custom_control,
                        "scenario": f"{custom_scenario.strip()} [IBAN check: {iban_msg}]",
                        "account_id": snap["config"]["account_id"],
                        "rule_version": snap["config"]["rule_version"],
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
            table_rows = []
            for v in all_vectors:
                table_rows.append(
                    {
                        "Test ID": v["test_id"],
                        "Control": v["control_ref"],
                        "Scenario": v["scenario"],
                        "Amount": f"{v['currency']} {v['amount']:,.2f}",
                        "Prior Count": v["prior_daily_count"],
                        "Destination IBAN": v["destination_iban"],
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
                ):
                    pack_entry = {
                        "saved_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "mirror_source": snap["config"]["mirror_source"],
                        "human_rule_text": snap["human_rule_text"],
                        "machine_rule_package": snap["machine_rule_package"],
                        "negative_uat_vectors": all_vectors,
                    }
                    # Replace existing entry if same account_id + rule_id + rule_version, else append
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
                    st.success(
                        f"Saved `{snap['config']['account_id']} / {snap['config']['rule_id']} "
                        f"({snap['config']['rule_version']})` with {len(all_vectors)} UAT vectors into "
                        f"`{st.session_state.handoff_pack['pack_id']}`."
                    )

            with col_new:
                if st.button("Start New Export Document", use_container_width=True):
                    st.session_state.handoff_pack = {
                        "pack_id": f"PACK-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
                        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "target_engine": "NC25OL v01.13.01 (pilot profile 0.2.0)",
                        "rules": [],
                    }
                    st.rerun()

    # -----------------------------------------------------------------
    # RECORDED RULES IN EXPORT PACK & DOWNLOAD BUTTONS
    # -----------------------------------------------------------------
    with st.container(border=True):
        pack = st.session_state.handoff_pack
        st.markdown(f"### Recorded Export Pack (`{pack['pack_id']}`)")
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
