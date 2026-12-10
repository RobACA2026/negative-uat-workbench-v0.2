import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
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

# =====================================================================
# ACCOUNT POLICY MATRIX: BASELINE (001) VS. POST-UPDATE (002) (GBP)
# =====================================================================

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
                "window_mode": "ROLLING_24H",
                "window_carryover_policy": "CARRY_FORWARD",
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
                "window_mode": "ROLLING_24H",
                "window_carryover_policy": "CARRY_FORWARD",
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
                "window_mode": "ROLLING_24H",
                "window_carryover_policy": "CARRY_FORWARD",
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
                "window_mode": "ROLLING_24H",
                "window_carryover_policy": "CARRY_FORWARD",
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
                "window_mode": "ROLLING_24H",
                "window_carryover_policy": "CARRY_FORWARD",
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
                "window_mode": "ROLLING_24H",
                "window_carryover_policy": "CARRY_FORWARD",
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
                "window_mode": "ROLLING_24H",
                "window_carryover_policy": "CARRY_FORWARD",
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
                "window_mode": "ROLLING_24H",
                "window_carryover_policy": "CARRY_FORWARD",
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
        "label": "T9: 2,500 GBP to UK (GB) — Missing 2nd Approver",
        "amount_gbp": 2500,
        "iban": "GB33 BUKB 2020 1555 5555 55",
        "primary_approver_id": "UK-OPS-LEAD-01",
        "secondary_approver_id": None,
    },
]

# =====================================================================
# DETERMINISTIC HELPERS (ZERO AI / PURE RULE & HASH LOGIC)
# =====================================================================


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
