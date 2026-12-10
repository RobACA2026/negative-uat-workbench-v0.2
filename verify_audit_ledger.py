import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional

from governance_engine import WitnessLedger, load_json_if_exists


def verify_artifacts(
    summary_path: Path,
    anchor_path: Path,
    anchor_key: str = "stage1-local-audit-key",
    prior_keys: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    summary = load_json_if_exists(summary_path)
    if summary is None:
        return {
            "valid": False,
            "message": f"Summary file not found: {summary_path}",
            "diagnostic_code": "MISSING_SUMMARY_FILE",
        }

    records = summary.get("ledger_records")
    if not isinstance(records, list):
        return {
            "valid": False,
            "message": "Summary missing valid ledger_records list",
            "diagnostic_code": "MISSING_LEDGER_RECORDS",
        }

    anchor = load_json_if_exists(anchor_path)
    return WitnessLedger.verify_chain_with_diagnostics(
        records=records,
        anchor=anchor,
        anchor_key=anchor_key,
        prior_keys=prior_keys,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify WitnessLedger chain and external anchor.")
    parser.add_argument("--summary", type=str, default="output/pilot_summary.json")
    parser.add_argument("--anchor", type=str, default="output/ledger_anchor.json")
    parser.add_argument("--key", type=str, default="stage1-local-audit-key")
    args = parser.parse_args()

    summary_path = Path(args.summary)
    anchor_path = Path(args.anchor)
    print(f"=== VERIFYING AUDIT LEDGER INTEGRITY: {summary_path.as_posix()} ===")

    diag = verify_artifacts(summary_path=summary_path, anchor_path=anchor_path, anchor_key=args.key)
    if diag["valid"]:
        count = diag["verified_records"]
        print(f"SUCCESS: All {count} records verified successfully. Chain integrity INTACT.")
        raise SystemExit(0)

    print(
        f"FAILURE [{diag.get('diagnostic_code')}]: {diag.get('message')} "
        f"(failed_seq={diag.get('failed_seq')})"
    )
    raise SystemExit(1)


if __name__ == "__main__":
    main()