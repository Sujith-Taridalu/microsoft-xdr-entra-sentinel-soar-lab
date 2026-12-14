#!/usr/bin/env python3
"""Build a private Sentinel watchlist for one synthetic lab identity."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PRIVATE = ROOT / "private"
DEFAULT_OUTPUT = PRIVATE / "lab-identity-scope.csv"


def normalize_upn(value: str) -> str:
    normalized = value.strip().lower()
    if normalized.count("@") != 1 or any(character.isspace() for character in normalized):
        raise ValueError("UPN must contain one @ and no whitespace")
    local, domain = normalized.split("@", 1)
    if not local or "." not in domain:
        raise ValueError("UPN must include a local part and a valid domain")
    return normalized


def write_watchlist(upn: str, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["SearchKey", "AssetId", "Scope"])
        writer.writeheader()
        writer.writerow(
            {
                "SearchKey": normalize_upn(upn),
                "AssetId": "AST-ENTRA-P2-USER-001",
                "Scope": "synthetic-p2-identity",
            }
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create the gitignored lab-identity-scope Sentinel watchlist."
    )
    parser.add_argument("--upn", required=True, help="Synthetic P2 lab user UPN")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    output = args.output.expanduser().resolve()
    if not output.is_relative_to(PRIVATE.resolve()):
        parser.error("output must remain inside the repository's gitignored private/ directory")

    write_watchlist(args.upn, output)
    print(f"Wrote one scoped identity to {output.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
