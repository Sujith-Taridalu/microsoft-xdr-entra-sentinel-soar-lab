#!/usr/bin/env python3
"""Validate the public portfolio contract without third-party dependencies."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
ALLOWED_STATUSES = {"planned", "license_gated", "observed", "validated", "retired"}

REQUIRED_COLUMNS = {
    "assets.csv": {"asset_id", "asset_name", "asset_type", "platform", "status"},
    "detections.csv": {
        "detection_id",
        "platform",
        "source_table",
        "status",
        "rule_version",
        "positive_simulation_id",
        "benign_simulation_id",
        "evidence_ref",
    },
    "simulations.csv": {
        "simulation_id",
        "detection_id",
        "test_type",
        "risk_level",
        "cleanup_required",
        "status",
        "procedure_ref",
    },
    "automations.csv": {
        "automation_id",
        "trigger",
        "status",
        "automatic_actions",
        "human_approval_required",
        "disruptive_actions",
        "evidence_ref",
    },
    "runs.csv": {
        "run_id",
        "simulation_id",
        "test_type",
        "platform",
        "started_at_utc",
        "ended_at_utc",
        "status",
        "cleanup_verified",
        "evidence_ref",
    },
    "incidents.csv": {
        "incident_id",
        "run_id",
        "case_type",
        "created_at_utc",
        "disposition",
        "cleanup_verified",
        "evidence_ref",
        "case_report_ref",
    },
    "cloud-usage.csv": {
        "usage_id",
        "service",
        "resource_type",
        "quantity",
        "unit",
        "cost_usd",
        "status",
        "evidence_ref",
    },
}

ID_COLUMNS = {
    "assets.csv": "asset_id",
    "detections.csv": "detection_id",
    "simulations.csv": "simulation_id",
    "automations.csv": "automation_id",
    "runs.csv": "run_id",
    "incidents.csv": "incident_id",
    "cloud-usage.csv": "usage_id",
}

QUERY_PATHS = {
    "IDN-001": ROOT / "detections/sentinel/IDN-001-repeated-failed-signins.kql",
    "IDN-002": ROOT / "detections/sentinel/IDN-002-directory-role-assignment.kql",
    "EDR-001": ROOT / "detections/defender/EDR-001-suspicious-powershell.kql",
    "XDR-001": ROOT / "detections/sentinel/XDR-001-identity-endpoint-correlation.kql",
}

SECRET_PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "secret assignment": re.compile(
        r"(?i)(password|client[_-]?secret|api[_-]?key|access[_-]?token)\s*[:=]\s*[\"']?[^\s,\"']{8,}"
    ),
    "Azure subscription path": re.compile(r"/subscriptions/[0-9a-fA-F-]{36}"),
    "tenant identifier": re.compile(r"(?i)(tenant|directory)[_-]?id\s*[:=]\s*[0-9a-fA-F-]{36}"),
    "private IPv4 address": re.compile(
        r"(?<![0-9])(?:10(?:\.[0-9]{1,3}){3}|192\.168(?:\.[0-9]{1,3}){2}|"
        r"172\.(?:1[6-9]|2[0-9]|3[01])(?:\.[0-9]{1,3}){2})(?![0-9])"
    ),
}


def read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        return reader.fieldnames or [], list(reader)


def as_bool(value: str) -> bool | None:
    normalized = value.strip().lower()
    if normalized in {"true", "yes", "1"}:
        return True
    if normalized in {"false", "no", "0"}:
        return False
    return None


def validate_registries(errors: list[str]) -> dict[str, list[dict[str, str]]]:
    tables: dict[str, list[dict[str, str]]] = {}
    for filename, required in REQUIRED_COLUMNS.items():
        path = DATA / filename
        if not path.exists():
            errors.append(f"missing registry: data/{filename}")
            continue
        columns, rows = read_csv(path)
        missing = required - set(columns)
        if missing:
            errors.append(f"{filename}: missing columns {sorted(missing)}")
        id_column = ID_COLUMNS[filename]
        values = [row.get(id_column, "").strip() for row in rows]
        populated = [value for value in values if value]
        duplicates = sorted({value for value in populated if populated.count(value) > 1})
        if duplicates:
            errors.append(f"{filename}: duplicate IDs {duplicates}")
        for row in rows:
            status = row.get("status", "").strip()
            if status and status not in ALLOWED_STATUSES:
                errors.append(f"{filename}: unsupported status {status!r}")
        tables[filename] = rows

    simulations = {
        row["simulation_id"]: row
        for row in tables.get("simulations.csv", [])
        if row.get("simulation_id")
    }
    detections = {
        row["detection_id"]: row
        for row in tables.get("detections.csv", [])
        if row.get("detection_id")
    }

    for detection_id, detection in detections.items():
        query_path = QUERY_PATHS.get(detection_id)
        if query_path is None or not query_path.exists():
            errors.append(f"{detection_id}: missing mapped KQL query")
        else:
            header = query_path.read_text(encoding="utf-8").splitlines()[0]
            match = re.match(rf"//\s*{re.escape(detection_id)}\s+v(\S+)", header)
            if not match:
                errors.append(f"{detection_id}: KQL header lacks a version")
            elif match.group(1) != detection.get("rule_version", ""):
                errors.append(
                    f"{detection_id}: KQL header v{match.group(1)} != "
                    f"detections.csv {detection.get('rule_version')}"
                )
        for field, expected_type in (
            ("positive_simulation_id", "positive"),
            ("benign_simulation_id", "benign_control"),
        ):
            simulation_id = detection.get(field, "")
            simulation = simulations.get(simulation_id)
            if simulation is None:
                errors.append(f"{detection_id}: unknown simulation {simulation_id}")
            elif simulation.get("test_type") != expected_type:
                errors.append(
                    f"{detection_id}: {simulation_id} is not typed {expected_type}"
                )
        if detection.get("status") == "validated" and not detection.get("evidence_ref"):
            errors.append(f"{detection_id}: validated without evidence_ref")

    for simulation_id, simulation in simulations.items():
        if simulation.get("detection_id") not in detections:
            errors.append(f"{simulation_id}: unknown detection_id")
        procedure = ROOT / simulation.get("procedure_ref", "")
        if not procedure.is_file():
            errors.append(f"{simulation_id}: missing procedure {procedure.relative_to(ROOT)}")
        if as_bool(simulation.get("cleanup_required", "")) is not True:
            errors.append(f"{simulation_id}: cleanup_required must be true")

    for row in tables.get("automations.csv", []):
        if as_bool(row.get("human_approval_required", "")) is not True:
            errors.append(f"{row.get('automation_id')}: human approval must be required")
        if row.get("status") == "validated" and not row.get("evidence_ref"):
            errors.append(f"{row.get('automation_id')}: validated without evidence_ref")

    for row in tables.get("incidents.csv", []):
        case_ref = row.get("case_report_ref", "").strip()
        if not case_ref:
            errors.append(f"{row.get('incident_id')}: missing case_report_ref")
        elif not (ROOT / case_ref).is_file():
            errors.append(f"{row.get('incident_id')}: missing case report {case_ref}")

    return tables


def validate_evidence(errors: list[str]) -> None:
    path = ROOT / "evidence/index.csv"
    columns, rows = read_csv(path)
    required = {
        "evidence_id",
        "artifact_type",
        "related_record_id",
        "public_path",
        "sha256",
        "redacted",
        "recorded_at_utc",
    }
    if required - set(columns):
        errors.append("evidence/index.csv: missing required columns")
    ids = [row.get("evidence_id", "") for row in rows if row.get("evidence_id")]
    if len(ids) != len(set(ids)):
        errors.append("evidence/index.csv: duplicate evidence IDs")
    for row in rows:
        public_path = ROOT / row.get("public_path", "")
        if not public_path.is_file():
            errors.append(f"{row.get('evidence_id')}: missing public artifact")
            continue
        digest = hashlib.sha256(public_path.read_bytes()).hexdigest()
        if digest != row.get("sha256", "").lower():
            errors.append(f"{row.get('evidence_id')}: SHA-256 mismatch")
        if as_bool(row.get("redacted", "")) is not True:
            errors.append(f"{row.get('evidence_id')}: public evidence not marked redacted")


def scan_public_files(errors: list[str]) -> None:
    excluded = {".git", "__pycache__", ".pytest_cache", "private"}
    checked_suffixes = {
        ".md",
        ".csv",
        ".json",
        ".kql",
        ".py",
        ".yml",
        ".yaml",
        ".mmd",
        ".bicep",
    }
    for path in ROOT.rglob("*"):
        if not path.is_file() or excluded.intersection(path.parts):
            continue
        if path.suffix not in checked_suffixes and path.name != ".gitignore":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"unexpected binary file: {path.relative_to(ROOT)}")
            continue
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                errors.append(f"{path.relative_to(ROOT)}: possible {label}")
        if path.suffix == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError as error:
                errors.append(f"{path.relative_to(ROOT)}: invalid JSON: {error}")


def validate_markdown_links(errors: list[str]) -> None:
    """Reject broken repository-local Markdown links in public documentation."""

    link_pattern = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
    root = ROOT.resolve()
    for path in ROOT.rglob("*.md"):
        if {".git", "private"}.intersection(path.parts):
            continue
        text = path.read_text(encoding="utf-8")
        for raw_target in link_pattern.findall(text):
            target = raw_target.strip().strip("<>")
            if target.startswith(("https://", "http://", "mailto:", "#")):
                continue
            target = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not target:
                continue
            candidate = (path.parent / target).resolve()
            if not candidate.is_relative_to(root):
                errors.append(
                    f"{path.relative_to(ROOT)}: local link escapes repository: {raw_target}"
                )
            elif not candidate.exists():
                errors.append(
                    f"{path.relative_to(ROOT)}: broken local link: {raw_target}"
                )


def validate_soar_contracts(errors: list[str]) -> None:
    safe = json.loads((ROOT / "automation/SOAR-001-workflow-contract.json").read_text())
    response = json.loads((ROOT / "automation/SOAR-002-response-contract.json").read_text())
    forbidden = {"disable_identity", "revoke_sessions", "reset_password", "isolate_device", "delete_resource"}
    if forbidden.intersection(safe["automatic_actions"]):
        errors.append("SOAR-001 includes a prohibited automatic action")
    if not forbidden.issubset(set(safe["prohibited_automatic_actions"])):
        errors.append("SOAR-001 does not explicitly prohibit all disruptive actions")
    if not safe.get("fail_closed") or not safe.get("human_approval_required_for_state_change"):
        errors.append("SOAR-001 must fail closed and require approval for state changes")
    if not response.get("fail_closed") or not response.get("human_approval_required"):
        errors.append("SOAR-002 must fail closed and require human approval")


def collect_errors() -> list[str]:
    errors: list[str] = []
    validate_registries(errors)
    validate_evidence(errors)
    scan_public_files(errors)
    validate_markdown_links(errors)
    validate_soar_contracts(errors)
    return errors


def main() -> int:
    errors = collect_errors()
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("Portfolio contracts, evidence boundaries, and SOAR safety checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
