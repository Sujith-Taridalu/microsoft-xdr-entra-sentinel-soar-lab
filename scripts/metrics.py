#!/usr/bin/env python3
"""Generate scoped metrics; empty registries produce zero measured claims."""

from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


def rows(filename: str) -> list[dict[str, str]]:
    with (DATA / filename).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def parse_utc(value: str) -> datetime | None:
    value = value.strip()
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def seconds_between(start: str, end: str) -> float | None:
    start_time = parse_utc(start)
    end_time = parse_utc(end)
    if start_time and end_time and end_time >= start_time:
        return (end_time - start_time).total_seconds()
    return None


def build_metrics() -> dict[str, object]:
    detection_rows = rows("detections.csv")
    simulation_rows = rows("simulations.csv")
    automation_rows = rows("automations.csv")
    run_rows = rows("runs.csv")
    incident_rows = rows("incidents.csv")
    usage_rows = rows("cloud-usage.csv")

    automation_durations = []
    response_durations = []
    restoration_durations = []
    for incident in incident_rows:
        for target, start_field, end_field in (
            (automation_durations, "automation_started_at_utc", "tasks_created_at_utc"),
            (response_durations, "approval_recorded_at_utc", "response_completed_at_utc"),
            (restoration_durations, "response_completed_at_utc", "restoration_verified_at_utc"),
        ):
            duration = seconds_between(incident.get(start_field, ""), incident.get(end_field, ""))
            if duration is not None:
                target.append(duration)

    total_cost = 0.0
    for row in usage_rows:
        try:
            total_cost += float(row.get("cost_usd") or 0)
        except ValueError:
            pass

    validated_runs = [row for row in run_rows if row.get("status") == "validated"]
    return {
        "scope": {
            "detection_count": len(detection_rows),
            "simulation_count": len(simulation_rows),
            "automation_count": len(automation_rows),
            "measured_run_count": len(validated_runs),
            "incident_count": len(incident_rows),
        },
        "status": {
            "detections": dict(sorted(Counter(row["status"] for row in detection_rows).items())),
            "automations": dict(sorted(Counter(row["status"] for row in automation_rows).items())),
        },
        "operations": {
            "automation_duration_samples": automation_durations,
            "response_duration_samples": response_durations,
            "restoration_duration_samples": restoration_durations,
        },
        "cloud": {
            "usage_record_count": len(usage_rows),
            "recorded_cost_usd": round(total_cost, 6),
        },
        "claimable_results": len(validated_runs) > 0,
    }


if __name__ == "__main__":
    print(json.dumps(build_metrics(), indent=2, sort_keys=True))

