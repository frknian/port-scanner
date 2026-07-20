"""Export scan results to JSON, CSV or plain text."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from ..scanner.base import PortResult


def export_json(results: list[PortResult], path: str | Path, target: str) -> None:
    payload = {
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "open_ports": len(results),
        "results": [asdict(r) for r in results],
    }
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def export_csv(results: list[PortResult], path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=["port", "protocol", "state", "service", "banner"]
        )
        writer.writeheader()
        for result in results:
            writer.writerow(asdict(result))


def export_txt(results: list[PortResult], path: str | Path, target: str) -> None:
    lines = [f"Scan results for {target}", ""]
    lines.extend(format_line(r) for r in results)
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def format_line(result: PortResult) -> str:
    """Single aligned table row, reused by the CLI and the txt export."""
    label = f"{result.port}/{result.protocol}"
    banner = f"  {result.banner}" if result.banner else ""
    return f"{label:<10}{result.state:<14}{result.service:<14}{banner}".rstrip()
