"""Machine-readable JSON reporter for CI and tooling integrations."""

from __future__ import annotations

import json

from aicode.models import ScanResult


def format_json_report(result: ScanResult) -> str:
    """Serialize ScanResult into formatted JSON."""
    return json.dumps(result.to_dict(), indent=2)
