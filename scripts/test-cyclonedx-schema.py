#!/usr/bin/env python3
"""Validate a generated SBOM against the vendored official CycloneDX 1.7 JSON Schema."""

from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    from jsonschema import Draft7Validator, FormatChecker
except ImportError as exc:
    print(
        "Missing test dependency: install "jsonschema[format]==4.26.0" before running "
        "the CycloneDX schema acceptance test.",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "cyclonedx" / "bom-1.7.schema.json"


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python scripts/test-cyclonedx-schema.py <sbom.json>", file=sys.stderr)
        return 2

    bom_path = Path(sys.argv[1])
    try:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        bom = json.loads(bom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Unable to load CycloneDX schema or BOM: {exc}", file=sys.stderr)
        return 2

    Draft7Validator.check_schema(schema)
    validator = Draft7Validator(schema, format_checker=FormatChecker())
    errors = sorted(
        validator.iter_errors(bom),
        key=lambda error: (list(map(str, error.absolute_path)), error.message),
    )
    if errors:
        print(
            f"CycloneDX 1.7 JSON Schema validation failed with {len(errors)} error(s):",
            file=sys.stderr,
        )
        for error in errors[:30]:
            location = "/" + "/".join(str(part) for part in error.absolute_path)
            print(f"- {location or '/'}: {error.message}", file=sys.stderr)
        if len(errors) > 30:
            print(f"- ... and {len(errors) - 30} additional error(s)", file=sys.stderr)
        return 1

    print("Official CycloneDX 1.7 JSON Schema validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
