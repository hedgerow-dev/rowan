"""Write the v2 ScanResult JSON Schema to docs/schema/v2-finding.schema.json.

Run with: uv run python -m rowan2.export_schema
"""

import json
from pathlib import Path

from rowan2.schema import ScanResult

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "docs" / "schema" / "v2-finding.schema.json"


def build_schema() -> dict:
    schema = ScanResult.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    return schema


def render() -> str:
    return json.dumps(build_schema(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def main() -> None:
    SCHEMA_PATH.write_text(render(), encoding="utf-8")
    print(f"wrote {SCHEMA_PATH.name}")


if __name__ == "__main__":
    main()
