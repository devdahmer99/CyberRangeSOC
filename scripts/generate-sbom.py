#!/usr/bin/env python3
"""
Gera SBOM (Software Bill of Materials) simplificado em JSON (formato inventario CycloneDX-like)
para auditorias corporativas (Rust Cargo.lock + .NET CorpSec.slnx).
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "sbom.json"


def parse_cargo_lock(path: Path, group: str) -> list[dict]:
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8", errors="ignore")
    comps = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'name\s*=\s*"([^"]+)"', block)
        ver = re.search(r'version\s*=\s*"([^"]+)"', block)
        if name and ver:
            comps.append({
                "type": "library",
                "ecosystem": "cargo",
                "module": group,
                "name": name.group(1),
                "version": ver.group(1),
                "purl": f"pkg:cargo/{name.group(1)}@{ver.group(1)}",
            })
    return comps


def parse_csproj_files() -> list[dict]:
    comps = []
    for csproj in sorted(ROOT.glob("src/*/*.csproj")):
        text = csproj.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r'PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', text):
            comps.append({
                "type": "library",
                "ecosystem": "nuget",
                "module": csproj.stem,
                "name": m.group(1),
                "version": m.group(2),
                "purl": f"pkg:nuget/{m.group(1)}@{m.group(2)}",
            })
    return comps


def main() -> None:
    components = (
        parse_cargo_lock(ROOT / "engine" / "Cargo.lock", "corpsiem-engine")
        + parse_cargo_lock(ROOT / "agent" / "Cargo.lock", "corpsiem-agent")
        + parse_csproj_files()
    )
    sbom = {
        "bomFormat": "CycloneDX-Lite",
        "specVersion": "1.5",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "component": {"name": "CorpSIEM", "version": "3.0.0"},
        "totalComponents": len(components),
        "components": components,
    }
    OUT.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    print(f"[OK] SBOM gerado em {OUT} ({len(components)} componentes)")


if __name__ == "__main__":
    main()
