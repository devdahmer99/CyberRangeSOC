#!/usr/bin/env python3
"""
Conversor de politicas SCA oficiais do Wazuh (ruleset/sca/*.yml) para JSON de referencia do CorpSIEM.
Requer apenas stdlib Python (ou PyYAML se instalado).

Uso:
  python3 scripts/import-wazuh-sca.py --fetch cis_win2022.yml --out engine/rules/sca-cis-win2022.json
  python3 scripts/import-wazuh-sca.py --input /path/to/cis_win2022.yml --out engine/rules/sca-cis-win2022.json
"""
import argparse
import json
import re
import urllib.request
from pathlib import Path

WAZUH_SCA_BASE = "https://raw.githubusercontent.com/wazuh/wazuh/v4.9.0/ruleset/sca/"


def parse_checks_fallback(text: str) -> list[dict]:
    checks: list[dict] = []
    cur: dict | None = None
    for line in text.splitlines():
        m_id = re.match(r"^\s*-\s*id:\s*(\d+)", line)
        if m_id:
            if cur:
                checks.append(cur)
            cur = {"id": f"WAZUH-SCA-{m_id.group(1)}", "title": "", "category": "CIS", "remediation": ""}
            continue
        if cur is None:
            continue
        m_t = re.match(r"^\s*title:\s*[\"']?(.*?)[\"']?\s*$", line)
        if m_t and not cur["title"]:
            cur["title"] = m_t.group(1)
        m_r = re.match(r"^\s*remediation:\s*[\"']?(.*?)[\"']?\s*$", line)
        if m_r and not cur["remediation"]:
            cur["remediation"] = m_r.group(1)
    if cur:
        checks.append(cur)
    return [c for c in checks if c["title"]]


def main() -> None:
    parser = argparse.ArgumentParser(description="Exporta checks SCA oficiais do Wazuh para JSON do CorpSIEM.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Arquivo YAML SCA local do Wazuh")
    group.add_argument("--fetch", help="Nome do arquivo em wazuh/wazuh ruleset/sca/ (ex: cis_win2022.yml)")
    parser.add_argument("--out", required=True, help="Arquivo JSON de destino")
    args = parser.parse_args()

    if args.input:
        text = Path(args.input).read_text(encoding="utf-8", errors="ignore")
    else:
        url = WAZUH_SCA_BASE + args.fetch
        req = urllib.request.Request(url, headers={"User-Agent": "CorpSIEM-SCAImporter/1.0"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            text = resp.read().decode("utf-8", errors="ignore")

    checks = parse_checks_fallback(text)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"source": args.input or args.fetch, "total": len(checks), "checks": checks}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[OK] {len(checks)} checks SCA exportados para {out}")


if __name__ == "__main__":
    main()
