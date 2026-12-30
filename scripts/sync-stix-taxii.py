#!/usr/bin/env python3
"""
Cliente STIX / TAXII 2.1 para MISP, OpenCTI ou feeds publicos de Threat Intel.
Converte indicadores STIX (IPv4, dominio, SHA-256) para `engine/rules/iocs.yml`
e dispara hot-reload no CorpSIEM Engine.

Uso:
  python3 scripts/sync-stix-taxii.py --url https://taxii.exemplo/api/v2/collections/ID/objects/ --token TOKEN
  python3 scripts/sync-stix-taxii.py --input bundle.stix.json --out engine/rules/iocs.yml
"""

import argparse
import json
import re
import ssl
import urllib.request
from pathlib import Path


def parse_stix_pattern(pattern: str) -> tuple[str, str] | None:
    m_ip = re.search(r"ipv4-addr:value\s*=\s*'([^']+)'", pattern)
    if m_ip:
        return ("ip", m_ip.group(1).strip())
    m_dom = re.search(r"domain-name:value\s*=\s*'([^']+)'", pattern)
    if m_dom:
        return ("domain", m_dom.group(1).strip().lower())
    m_sha = re.search(r"file:hashes\.'SHA-256'\s*=\s*'([0-9a-fA-F]{64})'", pattern)
    if m_sha:
        return ("sha256", m_sha.group(1).strip().lower())
    return None


def extract_iocs(bundle: dict) -> list[dict]:
    out = []
    seen = set()
    for obj in bundle.get("objects", []):
        if obj.get("type") != "indicator":
            continue
        parsed = parse_stix_pattern(obj.get("pattern", ""))
        if not parsed:
            continue
        kind, val = parsed
        key = (kind, val)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "type": kind,
            "value": val,
            "threat": obj.get("name", "STIX Indicator").replace('"', "'"),
            "severity": 9,
            "source": "STIX/TAXII",
        })
    return out


def render_yaml(iocs: list[dict]) -> str:
    lines = []
    for i in iocs:
        lines.append(f"- type: \"{i['type']}\"")
        lines.append(f"  value: \"{i['value']}\"")
        lines.append(f"  threat: \"{i['threat']}\"")
        lines.append(f"  severity: {i['severity']}")
        lines.append(f"  source: \"{i['source']}\"")
    return "\n".join(lines) + ("\n" if lines else "")


def main() -> None:
    p = argparse.ArgumentParser()
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="Endpoint TAXII 2.1 /objects/")
    src.add_argument("--input", help="Arquivo local STIX 2.1 bundle JSON")
    p.add_argument("--token", default="")
    p.add_argument("--insecure", action="store_true")
    p.add_argument("--out", default="engine/rules/iocs-stix.yml")
    p.add_argument("--reload-url", default="")
    p.add_argument("--api-key", default="")
    args = p.parse_args()

    if args.input:
        bundle = json.loads(Path(args.input).read_text(encoding="utf-8"))
    else:
        headers = {"Accept": "application/taxii+json;version=2.1", "User-Agent": "CorpSIEM/3.1"}
        if args.token:
            headers["Authorization"] = f"Bearer {args.token}"
        ctx = ssl._create_unverified_context() if args.insecure else None
        req = urllib.request.Request(args.url, headers=headers)
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            bundle = json.loads(resp.read().decode("utf-8"))

    iocs = extract_iocs(bundle)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_yaml(iocs), encoding="utf-8")
    print(f"[OK] {len(iocs)} IOCs STIX/TAXII exportados para {out_path}")

    if args.reload_url:
        h = {"Content-Type": "application/json"}
        if args.api_key:
            h["X-Api-Key"] = args.api_key
        req = urllib.request.Request(f"{args.reload_url.rstrip('/')}/api/v1/rules/reload", data=b"{}", headers=h, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            print(f"[OK] Hot-reload disparado: HTTP {r.status}")


if __name__ == "__main__":
    main()
