#!/usr/bin/env python3
"""
Sincroniza vulnerabilidades ativamente exploradas do feed oficial CISA KEV
para o formato YAML `CveRule` do CorpSIEM (`engine/rules/cve-kev-live.yml`),
com enriquecimento opcional de score EPSS (FIRST.org).

Uso:
  python3 scripts/sync-nvd-kev.py --limit 2000 --out-yaml engine/rules/cve-kev-live.yml
"""

import argparse
import json
import urllib.request
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="


def yaml_escape(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ").strip()


def kev_to_yaml(vulns: list[dict]) -> str:
    lines = ["# Catalogo CISA KEV (Known Exploited Vulnerabilities) — importado para uso offline no CorpSIEM"]
    for v in vulns:
        cve = str(v.get("cveID") or "").strip()
        if not cve.startswith("CVE-"):
            continue
        product = str(v.get("product") or v.get("vendorProject") or "Unknown").strip()
        vendor = str(v.get("vendorProject") or "").strip()
        desc = str(v.get("shortDescription") or v.get("vulnerabilityName") or f"CISA KEV {cve}").strip()[:240]
        remed = str(v.get("requiredAction") or "Aplicar patch oficial do fabricante imediatamente.").strip()[:220]
        epss = v.get("epss")
        if epss is not None:
            desc = f"{desc} [EPSS={epss:.3f}]"
        # KEV sao vulnerabilidades ativamente exploradas; prioriza severidade alta/critica
        is_ransom = str(v.get("knownRansomwareCampaignUse") or "").lower() == "known"
        severity = "CRITICAL" if is_ransom else "HIGH"
        cvss = 9.8 if is_ransom else 8.6

        lines.append(f"- cve: {cve}")
        lines.append(f'  product_contains: "{yaml_escape(product)}"')
        lines.append('  fixed_version: "99999.0"')
        lines.append(f"  cvss: {cvss}")
        lines.append(f"  severity: {severity}")
        lines.append("  kev: true")
        label = f"[{vendor}] " if vendor and vendor.lower() not in product.lower() else ""
        lines.append(f'  description: "{yaml_escape(label + desc)}"')
        lines.append(f'  remediation: "{yaml_escape(remed)}"')
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--limit", type=int, default=2000)
    p.add_argument("--out", default="", help="Saida JSON opcional")
    p.add_argument("--out-yaml", default="engine/rules/cve-kev-live.yml", help="Saida YAML CveRule para o motor Rust")
    p.add_argument("--with-epss", action="store_true")
    args = p.parse_args()

    req = urllib.request.Request(KEV_URL, headers={"User-Agent": "CorpSIEM/4.0"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    vulns = data.get("vulnerabilities", [])[: args.limit]
    if args.with_epss and vulns:
        # Enriquecer em lotes de 50 CVEs (limite pratico de URL)
        for i in range(0, min(len(vulns), 200), 50):
            batch = vulns[i : i + 50]
            cves = ",".join(v["cveID"] for v in batch if v.get("cveID"))
            try:
                with urllib.request.urlopen(f"{EPSS_URL}{cves}", timeout=10) as r:
                    epss_map = {
                        row["cve"]: float(row.get("epss", 0.0))
                        for row in json.loads(r.read().decode("utf-8")).get("data", [])
                    }
                for v in batch:
                    if v.get("cveID") in epss_map:
                        v["epss"] = epss_map[v["cveID"]]
            except Exception as exc:
                print(f"[WARN] EPSS lote {i} indisponivel: {exc}")

    if args.out:
        out_json = Path(args.out)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps({"count": len(vulns), "vulnerabilities": vulns}, indent=2), encoding="utf-8")
        print(f"[OK] {len(vulns)} CVEs CISA KEV (JSON) salvas em {out_json}")

    if args.out_yaml:
        out_yaml = Path(args.out_yaml)
        out_yaml.parent.mkdir(parents=True, exist_ok=True)
        out_yaml.write_text(kev_to_yaml(vulns), encoding="utf-8")
        print(f"[OK] {len(vulns)} CVEs CISA KEV (YAML CveRule) salvas em {out_yaml}")


if __name__ == "__main__":
    main()
