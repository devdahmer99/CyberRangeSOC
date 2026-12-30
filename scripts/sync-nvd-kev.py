#!/usr/bin/env python3
"""
Sincroniza vulnerabilidades ativamente exploradas do feed oficial CISA KEV
e opcionalmente enriquece com score EPSS (FIRST.org) para priorizacao real de CVEs.
"""

import argparse
import json
import urllib.request
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--limit", type=int, default=25)
    p.add_argument("--out", default="engine/rules/cve-kev-live.json")
    p.add_argument("--with-epss", action="store_true")
    args = p.parse_args()

    req = urllib.request.Request(KEV_URL, headers={"User-Agent": "CorpSIEM/3.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    vulns = data.get("vulnerabilities", [])[: args.limit]
    if args.with_epss and vulns:
        cves = ",".join(v["cveID"] for v in vulns if v.get("cveID"))
        try:
            with urllib.request.urlopen(f"{EPSS_URL}{cves}", timeout=10) as r:
                epss_map = {
                    row["cve"]: float(row.get("epss", 0.0))
                    for row in json.loads(r.read().decode("utf-8")).get("data", [])
                }
            for v in vulns:
                v["epss"] = epss_map.get(v.get("cveID"), 0.0)
        except Exception as exc:
            print(f"[WARN] EPSS indisponivel: {exc}")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"count": len(vulns), "vulnerabilities": vulns}, indent=2), encoding="utf-8")
    print(f"[OK] {len(vulns)} CVEs CISA KEV salvas em {out_path}")


if __name__ == "__main__":
    main()
