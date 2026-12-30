#!/usr/bin/env python3
"""
Sincroniza vulnerabilidades para o formato YAML `CveRule` do CorpSIEM (`engine/rules/cve-kev-live.yml`).

Fontes suportadas:
  - CISA KEV (Known Exploited Vulnerabilities) — padrao
  - FIRST.org EPSS (enriquecimento de probabilidade de exploracao via --with-epss)
  - NVD REST API 2.0 (enriquecimento em lote via --with-nvd)
  - OSV.dev (enriquecimento em lote para pacotes open-source via --with-osv)

Exemplos:
  python3 scripts/sync-nvd-kev.py --limit 2000 --with-epss --out-yaml engine/rules/cve-kev-live.yml
  python3 scripts/sync-nvd-kev.py --with-nvd --nvd-keyword openssl --nvd-limit 50 --with-osv --out-yaml engine/rules/cve-nvd-osv.yml
"""

import argparse
import json
import os
import urllib.parse
import urllib.request
from pathlib import Path

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/query"

DEFAULT_OSV_TARGETS = [
    ("PyPI", "requests", "2.31.0"),
    ("PyPI", "pyyaml", "6.0.0"),
    ("npm", "lodash", "4.17.20"),
    ("npm", "express", "4.18.0"),
    ("NuGet", "Newtonsoft.Json", "12.0.3"),
]


def yaml_escape(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ").strip()


def fetch_json(url: str, headers: dict | None = None, payload: dict | None = None, timeout: int = 25) -> dict:
    hdrs = {"User-Agent": "CorpSIEM/4.2"}
    if headers:
        hdrs.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_kev(limit: int, with_epss: bool) -> list[dict]:
    data = fetch_json(KEV_URL)
    vulns = data.get("vulnerabilities", [])[:limit]
    if with_epss and vulns:
        for i in range(0, min(len(vulns), 250), 50):
            batch = vulns[i : i + 50]
            cves = ",".join(v["cveID"] for v in batch if v.get("cveID"))
            try:
                epss_data = fetch_json(f"{EPSS_URL}{cves}", timeout=12)
                epss_map = {row["cve"]: float(row.get("epss", 0.0)) for row in epss_data.get("data", [])}
                for v in batch:
                    if v.get("cveID") in epss_map:
                        v["epss"] = epss_map[v["cveID"]]
            except Exception as exc:
                print(f"[WARN] EPSS lote {i} indisponivel: {exc}")

    entries = []
    for v in vulns:
        cve = str(v.get("cveID") or "").strip()
        if not cve.startswith("CVE-"):
            continue
        product = str(v.get("product") or v.get("vendorProject") or "Unknown").strip()
        vendor = str(v.get("vendorProject") or "").strip()
        desc = str(v.get("shortDescription") or v.get("vulnerabilityName") or f"CISA KEV {cve}").strip()[:240]
        remed = str(v.get("requiredAction") or "Aplicar patch oficial do fabricante imediatamente.").strip()[:220]
        if v.get("epss") is not None:
            desc = f"{desc} [EPSS={v['epss']:.3f}]"
        is_ransom = str(v.get("knownRansomwareCampaignUse") or "").lower() == "known"
        label = f"[{vendor}] " if vendor and vendor.lower() not in product.lower() else ""
        entries.append({
            "cve": cve,
            "product_contains": product,
            "fixed_version": "99999.0",
            "cvss": 9.8 if is_ransom else 8.6,
            "severity": "CRITICAL" if is_ransom else "HIGH",
            "kev": True,
            "description": label + desc,
            "remediation": remed,
        })
    return entries


def fetch_nvd(keyword: str, limit: int) -> list[dict]:
    params = {"resultsPerPage": max(1, min(limit, 200))}
    if keyword:
        params["keywordSearch"] = keyword
    headers = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
    data = fetch_json(url, headers=headers, timeout=30)

    entries = []
    for item in data.get("vulnerabilities", []):
        cve_obj = item.get("cve", {})
        cve_id = str(cve_obj.get("id") or "").strip()
        if not cve_id.startswith("CVE-"):
            continue
        descs = cve_obj.get("descriptions") or []
        desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), f"NVD {cve_id}")
        metrics = cve_obj.get("metrics") or {}
        cvss = 7.0
        severity = "HIGH"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if arr:
                cvss_data = arr[0].get("cvssData", {})
                cvss = float(cvss_data.get("baseScore") or cvss)
                sev = str(cvss_data.get("baseSeverity") or arr[0].get("baseSeverity") or "").upper()
                if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                    severity = sev
                break
        if cvss >= 9.0:
            severity = "CRITICAL"
        elif cvss >= 7.0:
            severity = "HIGH"
        elif cvss >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        entries.append({
            "cve": cve_id,
            "product_contains": keyword or "Multiple",
            "fixed_version": "99999.0",
            "cvss": round(cvss, 1),
            "severity": severity,
            "kev": False,
            "description": f"[NVD] {str(desc)[:230]}",
            "remediation": "Verificar versao afetada no NVD e aplicar correcao oficial do fornecedor.",
        })
    return entries


def fetch_osv(targets: list[tuple[str, str, str]]) -> list[dict]:
    entries = []
    for ecosystem, package, version in targets:
        try:
            data = fetch_json(
                OSV_URL,
                payload={"package": {"name": package, "ecosystem": ecosystem}, "version": version},
                timeout=15,
            )
            for v in data.get("vulns", [])[:25]:
                aliases = v.get("aliases") or []
                cve_id = next((a for a in aliases if str(a).startswith("CVE-")), str(v.get("id") or ""))
                if not cve_id:
                    continue
                summary = str(v.get("summary") or v.get("details") or f"OSV {cve_id}")[:220]
                fixed = "99999.0"
                for aff in v.get("affected") or []:
                    for rng in aff.get("ranges") or []:
                        for ev in rng.get("events") or []:
                            if ev.get("fixed"):
                                fixed = str(ev["fixed"])
                                break
                entries.append({
                    "cve": cve_id,
                    "product_contains": package,
                    "fixed_version": fixed,
                    "cvss": 7.5,
                    "severity": "HIGH",
                    "kev": False,
                    "description": f"[OSV/{ecosystem}] {summary}",
                    "remediation": f"Atualizar {package} para >= {fixed}." if fixed != "99999.0" else f"Revisar advisories OSV para {package}.",
                })
        except Exception as exc:
            print(f"[WARN] OSV {ecosystem}/{package} indisponivel: {exc}")
    return entries


def entries_to_yaml(entries: list[dict]) -> str:
    lines = ["# Catalogo CVE (CISA KEV / NVD / OSV) — importado para uso offline no CorpSIEM"]
    for e in entries:
        lines.append(f"- cve: {e['cve']}")
        lines.append(f'  product_contains: "{yaml_escape(e["product_contains"])}"')
        lines.append(f'  fixed_version: "{yaml_escape(e["fixed_version"])}"')
        lines.append(f"  cvss: {e['cvss']}")
        lines.append(f"  severity: {e['severity']}")
        lines.append(f"  kev: {'true' if e.get('kev') else 'false'}")
        lines.append(f'  description: "{yaml_escape(e["description"])}"')
        lines.append(f'  remediation: "{yaml_escape(e["remediation"])}"')
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--limit", type=int, default=2000, help="Limite CISA KEV")
    p.add_argument("--skip-kev", action="store_true", help="Nao consultar CISA KEV")
    p.add_argument("--with-epss", action="store_true", help="Enriquecer KEV com score EPSS (FIRST.org)")
    p.add_argument("--with-nvd", action="store_true", help="Enriquecer em lote via NVD REST API 2.0")
    p.add_argument("--nvd-keyword", default="", help="Filtro keywordSearch para NVD 2.0")
    p.add_argument("--nvd-limit", type=int, default=50, help="Limite de CVEs do NVD (max 200)")
    p.add_argument("--with-osv", action="store_true", help="Enriquecer em lote via OSV.dev")
    p.add_argument("--out", default="", help="Saida JSON opcional")
    p.add_argument("--out-yaml", default="engine/rules/cve-kev-live.yml", help="Saida YAML CveRule")
    args = p.parse_args()

    dedup: dict[str, dict] = {}
    counts = {"kev": 0, "nvd": 0, "osv": 0}

    if not args.skip_kev:
        kev = fetch_kev(args.limit, args.with_epss)
        for e in kev:
            dedup[e["cve"]] = e
        counts["kev"] = len(kev)

    if args.with_nvd:
        nvd = fetch_nvd(args.nvd_keyword, args.nvd_limit)
        for e in nvd:
            dedup.setdefault(e["cve"], e)
        counts["nvd"] = len(nvd)

    if args.with_osv:
        osv = fetch_osv(DEFAULT_OSV_TARGETS)
        for e in osv:
            dedup.setdefault(e["cve"], e)
        counts["osv"] = len(osv)

    merged = list(dedup.values())

    if args.out:
        out_json = Path(args.out)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps({"count": len(merged), "sources": counts, "vulnerabilities": merged}, indent=2), encoding="utf-8")
        print(f"[OK] {len(merged)} CVEs unicas (JSON) salvas em {out_json} {counts}")

    if args.out_yaml:
        out_yaml = Path(args.out_yaml)
        out_yaml.parent.mkdir(parents=True, exist_ok=True)
        out_yaml.write_text(entries_to_yaml(merged), encoding="utf-8")
        print(f"[OK] {len(merged)} CVEs unicas (YAML CveRule) salvas em {out_yaml} {counts}")


if __name__ == "__main__":
    main()
