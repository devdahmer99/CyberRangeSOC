#!/usr/bin/env python3
"""
Importador em lote de regras oficiais do Sigma HQ (SigmaHQ/sigma) para YAML do CorpSIEM.
Suporta conversao de arquivo local, diretorio de regras Sigma YAML, ou download via URL raw.

Uso:
  python3 scripts/sync-sigma-hq.py --input /caminho/sigma/rules/windows/ --source winevent --out engine/rules/sigma-hq-windows.yml
  python3 scripts/sync-sigma-hq.py --fetch-pack windows-proc-creation --out engine/rules/sigma-hq-proc.yml
"""

from __future__ import annotations

import argparse
import re
import urllib.request
from pathlib import Path

SIGMA_RAW_BASE = "https://raw.githubusercontent.com/SigmaHQ/sigma/master/"

CURATED_SIGMA_PATHS = [
    ("rules/windows/process_creation/proc_creation_win_powershell_base64_encoded.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_certutil_download.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_bitsadmin_download.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_whoami_execution.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_schtasks_creation.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_sc_create_service.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_net_user_add.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_reg_add_run_key.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_vssadmin_delete_shadows.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_mimikatz_command_line.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_nltest_domain_trusts.yml", "sysmon"),
    ("rules/windows/process_creation/proc_creation_win_psexec_service.yml", "sysmon"),
    ("rules/windows/builtin/security/win_security_account_discovery.yml", "winevent"),
    ("rules/windows/builtin/security/win_security_password_spray.yml", "winevent"),
    ("rules/windows/builtin/security/win_security_audit_log_cleared.yml", "winevent"),
    ("rules/windows/builtin/security/win_security_kerberoasting_activity.yml", "winevent"),
    ("rules/linux/auditd/lnx_auditd_suspicious_chmod.yml", "syslog"),
    ("rules/linux/process_creation/proc_creation_lnx_curl_wget_exec.yml", "syslog"),
    ("rules/linux/process_creation/proc_creation_lnx_reverse_shell.yml", "syslog"),
    ("rules/linux/builtin/sshd/lnx_sshd_brute_force.yml", "syslog"),
]

LEVEL_MAP = {
    "informational": 4,
    "low": 5,
    "medium": 8,
    "high": 11,
    "critical": 14,
}


def yaml_escape(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").strip()


def convert_sigma_text(raw: str, source_hint: str, idx: int) -> dict | None:
    try:
        import yaml  # type: ignore
        doc = yaml.safe_load(raw)
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None

    title = str(doc.get("title") or "").strip()
    if not title:
        return None
    raw_id = str(doc.get("id") or f"sigma-{idx}")
    short_id = re.sub(r"[^A-Za-z0-9]", "", raw_id)[:10].upper()
    level = LEVEL_MAP.get(str(doc.get("level") or "medium").lower(), 8)
    desc = str(doc.get("description") or title).strip()[:220]

    mitre = []
    for t in doc.get("tags") or []:
        m = re.search(r"(t\d{4}(?:\.\d{3})?)", str(t), re.IGNORECASE)
        if m:
            code = m.group(1).upper()
            if code not in mitre:
                mitre.append(code)

    det = doc.get("detection") or {}
    if not isinstance(det, dict):
        return None

    event_codes: list[int] = []
    terms: list[str] = []
    for k, v in det.items():
        if k == "condition" or not isinstance(v, dict):
            continue
        for fk, fv in v.items():
            fkl = str(fk).lower()
            vals = fv if isinstance(fv, list) else [fv]
            if "eventid" in fkl or "event_code" in fkl:
                for x in vals:
                    if str(x).isdigit():
                        n = int(x)
                        if n not in event_codes:
                            event_codes.append(n)
            elif any(w in fkl for w in ("commandline", "image", "message", "scriptblock", "query", "targetobject", "parentimage")):
                for x in vals:
                    sx = str(x).strip()
                    if sx and len(sx) <= 100 and not sx.startswith("http://schemas"):
                        if sx.lower() not in terms:
                            terms.append(sx.lower())

    match: dict[str, object] = {"source": source_hint}
    if event_codes:
        match["event_code"] = event_codes[0] if len(event_codes) == 1 else event_codes[:10]
    if terms:
        match["message|contains"] = terms[:12]

    if len(match) == 1:
        return None

    return {
        "id": f"SIGMA-{short_id}",
        "name": title[:140],
        "description": desc,
        "severity": level,
        "mitre": mitre[:6],
        "match": match,
    }


def dump_rules_yaml(rules: list[dict]) -> str:
    docs: list[str] = []
    for r in rules:
        lines = [
            f'id: {r["id"]}',
            f'name: "{yaml_escape(r["name"])}"',
            f'description: "{yaml_escape(r["description"])}"',
            f'severity: {r["severity"]}',
        ]
        if r["mitre"]:
            lines.append("mitre: [" + ", ".join(r["mitre"]) + "]")
        lines.append("match:")
        for k, v in r["match"].items():
            if isinstance(v, list):
                if all(isinstance(x, int) for x in v):
                    lines.append(f"  {k}: [" + ", ".join(str(x) for x in v) + "]")
                else:
                    quoted = ", ".join(f'"{yaml_escape(str(x))}"' for x in v)
                    lines.append(f"  {k}: [{quoted}]")
            elif isinstance(v, int):
                lines.append(f"  {k}: {v}")
            else:
                lines.append(f'  {k}: "{yaml_escape(str(v))}"')
        docs.append("\n".join(lines))
    return "\n---\n".join(docs) + ("\n" if docs else "")


def main() -> None:
    p = argparse.ArgumentParser()
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--input", help="Arquivo ou diretorio local com regras Sigma YAML")
    src.add_argument("--fetch-curated", action="store_true", help="Baixa pack curado oficial do Sigma HQ")
    p.add_argument("--source", default="winevent")
    p.add_argument("--limit", type=int, default=500)
    p.add_argument("--out", required=True)
    args = p.parse_args()

    rules: list[dict] = []
    seen_ids: set[str] = set()

    if args.input:
        path = Path(args.input)
        files = [path] if path.is_file() else sorted(path.rglob("*.yml"))
        for idx, f in enumerate(files):
            if len(rules) >= args.limit:
                break
            r = convert_sigma_text(f.read_text(encoding="utf-8", errors="ignore"), args.source, idx)
            if r and r["id"] not in seen_ids:
                seen_ids.add(r["id"])
                rules.append(r)
    else:
        for idx, (rel_path, src_hint) in enumerate(CURATED_SIGMA_PATHS):
            url = SIGMA_RAW_BASE + rel_path
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "CorpSIEM-SigmaHQ/1.0"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    raw = resp.read().decode("utf-8", errors="ignore")
                r = convert_sigma_text(raw, src_hint, idx)
                if r and r["id"] not in seen_ids:
                    seen_ids.add(r["id"])
                    rules.append(r)
            except Exception as exc:
                print(f"[SKIP] {rel_path}: {exc}")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(dump_rules_yaml(rules), encoding="utf-8")
    print(f"[OK] {len(rules)} regras Sigma HQ convertidas para {out_path}")


if __name__ == "__main__":
    main()
