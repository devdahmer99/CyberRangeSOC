#!/usr/bin/env python3
"""
Conversor de regras oficiais do Wazuh (XML: ruleset/rules/*.xml) para YAML do CorpSIEM.
Pode converter um arquivo local OU baixar diretamente do repositorio oficial wazuh/wazuh no GitHub.

Uso:
  python3 scripts/import-wazuh-rules.py --input /path/to/0575-win-security_rules.xml --out engine/rules/wazuh-win-security.yml
  python3 scripts/import-wazuh-rules.py --fetch 0575-win-security_rules.xml --out engine/rules/wazuh-win-security.yml
"""
import argparse
import re
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

WAZUH_RAW_BASE = "https://raw.githubusercontent.com/wazuh/wazuh/v4.9.0/ruleset/rules/"


def yaml_escape(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").strip()


def convert_xml_text(xml_text: str, source_hint: str = "winevent", limit: int = 100) -> list[dict]:
    # Wazuh rules XML often has multiple root <group> tags; wrap in a single <root>
    cleaned = re.sub(r"<\?xml[^>]*\?>", "", xml_text)
    wrapped = f"<root>{cleaned}</root>"
    root = ET.fromstring(wrapped)

    rules: list[dict] = []
    for r in root.findall(".//rule"):
        if len(rules) >= limit:
            break
        rid = r.attrib.get("id", "").strip()
        level_raw = r.attrib.get("level", "0").strip()
        if not rid or not level_raw.isdigit():
            continue
        level = int(level_raw)
        if level < 5:
            continue  # ignora ruido informacional de baixo nivel

        desc_el = r.find("description")
        desc = (desc_el.text or "").strip() if desc_el is not None else f"Wazuh rule {rid}"
        if not desc:
            continue

        # Extrai tecnicas MITRE ATT&CK
        mitre = [
            (m.text or "").strip().upper()
            for m in r.findall("./mitre/id")
            if (m.text or "").strip()
        ]

        # Extrai condicoes basicas mapeaveis
        match: dict[str, object] = {"source": source_hint}
        event_id_el = r.find("./field[@name='win.system.eventID']")
        if event_id_el is not None and (event_id_el.text or "").strip():
            raw_eid = event_id_el.text.strip().strip("^$")
            if raw_eid.isdigit():
                match["event_code"] = int(raw_eid)
            elif "|" in raw_eid and all(p.isdigit() for p in raw_eid.split("|")):
                match["event_code"] = [int(p) for p in raw_eid.split("|")]

        match_terms: list[str] = []
        for m_el in r.findall("match"):
            if m_el.text and m_el.text.strip():
                t = m_el.text.strip().lower()[:80]
                if t not in match_terms:
                    match_terms.append(t)

        # Extrai outros <field name="..."> (Sysmon, PowerShell, AWS CloudTrail, Auditd, etc.)
        for f_el in r.findall("field"):
            fname = f_el.attrib.get("name", "")
            if fname == "win.system.eventID" or not f_el.text:
                continue
            raw_f = f_el.text.strip()
            # Limpa ancoras e metacaracteres simples para virar substring util
            cleaned_f = re.sub(r"[\^\$]|\\s\+|\\S\+|\\d\+", "", raw_f)
            parts = [p.strip(" ()[]\"'\\") for p in re.split(r"\|", cleaned_f)]
            for p in parts:
                pl = p.lower()
                if 3 <= len(pl) <= 80 and not any(c in pl for c in ("*", "?", "{", "}", "+", "\\")):
                    if pl not in match_terms:
                        match_terms.append(pl)

        # Extrai termos literais seguros de <regex> quando nao ha <match>/<field>
        if not match_terms:
            for rx_el in r.findall("regex"):
                if not rx_el.text:
                    continue
                cleaned_rx = re.sub(r"\\s\+|\\d\+|\\w\+|\\S\+|\.\*|\.\+|[\^\$]", " ", rx_el.text)
                tokens = [t.strip(" ()[]\"'\\:|") for t in cleaned_rx.split() if len(t.strip(" ()[]\"'\\:|")) >= 5]
                for tok in tokens[:2]:
                    tl = tok.lower()
                    if tl.isascii() and not any(c in tl for c in ("?", "{", "}", "+", "\\")):
                        if tl not in match_terms:
                            match_terms.append(tl)

        if match_terms:
            match["message|contains"] = match_terms[:10]

        if len(match) == 1:
            # Sem filtro especifico alem da fonte; pula para evitar falsos positivos massivos
            continue

        rules.append({
            "id": f"WAZUH-{rid}",
            "name": desc[:140],
            "description": f"Convertida de regra oficial Wazuh ID {rid} (nivel original {level}).",
            "severity": min(15, level),
            "mitre": mitre,
            "match": match,
        })
    return rules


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
    return "\n---\n".join(docs) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Converte regras XML do Wazuh para YAML do CorpSIEM.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Caminho para arquivo XML local do Wazuh")
    group.add_argument("--fetch", help="Nome do arquivo em wazuh/wazuh ruleset/rules/ (ex: 0575-win-security_rules.xml)")
    parser.add_argument("--source", default="winevent", help="Fonte CorpSIEM (winevent, syslog, iis, nginx, pfirewall)")
    parser.add_argument("--limit", type=int, default=80, help="Limite maximo de regras convertidas")
    parser.add_argument("--out", required=True, help="Arquivo YAML de destino")
    args = parser.parse_args()

    if args.input:
        xml_text = Path(args.input).read_text(encoding="utf-8", errors="ignore")
    else:
        url = WAZUH_RAW_BASE + args.fetch
        req = urllib.request.Request(url, headers={"User-Agent": "CorpSIEM-WazuhImporter/1.0"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            xml_text = resp.read().decode("utf-8", errors="ignore")

    rules = convert_xml_text(xml_text, source_hint=args.source, limit=args.limit)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(dump_rules_yaml(rules), encoding="utf-8")
    print(f"[OK] {len(rules)} regras Wazuh convertidas para {out_path}")


if __name__ == "__main__":
    main()
