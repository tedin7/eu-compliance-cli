"""eu-compliance-cli: Zero-AI deterministic EU 2027 compliance checks (stdlib-only)."""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

__version__ = "1.0.0"

_LEI_RE = re.compile(r"^[A-Z0-9]{18}[0-9]{2}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


def verify_lei_checksum(lei: str) -> bool:
    code = (lei or "").strip().upper()
    if not _LEI_RE.match(code):
        return False
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in code)
    try:
        return int(numeric) % 97 == 1
    except ValueError:
        return False


class _EaaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.html_lang: str | None = None
        self.has_title = False
        self.in_title = False
        self.title_text = ""
        self.has_main = False
        self.h1_count = 0
        self.imgs_missing_alt = 0
        self.inputs_missing_label = 0
        self.labels_for: set[str] = set()
        self.inputs: list[dict[str, str]] = []
        self.empty_buttons = 0
        self._in_button = False
        self._btn_text = ""
        self._btn_aria = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "").strip() for k, v in attrs}
        t = tag.lower()
        if t == "html":
            self.html_lang = a.get("lang") or a.get("xml:lang") or ""
        elif t == "title":
            self.in_title = True
        elif t == "main" or a.get("role") == "main":
            self.has_main = True
        elif t == "h1":
            self.h1_count += 1
        elif t == "img":
            if "alt" not in a:
                self.imgs_missing_alt += 1
        elif t == "label" and a.get("for"):
            self.labels_for.add(a["for"])
        elif t == "input" and a.get("type", "text").lower() not in ("hidden", "submit", "button", "reset", "image"):
            self.inputs.append(a)
        elif t == "button":
            self._in_button = True
            self._btn_text = ""
            self._btn_aria = a.get("aria-label") or a.get("title") or ""

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_text += data
        if self._in_button:
            self._btn_text += data

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
            self.has_title = bool(self.title_text.strip())
        elif t == "button" and self._in_button:
            self._in_button = False
            if not self._btn_text.strip() and not self._btn_aria.strip():
                self.empty_buttons += 1


def check_eaa_html(html_text: str, target: str) -> dict[str, Any]:
    p = _EaaParser()
    p.feed(html_text)
    unlabeled = sum(
        1
        for inp in p.inputs
        if not inp.get("aria-label")
        and not inp.get("aria-labelledby")
        and not (inp.get("id") and inp["id"] in p.labels_for)
    )
    findings: list[dict[str, str]] = []
    score = 100
    if not (p.html_lang or "").strip():
        score -= 15
        findings.append({"rule_id": "EAA001", "severity": "HIGH", "title": "Missing <html lang> attribute (WCAG 3.1.1)"})
    if not p.has_title:
        score -= 12
        findings.append({"rule_id": "EAA002", "severity": "HIGH", "title": "Missing non-empty <title> (WCAG 2.4.2)"})
    if not p.has_main:
        score -= 10
        findings.append({"rule_id": "EAA003", "severity": "MEDIUM", "title": "Missing <main> landmark (WCAG 1.3.1)"})
    if p.h1_count != 1:
        score -= 8
        findings.append({"rule_id": "EAA004", "severity": "MEDIUM", "title": f"Expected 1 <h1>, found {p.h1_count} (WCAG 2.4.6)"})
    if p.imgs_missing_alt:
        score -= 18
        findings.append({"rule_id": "EAA005", "severity": "HIGH", "title": f"{p.imgs_missing_alt} <img> missing alt attribute (WCAG 1.1.1)"})
    if unlabeled:
        score -= 18
        findings.append({"rule_id": "EAA006", "severity": "HIGH", "title": f"{unlabeled} form inputs without <label>/aria-label (WCAG 3.3.2)"})
    if p.empty_buttons:
        score -= 15
        findings.append({"rule_id": "EAA007", "severity": "HIGH", "title": f"{p.empty_buttons} icon-only <button> without accessible name (WCAG 4.1.2)"})
    return {"tool": "eaa", "target": target, "score": max(0, score), "findings": findings}


def check_dora_roi(text: str, target: str) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    try:
        parsed = json.loads(text)
        rows = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
    except json.JSONDecodeError:
        rows = [dict(r) for r in csv.DictReader(io.StringIO(text))]
    findings: list[dict[str, str]] = []
    score = 100
    invalid_leis = 0
    bad_countries = 0
    bad_currencies = 0
    bad_dates = 0
    missing_exit = 0
    for row in rows:
        norm = {str(k or "").strip().lower(): str(v or "").strip() for k, v in row.items()}
        for k, v in norm.items():
            if "lei" in k and (not v or not verify_lei_checksum(v)):
                invalid_leis += 1
        for cc in ("country", "provider_country", "hq_country", "entity_country"):
            if cc in norm and norm[cc] and not _ISO_COUNTRY_RE.match(norm[cc].upper()):
                bad_countries += 1
        for cur in ("currency", "contract_currency"):
            if cur in norm and norm[cur] and not _ISO_CURRENCY_RE.match(norm[cur].upper()):
                bad_currencies += 1
        for dt in ("contract_start", "contract_end", "start_date", "end_date"):
            if dt in norm and norm[dt] and not _ISO_DATE_RE.match(norm[dt]):
                bad_dates += 1
        if norm.get("critical_function", "").lower() in ("true", "yes", "si", "1", "critical") and not norm.get("exit_strategy", norm.get("exit_plan", "")):
            missing_exit += 1
    if invalid_leis:
        score -= 30
        findings.append({"rule_id": "DORA002", "severity": "HIGH", "title": f"{invalid_leis} LEI value(s) failed ISO 17442 Mod-97 checksum"})
    if bad_countries:
        score -= 15
        findings.append({"rule_id": "DORA003", "severity": "MEDIUM", "title": f"{bad_countries} non-ISO-3166 alpha-2 country code(s)"})
    if bad_currencies:
        score -= 12
        findings.append({"rule_id": "DORA004", "severity": "MEDIUM", "title": f"{bad_currencies} non-ISO-4217 currency code(s)"})
    if bad_dates:
        score -= 15
        findings.append({"rule_id": "DORA005", "severity": "MEDIUM", "title": f"{bad_dates} date(s) not formatted as YYYY-MM-DD"})
    if missing_exit:
        score -= 18
        findings.append({"rule_id": "DORA006", "severity": "HIGH", "title": f"{missing_exit} critical ICT row(s) missing exit_strategy (DORA Art. 28)"})
    return {"tool": "dora", "target": target, "rows": len(rows), "score": max(0, score), "findings": findings}


def check_cra_sbom(text: str, target: str) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    score = 100
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
        meta = data.get("metadata") or {}
        comps = data.get("components") or []
        if not meta.get("timestamp"):
            score -= 12
            findings.append({"rule_id": "CRA001", "severity": "MEDIUM", "title": "Missing metadata.timestamp"})
        if not (meta.get("supplier") or (meta.get("component") or {}).get("supplier")):
            score -= 18
            findings.append({"rule_id": "CRA002", "severity": "HIGH", "title": "Missing manufacturer/supplier identity (CRA Art. 13)"})
        missing_purl = sum(1 for c in comps if isinstance(c, dict) and not c.get("purl") and not c.get("cpe"))
        if missing_purl:
            score -= 15
            findings.append({"rule_id": "CRA004", "severity": "HIGH", "title": f"{missing_purl}/{len(comps)} components missing purl/cpe"})
    elif isinstance(data, dict) and ("dependencies" in data or "devDependencies" in data):
        deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        score -= 25
        findings.append({"rule_id": "CRA007", "severity": "HIGH", "title": "Raw package.json is not a CRA-compliant CycloneDX/SPDX SBOM"})
        unpinned = sum(1 for v in deps.values() if str(v).strip() in ("*", "latest") or str(v).startswith(("^", "~", ">")))
        if unpinned:
            score -= 20
            findings.append({"rule_id": "CRA008", "severity": "MEDIUM", "title": f"{unpinned}/{len(deps)} dependencies use floating ranges"})
    else:
        lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
        score -= 25
        findings.append({"rule_id": "CRA007", "severity": "HIGH", "title": f"Plain text manifest ({len(lines)} lines) is not a CycloneDX/SPDX SBOM"})
    return {"tool": "cra", "target": target, "score": max(0, score), "findings": findings}


def check_battery_passport(text: str, target: str) -> dict[str, Any]:
    data = json.loads(text)
    req = [
        ("BAT001", "HIGH", 16, "battery_id"),
        ("BAT002", "HIGH", 14, "manufacturer_id"),
        ("BAT003", "MEDIUM", 10, "manufacturing_date"),
        ("BAT004", "HIGH", 14, "battery_category"),
        ("BAT005", "HIGH", 16, "carbon_footprint_kg_co2e_per_kwh"),
        ("BAT006", "MEDIUM", 10, "rated_capacity_ah"),
        ("BAT007", "MEDIUM", 10, "recycled_content_pct"),
        ("BAT008", "MEDIUM", 10, "due_diligence_report_url"),
    ]
    findings: list[dict[str, str]] = []
    score = 100
    for rid, sev, pen, field in req:
        if not data.get(field):
            score -= pen
            findings.append({"rule_id": rid, "severity": sev, "title": f"Missing Annex XIII field '{field}'"})
    return {"tool": "battery", "target": target, "score": max(0, score), "findings": findings}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="eu-compliance",
        description="Zero-AI deterministic EU 2027 compliance CLI (EAA, DORA RoI, CRA SBOM, Battery Passport).",
    )
    parser.add_argument("command", choices=["eaa", "dora", "cra", "battery"])
    parser.add_argument("target", help="Local file path (or HTTPS URL for 'eaa')")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 2 if any HIGH severity finding exists")
    args = parser.parse_args(argv)

    if args.command == "eaa" and args.target.startswith(("https://", "http://")):
        req = urllib.request.Request(args.target, headers={"User-Agent": "eu-compliance-cli/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            content = resp.read(512_000).decode("utf-8", errors="replace")
    else:
        content = Path(args.target).read_text(encoding="utf-8", errors="replace")

    if args.command == "eaa":
        res = check_eaa_html(content, args.target)
    elif args.command == "dora":
        res = check_dora_roi(content, args.target)
    elif args.command == "cra":
        res = check_cra_sbom(content, args.target)
    else:
        res = check_battery_passport(content, args.target)

    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        print(f"EU Compliance Check [{res['tool'].upper()}] — {res['target']}")
        print(f"Score: {res['score']}/100 | Findings: {len(res['findings'])}")
        for f in res["findings"]:
            print(f"  - [{f['rule_id']} / {f['severity']}] {f['title']}")
        print("\nFull EU remediation packs, ready-to-publish HTML statements & hosted API:")
        print("  -> https://microfactorystudio.uk/tools")

    has_high = any(f.get("severity") == "HIGH" for f in res.get("findings") or [])
    return 2 if (args.fail_on_high and has_high) else 0


if __name__ == "__main__":
    raise SystemExit(main())
