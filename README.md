# eu-compliance-cli

**Zero-AI, zero-dependency deterministic CLI & GitHub Action for EU 2027 compliance checks:**

- **EAA / WCAG 2.1 AA (`eaa`)** — EU Accessibility Act (Directive 2019/882) HTML & live URL scanner
- **DORA RoI Linter (`dora`)** — EU DORA Register of Information (Reg. 2022/2554 / EBA DPM 4.0 / Bank of Italy INFOSTAT March 15, 2027) validating **ISO 17442 LEI Mod-97 checksums**, ISO country/currency codes, xBRL-CSV dates, and critical ICT exit strategies — **100% local, zero AI on regulatory data**
- **EU CRA SBOM Checker (`cra`)** — EU Cyber Resilience Act (Reg. 2024/2847) CycloneDX / SPDX / `package.json` / `requirements.txt` readiness validator
- **EU Battery Passport (`battery`)** — EU Battery Regulation 2023/1542 Annex XIII JSON schema validator (**mandatory February 18, 2027**)

## Quick Install

```bash
pip install git+https://github.com/tedin7/eu-compliance-cli.git
```

## CLI Usage

```bash
# 1. Scan a live site or HTML file for EU Accessibility Act (EAA / WCAG 2.1 AA)
eu-compliance eaa https://your-shop.eu --fail-on-high

# 2. Validate DORA Register of Information CSV/JSON (ISO 17442 LEI Mod-97)
eu-compliance dora register_of_information.csv --fail-on-high

# 3. Check CycloneDX SBOM or package.json for EU Cyber Resilience Act (CRA)
eu-compliance cra sbom.cdx.json --json

# 4. Validate EU Battery Passport Annex XIII JSON (Feb 18, 2027)
eu-compliance battery battery_passport.json --fail-on-high
```

## GitHub Action Usage

```yaml
- name: EU Compliance Gate
  uses: tedin7/eu-compliance-cli@v1
  with:
    command: cra
    target: sbom.cdx.json
    fail-on-high: "true"
```

## Hosted Validators, Remediation Packs & Metered APIs

Need a ready-to-publish **EU Accessibility Statement (IT/EN)**, **DORA xBRL-CSV remediation template**, **CRA Technical File pack**, **EU E-Invoice XML validator**, or **White-Label CBAM Portal**?

- **7 Live Zero-AI Online Validators & Flat-Fee Packs (EUR 19–49):** https://microfactorystudio.uk/tools
- **EU Accessibility Act (EAA) Free Live Scanner:** https://microfactorystudio.uk/eaa
- **White-Label EU CBAM Multi-Importer Portal (Demo):** https://cbam.microfactorystudio.uk/
- **MCP Security & EU E-Invoice Metered API (RapidAPI):** https://rapidapi.com/TommasoDeRosa/api/microfactory-b2b-security-eu-e-invoice-apis

## License

MIT — Microfactory Studio (EU)
