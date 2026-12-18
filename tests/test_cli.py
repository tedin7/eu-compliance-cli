from pathlib import Path
from eu_compliance_cli.cli import (
    check_battery_passport,
    check_cra_sbom,
    check_dora_roi,
    check_eaa_html,
    main,
    verify_lei_checksum,
)


def test_lei_mod97() -> None:
    assert verify_lei_checksum("5493001KJTIIGC8Y1R12") is True
    assert verify_lei_checksum("INVALIDLEI0000000000") is False


def test_all_four_checks_and_exit_codes(tmp_path: Path) -> None:
    html = tmp_path / "index.html"
    html.write_text("<html><body><img src='a.png'><button></button></body></html>", encoding="utf-8")
    assert main(["eaa", str(html), "--fail-on-high"]) == 2

    roi = tmp_path / "roi.csv"
    roi.write_text("entity_lei,country,critical_function,exit_strategy\n5493001KJTIIGC8Y1R12,IT,true,Exit plan v1\n", encoding="utf-8")
    assert main(["dora", str(roi), "--fail-on-high"]) == 0

    pkg = tmp_path / "package.json"
    pkg.write_text('{"dependencies":{"express":"^4.18.0"}}', encoding="utf-8")
    assert check_cra_sbom(pkg.read_text(), str(pkg))["findings"]

    bat = tmp_path / "bat.json"
    bat.write_text('{"battery_id":"BAT-1"}', encoding="utf-8")
    assert len(check_battery_passport(bat.read_text(), str(bat))["findings"]) >= 6
