from pathlib import Path

import pytest
from scenar_cloud import azure


@pytest.mark.parametrize(
    "name",
    [
        "PD_SERVER",
        "TIKV_SERVER",
        "GNAP_TEST_TIKV",
        "GNAP_TIKV_CONFIG",
        "LO_TIKV_CONFIG",
        "ITDR_RESERVATION_LEDGER",
    ],
)
def test_retired_settings_stop_before_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv(name, "")
    monkeypatch.setenv("LO_LEDGER_NODE", "/bin/true")
    output = tmp_path / "output"
    expected = "reservation worker" if name == "ITDR_RESERVATION_LEDGER" else "retired"
    with pytest.raises(ValueError, match=expected):
        azure.generate(17, output)
    assert not output.exists()


def test_blob_lab_requires_the_ledger_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in (
        "PD_SERVER",
        "TIKV_SERVER",
        "GNAP_TEST_TIKV",
        "GNAP_TIKV_CONFIG",
        "LO_TIKV_CONFIG",
        "ITDR_RESERVATION_LEDGER",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ITDR_LAB", str(tmp_path))
    monkeypatch.setenv("ITDR_BRIDGE", "/bridge")
    monkeypatch.setenv("SCENAR_TOOLS", "/tools")
    monkeypatch.delenv("LO_LEDGER_NODE", raising=False)
    with pytest.raises(ValueError, match="LO_LEDGER_NODE"):
        azure.bridge_command()
    monkeypatch.setenv("LO_LEDGER_NODE", "/bin/true")
    (tmp_path / "with-tikv.sh").touch()
    with pytest.raises(ValueError, match="with-ledger.sh"):
        azure.bridge_command()
    script = tmp_path / "with-ledger.sh"
    script.touch()
    command = azure.bridge_command()
    assert command[:2] == ["bash", "/tools/with-loopback.sh"]
    assert f"LO_LEDGER_NODE={Path('/bin/true').resolve()}" in command
    assert "ITDR_ARMITE_TEST=1" in command
    assert command[-3:] == ["bash", str(script), "/bridge"]
