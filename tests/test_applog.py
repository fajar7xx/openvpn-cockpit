from pathlib import Path

from openvpn_cockpit.applog import app_log_path, setup_logging
from openvpn_cockpit.models import VpnConfig
from openvpn_cockpit.service import VpnService


def test_failed_up_is_recorded_in_app_log(tmp_path: Path) -> None:
    assert setup_logging(tmp_path) == app_log_path(tmp_path)
    config = VpnConfig(base_dir=tmp_path, config_path=tmp_path / "missing.ovpn")

    res = VpnService(config=config).up()

    assert not res.ok
    text = app_log_path(tmp_path).read_text(encoding="utf-8")
    assert "ERROR up ok=False" in text
    assert "Config tidak ditemukan" in text


def test_tui_crash_traceback_is_recorded(tmp_path: Path, monkeypatch) -> None:
    from openvpn_cockpit import cli

    class CrashingApp:
        def __init__(self, service) -> None:
            self._exception = RuntimeError("boom-from-tui")

        def run(self) -> None:
            return None

    monkeypatch.setattr(cli, "VpnTuiApp", CrashingApp)
    runner = type("R", (), {"has_sudo": lambda self: True})()

    code = cli.main(["--dir", str(tmp_path), "tui"], runner=runner)

    assert code == 1
    text = app_log_path(tmp_path).read_text(encoding="utf-8")
    assert "TUI crashed" in text and "boom-from-tui" in text
