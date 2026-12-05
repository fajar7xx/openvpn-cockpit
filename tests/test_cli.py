"""Tests for the openvpn-cockpit CLI subcommands."""

from __future__ import annotations

import json
from collections.abc import Sequence
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from openvpn_cockpit import cli
from openvpn_cockpit.models import CommandResult
from openvpn_cockpit.tui import VpnTuiApp


class FakeCliRunner:
    def __init__(self, *, pid: int | None = None, interface_ip: str | None = None) -> None:
        self.sudo_ok = True
        self.pid = pid
        self.interface_ip = interface_ip
        self.public_ip = "203.0.113.99"

    def has_sudo(self) -> bool:
        return self.sudo_ok

    def fetch_public_ip(self, timeout: float = 6.0) -> str | None:
        return self.public_ip

    def run(
        self,
        args: Sequence[str],
        *,
        sudo: bool = False,
        timeout: float = 15.0,
    ) -> CommandResult:
        exe = args[0]
        if exe == "pgrep":
            return CommandResult(0, f"{self.pid}\n", "") if self.pid else CommandResult(1, "", "")
        if exe == "ip":
            if self.interface_ip:
                return CommandResult(0, f"tun0 UNKNOWN {self.interface_ip}\n", "")
            return CommandResult(1, "", "")
        if exe == "ps":
            return CommandResult(0, "300\n", "") if self.pid else CommandResult(1, "", "")
        if exe == "openvpn":
            self.pid = 7070
            self.interface_ip = "10.8.0.22/24"
            return CommandResult(0, "", "")
        if exe in ("kill", "pkill"):
            self.pid = None
            self.interface_ip = None
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")


def _prepare_dir(tmp_path: Path) -> Path:
    (tmp_path / "client.ovpn").write_text(
        "remote 203.0.113.10 1194\nproto udp\ndev tun\n",
        encoding="utf-8",
    )
    (tmp_path / "other.ovpn").write_text(
        "remote 10.0.0.5 443\nproto tcp\ndev tun\n",
        encoding="utf-8",
    )
    (tmp_path / ".vpnpass").write_text("dummy\n", encoding="utf-8")
    return tmp_path


def test_cli_status_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = _prepare_dir(tmp_path)
    runner = FakeCliRunner(pid=1234, interface_ip="10.8.0.6/24")

    code = cli.main(["--dir", str(base), "status", "--json", "--no-ip"], runner=runner)
    assert code == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "CONNECTED"
    assert payload["pid"] == 1234
    assert payload["interface_ip"] == "10.8.0.6/24"
    assert payload["profile"] == "client.ovpn"
    assert payload["endpoint"] == "203.0.113.10:1194"


def test_cli_status_table_and_profiles(tmp_path: Path) -> None:
    base = _prepare_dir(tmp_path)
    runner = FakeCliRunner(pid=None, interface_ip=None)
    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)

    assert cli.main(["--dir", str(base), "status", "--no-ip"], runner=runner, console=console) == 0
    assert "DISCONNECTED" in buf.getvalue()

    buf2 = StringIO()
    console2 = Console(file=buf2, force_terminal=False, width=120)
    assert cli.main(["--dir", str(base), "profiles"], runner=runner, console=console2) == 0
    output = buf2.getvalue()
    assert "client.ovpn" in output
    assert "other.ovpn" in output


def test_cli_down_and_up_error(tmp_path: Path) -> None:
    base = _prepare_dir(tmp_path)
    runner = FakeCliRunner(pid=None)
    buf = StringIO()
    console = Console(file=buf, force_terminal=False)

    assert cli.main(["--dir", str(base), "down"], runner=runner, console=console) == 0
    down_out = buf.getvalue()
    assert "nonaktif" in down_out
    assert "Proses openvpn: tidak jalan" in down_out
    assert "tun0: tidak ada" in down_out
    assert "IP publik: 203.0.113.99" in down_out

    runner.sudo_ok = False
    buf_err = StringIO()
    console_err = Console(file=buf_err, force_terminal=False)
    assert cli.main(["--dir", str(base), "up"], runner=runner, console=console_err) == 1
    assert "sudo" in buf_err.getvalue().lower()


def test_cli_up_shows_status_and_follows_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _prepare_dir(tmp_path)
    log_file = tmp_path / "vpn.log"
    log_file.write_text("Initialization Sequence Completed\n", encoding="utf-8")

    runner = FakeCliRunner(pid=None)
    buf = StringIO()
    console = Console(file=buf, force_terminal=False)

    orig_vpn_config = cli.VpnConfig

    def patched_config(*args: object, **kwargs: object) -> object:
        kwargs["log_file"] = log_file
        return orig_vpn_config(*args, **kwargs)

    follow_calls: list[tuple[int, bool]] = []

    def fake_cmd_log(service: object, out: Console, *, lines: int, follow: bool) -> int:
        follow_calls.append((lines, follow))
        return 0

    monkeypatch.setattr(cli, "VpnConfig", patched_config)
    monkeypatch.setattr(cli, "_cmd_log", fake_cmd_log)

    code = cli.main(["--dir", str(base), "up"], runner=runner, console=console)
    assert code == 0
    output = buf.getvalue()
    assert "Proses openvpn: jalan (pid 7070)" in output
    assert "tun0 UNKNOWN 10.8.0.22/24" in output
    assert "IP publik: 203.0.113.99" in output
    assert follow_calls == [(50, True)]

    follow_calls.clear()
    buf_no_follow = StringIO()
    console_no_follow = Console(file=buf_no_follow, force_terminal=False)
    code2 = cli.main(["--dir", str(base), "up", "--no-follow"], runner=runner, console=console_no_follow)
    assert code2 == 0
    assert follow_calls == []


def test_cli_tui_launches_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = _prepare_dir(tmp_path)
    launched = False

    def fake_run(self: VpnTuiApp) -> None:
        nonlocal launched
        launched = True

    monkeypatch.setattr(VpnTuiApp, "run", fake_run)
    runner = FakeCliRunner()
    code = cli.main(["--dir", str(base), "tui", "--no-sudo-check"], runner=runner)
    assert code == 0
    assert launched is True


class FakeDiagnoseCliRunner(FakeCliRunner):
    def __init__(
        self,
        *,
        pid: int | None = None,
        interface_ip: str | None = None,
        lan_ok: bool = True,
        isp_ok: bool = True,
        vpn_ok: bool = True,
        dns_ok: bool = True,
    ) -> None:
        super().__init__(pid=pid, interface_ip=interface_ip)
        self.lan_ok = lan_ok
        self.isp_ok = isp_ok
        self.vpn_ok = vpn_ok
        self.dns_ok = dns_ok

    def run(
        self,
        args: Sequence[str],
        *,
        sudo: bool = False,
        timeout: float = 15.0,
    ) -> CommandResult:
        if args[:3] == ["ip", "-4", "route"]:
            return CommandResult(0, "default via 192.168.1.1 dev wlan0 metric 600\n", "")
        if args[:3] == ["ip", "-br", "link"]:
            state = "UP" if self.lan_ok else "DOWN"
            return CommandResult(0, f"wlan0 {state} 00:11:22:33:44:55\n", "")
        if args[0] == "ping":
            if args[-1] == "192.168.1.1":
                return CommandResult(0, "64 bytes from 192.168.1.1: time=1.2 ms\n", "") if self.lan_ok else CommandResult(1, "", "")
            if "-I" in args and "tun0" in args:
                return CommandResult(0, "64 bytes from 1.1.1.1: time=22.0 ms\n", "") if self.vpn_ok else CommandResult(1, "", "")
            return CommandResult(0, "64 bytes from 1.1.1.1: time=11.0 ms\n", "") if self.isp_ok else CommandResult(1, "", "")
        if args[0] == "curl":
            return CommandResult(28, "", "timeout")
        if args[0] == "getent":
            return CommandResult(0, "104.16.132.229 STREAM cloudflare.com\n", "") if self.dns_ok else CommandResult(2, "", "")
        return super().run(args, sudo=sudo, timeout=timeout)


def test_cli_diagnose_healthy_table_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = _prepare_dir(tmp_path)
    runner = FakeDiagnoseCliRunner(pid=1234, interface_ip="10.8.0.6/24", lan_ok=True, isp_ok=True, vpn_ok=True, dns_ok=True)

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    code = cli.main(["--dir", str(base), "diagnose"], runner=runner, console=console)
    assert code == 0
    output = buf.getvalue()
    assert "HEALTHY" in output
    assert "Network Diagnostics" in output
    assert "Rekomendasi" in output

    code_json = cli.main(["--dir", str(base), "diagnose", "--json"], runner=runner)
    assert code_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "HEALTHY"
    assert payload["disrupted"] is False
    assert payload["vpn_connected"] is True
    assert payload["lan_interface"] == "wlan0"
    assert payload["lan_gateway"] == "192.168.1.1"
    assert len(payload["probes"]) == 4


def test_cli_diagnose_faults_return_exit_code_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = _prepare_dir(tmp_path)

    vpn_fault_runner = FakeDiagnoseCliRunner(
        pid=1234,
        interface_ip="10.8.0.6/24",
        lan_ok=True,
        isp_ok=True,
        vpn_ok=False,
        dns_ok=False,
    )
    assert cli.main(["--dir", str(base), "diagnose", "--json"], runner=vpn_fault_runner) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "VPN"
    assert payload["disrupted"] is True

    lan_fault_runner = FakeDiagnoseCliRunner(pid=None, interface_ip=None, lan_ok=False)
    assert cli.main(["--dir", str(base), "diagnose", "--json"], runner=lan_fault_runner) == 1
    payload_lan = json.loads(capsys.readouterr().out)
    assert payload_lan["verdict"] == "LAN"

    isp_fault_runner = FakeDiagnoseCliRunner(pid=None, interface_ip=None, lan_ok=True, isp_ok=False)
    assert cli.main(["--dir", str(base), "diagnose", "--json"], runner=isp_fault_runner) == 1
    payload_isp = json.loads(capsys.readouterr().out)
    assert payload_isp["verdict"] == "ISP"


def test_cli_profiles_and_status_with_profiles_dir(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "client.ovpn").write_text(
        "remote 203.0.113.10 1194\nproto udp\ndev tun\n",
        encoding="utf-8",
    )
    (profiles_dir / "backup.ovpn").write_text(
        "remote 10.0.0.9 443\nproto tcp\ndev tun\n",
        encoding="utf-8",
    )
    (tmp_path / ".vpnpass").write_text("dummy\n", encoding="utf-8")

    runner = FakeCliRunner(pid=2468, interface_ip="10.8.0.9/24")

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    assert cli.main(["--dir", str(tmp_path), "profiles"], runner=runner, console=console) == 0
    profiles_out = buf.getvalue()
    assert "client.ovpn" in profiles_out
    assert "backup.ovpn" in profiles_out
    assert "*" in profiles_out

    assert cli.main(["--dir", str(tmp_path), "status", "--json", "--no-ip"], runner=runner) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "CONNECTED"
    assert payload["profile"] == "client.ovpn"
    assert payload["endpoint"] == "203.0.113.10:1194"
    assert payload["pid"] == 2468


def test_default_base_dir_prefers_project_root_over_untrusted_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: fake_home)

    fake_project = tmp_path / "project"
    (fake_project / "profiles").mkdir(parents=True)
    (fake_project / "profiles" / "client.ovpn").write_text(
        "remote 203.0.113.10 1194\n",
        encoding="utf-8",
    )
    fake_cli = fake_project / "src" / "openvpn_cockpit" / "cli.py"
    fake_cli.parent.mkdir(parents=True)
    fake_cli.write_text("", encoding="utf-8")
    monkeypatch.setattr(cli, "__file__", str(fake_cli))

    untrusted_cwd = tmp_path / "untrusted"
    untrusted_cwd.mkdir()
    (untrusted_cwd / "evil.ovpn").write_text("remote 203.0.113.99 1194\n", encoding="utf-8")

    monkeypatch.chdir(untrusted_cwd)
    resolved = cli._default_base_dir()
    assert resolved == fake_project
    assert resolved != untrusted_cwd


def test_cli_status_escapes_rich_markup_in_dynamic_fields(tmp_path: Path) -> None:
    base = _prepare_dir(tmp_path)
    runner = FakeCliRunner(pid=1234, interface_ip="10.8.0.6/24")
    runner.public_ip = "[bold red]INJECTED[/]"
    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)

    assert cli.main(["--dir", str(base), "status"], runner=runner, console=console) == 0
    assert "[bold red]INJECTED[/]" in buf.getvalue()
