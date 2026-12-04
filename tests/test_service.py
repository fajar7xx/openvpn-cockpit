"""Unit tests for VpnService, metadata parsing, and SubprocessRunner."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from openvpn_cockpit.models import CommandResult, TrafficSample, VpnConfig, VpnState
from openvpn_cockpit.runner import SubprocessRunner
from openvpn_cockpit.service import (
    VpnService,
    compute_traffic_sample,
    discover_profiles,
    format_bytes,
    format_rate,
    format_status_lines,
    format_uptime,
    parse_ovpn_metadata,
    read_interface_bytes,
    read_safe_ovpn_lines,
)


class FakeRunner:
    def __init__(
        self,
        *,
        sudo_ok: bool = True,
        public_ip: str | None = "203.0.113.42",
        pid: int | None = None,
        interface_ip: str | None = None,
        uptime_s: int | None = 3661,
    ) -> None:
        self.sudo_ok = sudo_ok
        self.public_ip = public_ip
        self.pid = pid
        self.interface_ip = interface_ip
        self.uptime_s = uptime_s
        self.calls: list[tuple[list[str], bool]] = []
        self.on_openvpn_start = None
        self.openvpn_returncode = 0
        self.pid_sequence: list[int | None] | None = None
        self.ip_sequence: list[str | None] | None = None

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
        cmd = list(args)
        self.calls.append((cmd, sudo))
        exe = cmd[0]

        if exe == "pgrep":
            current_pid = self.pid
            if self.pid_sequence is not None and self.pid_sequence:
                current_pid = self.pid_sequence.pop(0)
            if current_pid is not None:
                return CommandResult(0, f"{current_pid}\n", "")
            return CommandResult(1, "", "")

        if exe == "ip":
            if len(cmd) >= 2 and cmd[1] == "route":
                if self.interface_ip:
                    return CommandResult(
                        0,
                        "10.8.0.0/24 proto kernel scope link src 10.8.0.6\n192.168.10.0/24 via 10.8.0.1\n",
                        "",
                    )
                return CommandResult(1, "", 'Cannot find device "tun0"')
            current_ip = self.interface_ip
            if self.ip_sequence is not None and self.ip_sequence:
                current_ip = self.ip_sequence.pop(0)
            if current_ip:
                return CommandResult(0, f"tun0             UNKNOWN        {current_ip} \n", "")
            return CommandResult(1, "", "Device \"tun0\" does not exist.")

        if exe == "ps":
            if self.uptime_s is not None:
                return CommandResult(0, f"  {self.uptime_s}\n", "")
            return CommandResult(1, "", "")

        if exe == "openvpn":
            if self.on_openvpn_start is not None:
                self.on_openvpn_start()
            if self.openvpn_returncode == 0 and self.pid is None and self.pid_sequence is None:
                self.pid = 4321
            return CommandResult(self.openvpn_returncode, "", "start failed" if self.openvpn_returncode else "")

        if exe in ("kill", "rm", "pkill"):
            if exe in ("kill", "pkill"):
                self.pid = None
                self.interface_ip = None
            return CommandResult(0, "", "")

        if exe == "tail":
            return CommandResult(0, "sudo-tail-line-1\nsudo-tail-line-2\n", "")

        return CommandResult(0, "", "")


def _write_sample_ovpn(path: Path, remote: str = "203.0.113.10", port: int = 1194) -> None:
    path.write_text(
        "\n".join(
            [
                "client",
                "dev tun",
                "proto udp",
                f"remote {remote} {port}",
                "<ca>",
                "remote 1.2.3.4 9999",
                "-----BEGIN CERTIFICATE-----",
                "FAKECERTDATA",
                "-----END CERTIFICATE-----",
                "</ca>",
                "<key>",
                "port 5555",
                "-----BEGIN PRIVATE KEY-----",
                "FAKEKEYDATA",
                "-----END PRIVATE KEY-----",
                "</key>",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def test_parse_ovpn_metadata_skips_xml_blocks(tmp_path: Path) -> None:
    ovpn = tmp_path / "test.ovpn"
    _write_sample_ovpn(ovpn, remote="203.0.113.10", port=1194)

    profile = parse_ovpn_metadata(ovpn)
    assert profile.name == "test.ovpn"
    assert profile.remote == "203.0.113.10"
    assert profile.port == 1194
    assert profile.proto == "udp"
    assert profile.dev == "tun"
    assert profile.endpoint == "203.0.113.10:1194"


def test_discover_profiles_orders_default_first(tmp_path: Path) -> None:
    _write_sample_ovpn(tmp_path / "zeta.ovpn", remote="10.0.0.1", port=1194)
    _write_sample_ovpn(tmp_path / "alpha.ovpn", remote="10.0.0.2", port=1195)
    _write_sample_ovpn(tmp_path / "client.ovpn", remote="203.0.113.10", port=1194)

    profiles = discover_profiles(tmp_path)
    assert [p.name for p in profiles] == [
        "client.ovpn",
        "alpha.ovpn",
        "zeta.ovpn",
    ]


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (None, "-"),
        (-5, "-"),
        (0, "00:00:00"),
        (65, "00:01:05"),
        (3661, "01:01:01"),
        (90061, "1d 01:01:01"),
    ],
)
def test_format_uptime(seconds: int | None, expected: str) -> None:
    assert format_uptime(seconds) == expected


def test_status_states(tmp_path: Path) -> None:
    ovpn = tmp_path / "client.ovpn"
    _write_sample_ovpn(ovpn)
    config = VpnConfig(base_dir=tmp_path, config_path=ovpn, log_file=tmp_path / "vpn.log")

    runner = FakeRunner(pid=None, interface_ip=None)
    service = VpnService(config=config, runner=runner, poll_interval_s=0.0)
    snap = service.status(check_public_ip=False, cached_public_ip="1.1.1.1")
    assert snap.state == VpnState.DISCONNECTED
    assert snap.public_ip == "1.1.1.1"

    runner.pid = 1234
    snap = service.status(check_public_ip=False)
    assert snap.state == VpnState.CONNECTING
    assert snap.pid == 1234

    runner.interface_ip = "10.8.0.6/24"
    snap = service.status(check_public_ip=True)
    assert snap.state == VpnState.CONNECTED
    assert snap.interface_ip == "10.8.0.6/24"
    assert snap.interface_raw == "tun0             UNKNOWN        10.8.0.6/24"
    assert snap.public_ip == "203.0.113.42"
    assert snap.uptime_s == 3661
    assert format_status_lines(snap, "tun0") == [
        "Proses openvpn: jalan (pid 1234)",
        "tun0             UNKNOWN        10.8.0.6/24",
        "IP publik: 203.0.113.42",
    ]

    runner.pid = None
    runner.interface_ip = None
    runner.public_ip = None
    snap_down = service.status(check_public_ip=True)
    assert format_status_lines(snap_down, "tun0") == [
        "Proses openvpn: tidak jalan",
        "tun0: tidak ada",
        "IP publik: gagal cek",
    ]


def test_up_validation_and_idempotency(tmp_path: Path) -> None:
    ovpn = tmp_path / "client.ovpn"
    pass_file = tmp_path / ".vpnpass"
    config = VpnConfig(
        base_dir=tmp_path,
        config_path=ovpn,
        pass_file=pass_file,
        pid_file=tmp_path / "vpn.pid",
        log_file=tmp_path / "vpn.log",
        connect_timeout_s=3,
    )
    runner = FakeRunner(sudo_ok=True)
    service = VpnService(config=config, runner=runner, poll_interval_s=0.0)

    # Missing config
    res = service.up()
    assert not res.ok
    assert "Config tidak ditemukan" in res.message

    # Missing passfile
    _write_sample_ovpn(ovpn)
    res = service.up()
    assert not res.ok
    assert "Passphrase" in res.message

    # Empty passfile
    pass_file.write_text("", encoding="utf-8")
    res = service.up()
    assert not res.ok

    # Non-empty passfile, already running -> idempotent
    pass_file.write_text("dummy-secret\n", encoding="utf-8")
    runner.pid = 999
    res = service.up()
    assert res.ok
    assert "sudah berjalan" in res.message

    # Not running, missing sudo
    runner.pid = None
    runner.sudo_ok = False
    res = service.up()
    assert not res.ok
    assert "sudo" in res.message.lower()


def test_up_success_and_restart(tmp_path: Path) -> None:
    ovpn = tmp_path / "client.ovpn"
    pass_file = tmp_path / ".vpnpass"
    log_file = tmp_path / "vpn.log"
    pid_file = tmp_path / "vpn.pid"
    _write_sample_ovpn(ovpn)
    pass_file.write_text("dummy-secret\n", encoding="utf-8")

    config = VpnConfig(
        base_dir=tmp_path,
        config_path=ovpn,
        pass_file=pass_file,
        pid_file=pid_file,
        log_file=log_file,
        connect_timeout_s=5,
    )
    runner = FakeRunner(sudo_ok=True)

    def simulate_connect() -> None:
        runner.pid = 5555
        runner.interface_ip = "10.8.0.8/24"
        log_file.write_text("Starting OpenVPN\nInitialization Sequence Completed\n", encoding="utf-8")
        pid_file.write_text("5555\n", encoding="utf-8")

    runner.on_openvpn_start = simulate_connect
    service = VpnService(config=config, runner=runner, poll_interval_s=0.0)

    progress_msgs: list[str] = []
    res = service.up(on_progress=progress_msgs.append)
    assert res.ok
    assert "10.8.0.8/24" in res.message
    assert progress_msgs

    restart_res = service.restart()
    assert restart_res.ok


def test_up_process_dies_and_timeout(tmp_path: Path) -> None:
    ovpn = tmp_path / "client.ovpn"
    pass_file = tmp_path / ".vpnpass"
    log_file = tmp_path / "vpn.log"
    _write_sample_ovpn(ovpn)
    pass_file.write_text("dummy-secret\n", encoding="utf-8")
    log_file.write_text("AUTH_FAILED\n", encoding="utf-8")

    config = VpnConfig(
        base_dir=tmp_path,
        config_path=ovpn,
        pass_file=pass_file,
        pid_file=tmp_path / "vpn.pid",
        log_file=log_file,
        connect_timeout_s=2,
    )

    # Process dies immediately
    runner_die = FakeRunner(sudo_ok=True)
    runner_die.pid_sequence = [None, None, None]
    service_die = VpnService(config=config, runner=runner_die, poll_interval_s=0.0)
    res_die = service_die.up()
    assert not res_die.ok
    assert "berhenti" in res_die.message
    assert "AUTH_FAILED" in res_die.detail

    # Process stays alive but never gets tun0 IP -> timeout
    runner_timeout = FakeRunner(sudo_ok=True)
    runner_timeout.on_openvpn_start = lambda: setattr(runner_timeout, "pid", 7777)
    service_timeout = VpnService(config=config, runner=runner_timeout, poll_interval_s=0.0)
    res_timeout = service_timeout.up()
    assert not res_timeout.ok
    assert "Timeout" in res_timeout.message


def test_down_idempotent_and_active(tmp_path: Path) -> None:
    ovpn = tmp_path / "client.ovpn"
    pid_file = tmp_path / "vpn.pid"
    _write_sample_ovpn(ovpn)
    config = VpnConfig(base_dir=tmp_path, config_path=ovpn, pid_file=pid_file)
    runner = FakeRunner(sudo_ok=True, pid=None)
    service = VpnService(config=config, runner=runner, poll_interval_s=0.0)

    res = service.down()
    assert res.ok
    assert "sudah nonaktif" in res.message

    runner.pid = 2222
    pid_file.write_text("2222\n", encoding="utf-8")
    res = service.down()
    assert res.ok
    assert "dimatikan" in res.message
    executed = [cmd[0] for cmd, _ in runner.calls]
    assert "kill" in executed
    assert "pkill" in executed


def test_read_logs_missing_and_present(tmp_path: Path) -> None:
    log_file = tmp_path / "vpn.log"
    config = VpnConfig(base_dir=tmp_path, log_file=log_file)
    service = VpnService(config=config, runner=FakeRunner(), poll_interval_s=0.0)

    lines, err = service.read_logs(lines=10)
    assert lines == []
    assert err is None

    log_file.write_text("line1\nline2\nline3\n", encoding="utf-8")
    lines, err = service.read_logs(lines=2)
    assert lines == ["line2", "line3"]
    assert err is None


def test_switch_profile(tmp_path: Path) -> None:
    p1 = tmp_path / "client.ovpn"
    p2 = tmp_path / "alt.ovpn"
    _write_sample_ovpn(p1, remote="1.1.1.1", port=1194)
    _write_sample_ovpn(p2, remote="2.2.2.2", port=443)

    service = VpnService(config=VpnConfig(base_dir=tmp_path, config_path=p1), runner=FakeRunner())
    assert service.active_profile().name == "client.ovpn"

    new_profile = parse_ovpn_metadata(p2)
    service.switch_profile(new_profile)
    assert service.active_profile().name == "alt.ovpn"
    assert service.active_profile().endpoint == "2.2.2.2:443"


def test_subprocess_runner_handles_missing_binary() -> None:
    runner = SubprocessRunner()
    res = runner.run(["__definitely_nonexistent_binary_openvpn_cockpit__"], sudo=False, timeout=2.0)
    assert res.returncode == 127
    assert "Command not found" in res.stderr


@pytest.mark.parametrize(
    ("num_bytes", "expected"),
    [
        (-10, "0 B"),
        (0, "0 B"),
        (512, "512 B"),
        (14.2 * 1024, "14.2 KB"),
        (184 * 1024, "184 KB"),
        (1.42 * 1024 * 1024, "1.42 MB"),
        (2.10 * 1024 * 1024 * 1024, "2.10 GB"),
    ],
)
def test_format_bytes(num_bytes: float, expected: str) -> None:
    assert format_bytes(num_bytes) == expected


@pytest.mark.parametrize(
    ("bps", "expected"),
    [
        (0, "0 B/s"),
        (184 * 1024, "184 KB/s"),
        (1.42 * 1024 * 1024, "1.42 MB/s"),
    ],
)
def test_format_rate(bps: float, expected: str) -> None:
    assert format_rate(bps) == expected


def test_read_interface_bytes_present_and_missing(tmp_path: Path) -> None:
    assert read_interface_bytes("tun0", sys_net_dir=tmp_path) is None

    stats_dir = tmp_path / "tun0" / "statistics"
    stats_dir.mkdir(parents=True)
    (stats_dir / "rx_bytes").write_text("123456\n", encoding="utf-8")
    (stats_dir / "tx_bytes").write_text("789012\n", encoding="utf-8")

    assert read_interface_bytes("tun0", sys_net_dir=tmp_path) == (123456, 789012)

    (stats_dir / "rx_bytes").write_text("not-a-number\n", encoding="utf-8")
    assert read_interface_bytes("tun0", sys_net_dir=tmp_path) is None


def test_compute_traffic_sample() -> None:
    assert compute_traffic_sample(None, None, 1.0) == TrafficSample(available=False)

    first = compute_traffic_sample(None, (1000, 2000), 1.0)
    assert first == TrafficSample(
        rx_bytes=1000,
        tx_bytes=2000,
        rx_rate_bps=0.0,
        tx_rate_bps=0.0,
        available=True,
    )

    second = compute_traffic_sample((1000, 2000), (3000, 2500), 2.0)
    assert second == TrafficSample(
        rx_bytes=3000,
        tx_bytes=2500,
        rx_rate_bps=1000.0,
        tx_rate_bps=250.0,
        available=True,
    )

    counter_reset = compute_traffic_sample((5000, 5000), (100, 200), 1.0)
    assert counter_reset.rx_rate_bps == 0.0
    assert counter_reset.tx_rate_bps == 0.0
    assert counter_reset.available is True


def test_read_safe_ovpn_lines_excludes_secrets_and_comments(tmp_path: Path) -> None:
    ovpn = tmp_path / "secure.ovpn"
    ovpn.write_text(
        "\n".join(
            [
                "# Leading comment",
                "; Semicolon comment",
                "",
                "client",
                "dev tun",
                "proto udp",
                "remote 203.0.113.10 1194",
                "<ca>",
                "-----BEGIN CERTIFICATE-----",
                "SECRET_CA_PAYLOAD",
                "-----END CERTIFICATE-----",
                "</ca>",
                "<cert>",
                "SECRET_CERT_PAYLOAD",
                "</cert>",
                "<key>",
                "SECRET_PRIVATE_KEY",
                "</key>",
                "<tls-crypt>",
                "SECRET_TLS_CRYPT_KEY",
                "</tls-crypt>",
                "cipher AES-256-GCM",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    lines = read_safe_ovpn_lines(ovpn)
    assert lines == [
        "client",
        "dev tun",
        "proto udp",
        "remote 203.0.113.10 1194",
        "cipher AES-256-GCM",
    ]
    joined = "\n".join(lines)
    assert "SECRET_" not in joined
    assert "BEGIN CERTIFICATE" not in joined
    assert read_safe_ovpn_lines(tmp_path / "missing.ovpn") == []


def test_service_read_routes(tmp_path: Path) -> None:
    ovpn = tmp_path / "client.ovpn"
    _write_sample_ovpn(ovpn)
    runner = FakeRunner(interface_ip=None)
    service = VpnService(config=VpnConfig(base_dir=tmp_path, config_path=ovpn), runner=runner)

    assert service.read_routes() == []

    runner.interface_ip = "10.8.0.6/24"
    routes = service.read_routes()
    assert routes == [
        "10.8.0.0/24 proto kernel scope link src 10.8.0.6",
        "192.168.10.0/24 via 10.8.0.1",
    ]


def test_discover_profiles_searches_profiles_dir_and_deduplicates(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    _write_sample_ovpn(profiles_dir / "zeta.ovpn", remote="10.0.0.1", port=1194)
    _write_sample_ovpn(profiles_dir / "client.ovpn", remote="203.0.113.10", port=1194)
    _write_sample_ovpn(tmp_path / "alpha-root.ovpn", remote="10.0.0.2", port=1195)
    (tmp_path / "zeta-link.ovpn").symlink_to(profiles_dir / "zeta.ovpn")

    profiles = discover_profiles(tmp_path)
    assert [p.name for p in profiles] == [
        "client.ovpn",
        "zeta.ovpn",
        "alpha-root.ovpn",
    ]
    assert profiles[0].path == profiles_dir / "client.ovpn"
    assert profiles[1].path == profiles_dir / "zeta.ovpn"


def test_vpn_config_resolves_default_from_profiles_dir(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()

    # Fallback to first sorted .ovpn in profiles/ when default filename is absent
    _write_sample_ovpn(profiles_dir / "bravo.ovpn", remote="10.0.0.2", port=1194)
    _write_sample_ovpn(profiles_dir / "alpha.ovpn", remote="10.0.0.1", port=1194)
    cfg_fallback = VpnConfig(base_dir=tmp_path)
    assert cfg_fallback.profiles_dir == profiles_dir
    assert cfg_fallback.config_path == profiles_dir / "alpha.ovpn"

    # Prefer profiles/client.ovpn when present
    _write_sample_ovpn(profiles_dir / "client.ovpn", remote="203.0.113.10", port=1194)
    cfg_default = VpnConfig(base_dir=tmp_path)
    assert cfg_default.config_path == profiles_dir / "client.ovpn"


def test_up_enforces_script_security_zero_and_rejects_symlinks(tmp_path: Path) -> None:
    ovpn = tmp_path / "client.ovpn"
    pass_file = tmp_path / ".vpnpass"
    log_file = tmp_path / "logs" / "openvpn.log"
    _write_sample_ovpn(ovpn)
    pass_file.write_text("dummy\n", encoding="utf-8")
    log_file.parent.mkdir(parents=True)
    log_file.write_text("Initialization Sequence Completed\n", encoding="utf-8")

    runner = FakeRunner(sudo_ok=True, pid=None)
    runner.on_openvpn_start = lambda: setattr(runner, "interface_ip", "10.8.0.5/24")
    cfg = VpnConfig(base_dir=tmp_path, config_path=ovpn, pass_file=pass_file, log_file=log_file)
    res = VpnService(config=cfg, runner=runner, poll_interval_s=0.0).up()
    assert res.ok
    ovpn_cmd = next(cmd for cmd, _ in runner.calls if cmd[0] == "openvpn")
    cfg_idx = ovpn_cmd.index("--config")
    ss_idx = ovpn_cmd.index("--script-security")
    assert ss_idx > cfg_idx
    assert ovpn_cmd[ss_idx + 1] == "0"

    sym_log = tmp_path / "logs" / "sym.log"
    sym_log.symlink_to(log_file)
    runner_sym = FakeRunner(sudo_ok=True, pid=None)
    cfg_sym_log = VpnConfig(base_dir=tmp_path, config_path=ovpn, pass_file=pass_file, log_file=sym_log)
    res_sym_log = VpnService(config=cfg_sym_log, runner=runner_sym, poll_interval_s=0.0).up()
    assert not res_sym_log.ok
    assert "symlink" in res_sym_log.message.lower()
    assert not any(cmd[0] == "openvpn" for cmd, _ in runner_sym.calls)

    sym_cfg = tmp_path / "sym.ovpn"
    sym_cfg.symlink_to(ovpn)
    cfg_sym_cfg = VpnConfig(base_dir=tmp_path, config_path=sym_cfg, pass_file=pass_file, log_file=log_file)
    res_sym_cfg = VpnService(config=cfg_sym_cfg, runner=runner_sym, poll_interval_s=0.0).up()
    assert not res_sym_cfg.ok
    assert "symlink" in res_sym_cfg.message.lower()

    sym_pass = tmp_path / ".sympass"
    sym_pass.symlink_to(pass_file)
    cfg_sym_pass = VpnConfig(base_dir=tmp_path, config_path=ovpn, pass_file=sym_pass, log_file=log_file)
    res_sym_pass = VpnService(config=cfg_sym_pass, runner=runner_sym, poll_interval_s=0.0).up()
    assert not res_sym_pass.ok
    assert "symlink" in res_sym_pass.message.lower()


def test_find_pid_and_down_escape_regex_and_skip_non_openvpn_pid(tmp_path: Path) -> None:
    import os
    import re

    ovpn = tmp_path / "vpn|sshd(1).ovpn"
    pid_file = tmp_path / "vpn.pid"
    _write_sample_ovpn(ovpn)
    pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")

    runner = FakeRunner(sudo_ok=True, pid=4321)
    cfg = VpnConfig(base_dir=tmp_path, config_path=ovpn, pid_file=pid_file)
    service = VpnService(config=cfg, runner=runner, poll_interval_s=0.0)

    res = service.down()
    assert res.ok

    expected_pattern = f"openvpn --config {re.escape(str(ovpn))}"
    pgrep_patterns = [cmd[2] for cmd, _ in runner.calls if cmd[:2] == ["pgrep", "-f"]]
    pkill_patterns = [cmd[2] for cmd, _ in runner.calls if cmd[:2] == ["pkill", "-f"]]
    assert expected_pattern in pgrep_patterns
    assert expected_pattern in pkill_patterns
    assert not any(cmd[0] == "kill" and cmd[1] == str(os.getpid()) for cmd, _ in runner.calls)


def test_fetch_public_ip_rejects_non_ip_response(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = SubprocessRunner()

    monkeypatch.setattr(
        runner,
        "run",
        lambda *args, **kwargs: CommandResult(0, "[bold red]pwned[/]\n", ""),
    )
    assert runner.fetch_public_ip() is None

    monkeypatch.setattr(
        runner,
        "run",
        lambda *args, **kwargs: CommandResult(0, "203.0.113.55\n", ""),
    )
    assert runner.fetch_public_ip() == "203.0.113.55"
