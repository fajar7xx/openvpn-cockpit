"""Unit and integration tests for network connectivity diagnostics and fault isolation."""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

from openvpn_cockpit.diagnostics import (
    NetworkDiagnostics,
    classify_fault,
    is_strict_rp_filter,
    parse_lan_route,
    parse_ping_rtt_ms,
)
from openvpn_cockpit.models import (
    CommandResult,
    FaultSource,
    LanRoute,
    ProbeLayer,
    ProbeResult,
    VpnConfig,
)
from openvpn_cockpit.service import VpnService


class FakeDiagnosticRunner:
    def __init__(self, handler: Callable[[Sequence[str]], CommandResult]) -> None:
        self.handler = handler
        self.calls: list[list[str]] = []

    def has_sudo(self) -> bool:
        return True

    def fetch_public_ip(self, timeout: float = 6.0) -> str | None:
        return "203.0.113.10"

    def run(
        self,
        args: Sequence[str],
        *,
        sudo: bool = False,
        timeout: float = 15.0,
    ) -> CommandResult:
        cmd = list(args)
        self.calls.append(cmd)
        return self.handler(cmd)


def test_parse_lan_route_standard_and_def1() -> None:
    output = "\n".join(
        [
            "0.0.0.0/1 via 10.8.0.1 dev tun0",
            "128.0.0.0/1 via 10.8.0.1 dev tun0",
            "default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.20 metric 600",
            "203.0.113.10 via 192.168.1.1 dev wlan0",
            "192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.20 metric 600",
        ]
    )
    route = parse_lan_route(output, vpn_interface="tun0", vpn_remote="203.0.113.10")
    assert route == LanRoute(interface="wlan0", gateway="192.168.1.1", metric=600)


def test_parse_lan_route_prefers_lowest_metric_default() -> None:
    output = "\n".join(
        [
            "default via 10.8.0.1 dev tun0 metric 50",
            "default via 192.168.1.1 dev wlan0 metric 600",
            "default via 192.168.0.1 dev eth0 metric 100",
        ]
    )
    route = parse_lan_route(output, vpn_interface="tun0")
    assert route == LanRoute(interface="eth0", gateway="192.168.0.1", metric=100)


def test_parse_lan_route_point_to_point_without_via() -> None:
    output = "default dev ppp0 proto kernel scope link\n"
    route = parse_lan_route(output, vpn_interface="tun0")
    assert route == LanRoute(interface="ppp0", gateway=None, metric=0)


def test_parse_lan_route_fallback_to_vpn_remote_host_route() -> None:
    output = "\n".join(
        [
            "default via 10.8.0.1 dev tun0",
            "203.0.113.10 via 192.168.10.1 dev eth0 metric 200",
            "10.0.0.0/8 via 192.168.99.1 dev eth1 metric 50",
        ]
    )
    route = parse_lan_route(output, vpn_interface="tun0", vpn_remote="203.0.113.10")
    assert route == LanRoute(interface="eth0", gateway="192.168.10.1", metric=200)


def test_parse_lan_route_tun0_only_returns_none() -> None:
    output = "\n".join(
        [
            "default via 10.8.0.1 dev tun0",
            "127.0.0.0/8 dev lo scope link",
            "10.8.0.0/24 dev tun0 proto kernel scope link src 10.8.0.5",
        ]
    )
    assert parse_lan_route(output, vpn_interface="tun0") is None


@pytest.mark.parametrize(
    ("stdout", "expected"),
    [
        (
            "64 bytes from 1.1.1.1: icmp_seq=1 ttl=58 time=12.4 ms\n"
            "rtt min/avg/max/mdev = 12.400/12.400/12.400/0.000 ms\n",
            12.4,
        ),
        (
            "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time<1 ms\n",
            1.0,
        ),
        (
            "rtt min/avg/max/mdev = 10.0/14.75/19.5/2.1 ms\n",
            14.75,
        ),
        ("100% packet loss\n", None),
        ("", None),
    ],
)
def test_parse_ping_rtt_ms(stdout: str, expected: float | None) -> None:
    assert parse_ping_rtt_ms(stdout) == expected


def test_is_strict_rp_filter(tmp_path: Path) -> None:
    (tmp_path / "all").mkdir()
    (tmp_path / "wlan0").mkdir()

    (tmp_path / "all" / "rp_filter").write_text("0\n", encoding="utf-8")
    (tmp_path / "wlan0" / "rp_filter").write_text("1\n", encoding="utf-8")
    assert is_strict_rp_filter("wlan0", proc_net_dir=tmp_path) is True

    (tmp_path / "all" / "rp_filter").write_text("2\n", encoding="utf-8")
    assert is_strict_rp_filter("wlan0", proc_net_dir=tmp_path) is False

    (tmp_path / "all" / "rp_filter").write_text("0\n", encoding="utf-8")
    (tmp_path / "wlan0" / "rp_filter").write_text("0\n", encoding="utf-8")
    assert is_strict_rp_filter("wlan0", proc_net_dir=tmp_path) is False

    assert is_strict_rp_filter("missing0", proc_net_dir=tmp_path / "nonexistent") is False


def test_classify_fault_decision_table() -> None:
    lan_ok = ProbeResult(ProbeLayer.LAN, "192.168.1.1", True)
    lan_fail = ProbeResult(ProbeLayer.LAN, "192.168.1.1", False)
    lan_skipped = ProbeResult(ProbeLayer.LAN, "192.168.1.1", False, skipped=True)

    isp_ok = ProbeResult(ProbeLayer.ISP, "1.1.1.1", True)
    isp_fail = ProbeResult(ProbeLayer.ISP, "1.1.1.1", False)
    isp_inconclusive = ProbeResult(ProbeLayer.ISP, "1.1.1.1", False, inconclusive=True)
    isp_skipped = ProbeResult(ProbeLayer.ISP, "1.1.1.1", False, skipped=True)

    vpn_ok = ProbeResult(ProbeLayer.VPN_TUNNEL, "1.1.1.1", True)
    vpn_fail = ProbeResult(ProbeLayer.VPN_TUNNEL, "1.1.1.1", False)

    dns_ok = ProbeResult(ProbeLayer.DNS, "cloudflare.com", True)
    dns_fail = ProbeResult(ProbeLayer.DNS, "cloudflare.com", False)

    assert classify_fault(
        vpn_connected=True,
        lan_probe=lan_fail,
        isp_probe=None,
        vpn_tunnel_probe=None,
        dns_probe=None,
    )[0] == FaultSource.LAN

    assert classify_fault(
        vpn_connected=True,
        lan_probe=lan_skipped,
        isp_probe=None,
        vpn_tunnel_probe=None,
        dns_probe=None,
    )[0] == FaultSource.UNKNOWN

    assert classify_fault(
        vpn_connected=True,
        lan_probe=lan_ok,
        isp_probe=isp_ok,
        vpn_tunnel_probe=vpn_ok,
        dns_probe=dns_ok,
    )[0] == FaultSource.HEALTHY

    assert classify_fault(
        vpn_connected=True,
        lan_probe=lan_ok,
        isp_probe=isp_ok,
        vpn_tunnel_probe=vpn_ok,
        dns_probe=dns_fail,
    )[0] == FaultSource.VPN

    assert classify_fault(
        vpn_connected=True,
        lan_probe=lan_ok,
        isp_probe=isp_ok,
        vpn_tunnel_probe=vpn_fail,
        dns_probe=dns_fail,
    )[0] == FaultSource.VPN

    assert classify_fault(
        vpn_connected=True,
        lan_probe=lan_ok,
        isp_probe=isp_fail,
        vpn_tunnel_probe=vpn_fail,
        dns_probe=dns_fail,
    )[0] == FaultSource.ISP

    assert classify_fault(
        vpn_connected=True,
        lan_probe=lan_ok,
        isp_probe=isp_inconclusive,
        vpn_tunnel_probe=vpn_fail,
        dns_probe=dns_fail,
    )[0] == FaultSource.UNKNOWN

    assert classify_fault(
        vpn_connected=False,
        lan_probe=lan_fail,
        isp_probe=None,
        vpn_tunnel_probe=None,
        dns_probe=None,
    )[0] == FaultSource.LAN

    assert classify_fault(
        vpn_connected=False,
        lan_probe=lan_ok,
        isp_probe=isp_fail,
        vpn_tunnel_probe=None,
        dns_probe=None,
    )[0] == FaultSource.ISP

    assert classify_fault(
        vpn_connected=False,
        lan_probe=lan_ok,
        isp_probe=isp_skipped,
        vpn_tunnel_probe=None,
        dns_probe=None,
    )[0] == FaultSource.UNKNOWN

    assert classify_fault(
        vpn_connected=False,
        lan_probe=lan_ok,
        isp_probe=isp_ok,
        vpn_tunnel_probe=None,
        dns_probe=dns_fail,
    )[0] == FaultSource.ISP

    assert classify_fault(
        vpn_connected=False,
        lan_probe=lan_ok,
        isp_probe=isp_ok,
        vpn_tunnel_probe=None,
        dns_probe=dns_ok,
    )[0] == FaultSource.HEALTHY


def test_diagnostics_lan_down_short_circuits(tmp_path: Path) -> None:
    def handler(cmd: Sequence[str]) -> CommandResult:
        if cmd[:3] == ["ip", "-4", "route"]:
            return CommandResult(0, "default via 192.168.1.1 dev wlan0 metric 600\n", "")
        if cmd[:3] == ["ip", "-br", "link"]:
            return CommandResult(0, "wlan0 DOWN 00:11:22:33:44:55 <NO-CARRIER>\n", "")
        raise AssertionError(f"Unexpected command after LAN short-circuit: {cmd}")

    runner = FakeDiagnosticRunner(handler)
    report = NetworkDiagnostics(runner, proc_net_dir=tmp_path).run(vpn_connected=True)

    assert report.verdict == FaultSource.LAN
    assert report.disrupted is True
    assert report.lan_interface == "wlan0"
    assert report.lan_gateway == "192.168.1.1"
    assert len(report.probes) == 1
    assert report.probes[0].layer == ProbeLayer.LAN
    assert report.probes[0].ok is False


def test_diagnostics_isolates_vpn_fault_when_isp_underlay_ok(tmp_path: Path) -> None:
    def handler(cmd: Sequence[str]) -> CommandResult:
        if cmd[:3] == ["ip", "-4", "route"]:
            return CommandResult(
                0,
                "0.0.0.0/1 via 10.8.0.1 dev tun0\n"
                "default via 192.168.1.1 dev wlan0 metric 600\n",
                "",
            )
        if cmd[:3] == ["ip", "-br", "link"]:
            return CommandResult(0, "wlan0 UP 00:11:22:33:44:55\n", "")
        if cmd[0] == "ping":
            if "192.168.1.1" in cmd:
                return CommandResult(0, "64 bytes from 192.168.1.1: time=2.1 ms\n", "")
            if "-I" in cmd and "tun0" in cmd:
                return CommandResult(1, "", "100% packet loss")
            if "-I" in cmd and "wlan0" in cmd:
                return CommandResult(0, "64 bytes from 1.1.1.1: time=18.5 ms\n", "")
        if cmd[0] == "curl":
            return CommandResult(28, "", "Connection timed out")
        if cmd[0] == "getent":
            return CommandResult(2, "", "")
        return CommandResult(1, "", "")

    runner = FakeDiagnosticRunner(handler)
    report = NetworkDiagnostics(runner, proc_net_dir=tmp_path).run(
        vpn_connected=True,
        vpn_remote="203.0.113.10",
    )

    assert report.verdict == FaultSource.VPN
    assert report.disrupted is True
    by_layer = {p.layer: p for p in report.probes}
    assert by_layer[ProbeLayer.LAN].ok is True
    assert by_layer[ProbeLayer.ISP].ok is True
    assert by_layer[ProbeLayer.ISP].latency_ms == 18.5
    assert by_layer[ProbeLayer.VPN_TUNNEL].ok is False


def test_diagnostics_isolates_isp_fault_when_both_tunnel_and_underlay_fail(tmp_path: Path) -> None:
    (tmp_path / "all").mkdir()
    (tmp_path / "wlan0").mkdir()
    (tmp_path / "all" / "rp_filter").write_text("0\n", encoding="utf-8")
    (tmp_path / "wlan0" / "rp_filter").write_text("0\n", encoding="utf-8")

    def handler(cmd: Sequence[str]) -> CommandResult:
        if cmd[:3] == ["ip", "-4", "route"]:
            return CommandResult(0, "default via 192.168.1.1 dev wlan0\n", "")
        if cmd[:3] == ["ip", "-br", "link"]:
            return CommandResult(0, "wlan0 UP\n", "")
        if cmd[0] == "ping" and cmd[-1] == "192.168.1.1":
            return CommandResult(0, "64 bytes from 192.168.1.1: time=1.5 ms\n", "")
        return CommandResult(1, "", "Network unreachable")

    runner = FakeDiagnosticRunner(handler)
    report = NetworkDiagnostics(runner, proc_net_dir=tmp_path).run(
        vpn_connected=True,
        vpn_remote="203.0.113.10",
    )

    assert report.verdict == FaultSource.ISP
    assert report.disrupted is True
    by_layer = {p.layer: p for p in report.probes}
    assert by_layer[ProbeLayer.LAN].ok is True
    assert by_layer[ProbeLayer.ISP].ok is False
    assert by_layer[ProbeLayer.ISP].inconclusive is False


def test_diagnostics_icmp_blocked_vpn_falls_back_to_http(tmp_path: Path) -> None:
    def handler(cmd: Sequence[str]) -> CommandResult:
        if cmd[:3] == ["ip", "-4", "route"]:
            return CommandResult(0, "default via 192.168.1.1 dev eth0\n", "")
        if cmd[:3] == ["ip", "-br", "link"]:
            return CommandResult(0, "eth0 UP\n", "")
        if cmd[0] == "ping":
            if cmd[-1] == "192.168.1.1":
                return CommandResult(0, "64 bytes from 192.168.1.1: time=1.0 ms\n", "")
            return CommandResult(1, "", "ICMP filtered")
        if cmd[0] == "curl" and "--interface" in cmd and "tun0" in cmd:
            return CommandResult(0, "", "")
        if cmd[0] == "getent":
            return CommandResult(0, "104.16.132.229 STREAM cloudflare.com\n", "")
        return CommandResult(1, "", "")

    runner = FakeDiagnosticRunner(handler)
    report = NetworkDiagnostics(runner, proc_net_dir=tmp_path).run(vpn_connected=True)

    assert report.verdict == FaultSource.HEALTHY
    assert report.disrupted is False
    by_layer = {p.layer: p for p in report.probes}
    assert by_layer[ProbeLayer.VPN_TUNNEL].ok is True
    assert "HTTP" in by_layer[ProbeLayer.VPN_TUNNEL].detail
    assert by_layer[ProbeLayer.DNS].ok is True


def test_diagnostics_rp_filter_marks_isp_inconclusive_and_unknown(tmp_path: Path) -> None:
    (tmp_path / "all").mkdir()
    (tmp_path / "wlan0").mkdir()
    (tmp_path / "all" / "rp_filter").write_text("1\n", encoding="utf-8")
    (tmp_path / "wlan0" / "rp_filter").write_text("1\n", encoding="utf-8")

    def handler(cmd: Sequence[str]) -> CommandResult:
        if cmd[:3] == ["ip", "-4", "route"]:
            return CommandResult(0, "default via 192.168.1.1 dev wlan0\n", "")
        if cmd[:3] == ["ip", "-br", "link"]:
            return CommandResult(0, "wlan0 UP\n", "")
        if cmd[0] == "ping" and cmd[-1] == "192.168.1.1":
            return CommandResult(0, "64 bytes from 192.168.1.1: time=1.2 ms\n", "")
        return CommandResult(1, "", "100% packet loss")

    runner = FakeDiagnosticRunner(handler)
    report = NetworkDiagnostics(runner, proc_net_dir=tmp_path).run(
        vpn_connected=True,
        vpn_remote="203.0.113.10",
    )

    assert report.verdict == FaultSource.UNKNOWN
    assert report.disrupted is True
    by_layer = {p.layer: p for p in report.probes}
    assert by_layer[ProbeLayer.ISP].inconclusive is True
    assert "rp_filter=1" in by_layer[ProbeLayer.ISP].detail


def test_diagnostics_missing_binary_returns_unknown(tmp_path: Path) -> None:
    def handler(cmd: Sequence[str]) -> CommandResult:
        return CommandResult(127, "", f"Command not found: {cmd[0]}")

    runner = FakeDiagnosticRunner(handler)
    report = NetworkDiagnostics(runner, proc_net_dir=tmp_path).run(vpn_connected=False)

    assert report.verdict == FaultSource.UNKNOWN
    assert report.disrupted is True
    assert report.probes[0].skipped is True


def test_service_diagnose_logs_warning_on_fault_and_info_on_healthy(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ovpn = tmp_path / "client.ovpn"
    ovpn.write_text("remote 203.0.113.10 1194\nproto udp\ndev tun\n", encoding="utf-8")

    vpn_ok = False

    def handler(cmd: Sequence[str]) -> CommandResult:
        if cmd[0] == "pgrep":
            return CommandResult(0, "4242\n", "")
        if cmd[:3] == ["ip", "-br", "addr"]:
            return CommandResult(0, "tun0 UNKNOWN 10.8.0.5/24\n", "")
        if cmd[0] == "ps":
            return CommandResult(0, "60\n", "")
        if cmd[:3] == ["ip", "-4", "route"]:
            return CommandResult(0, "default via 192.168.1.1 dev wlan0\n", "")
        if cmd[:3] == ["ip", "-br", "link"]:
            return CommandResult(0, "wlan0 UP\n", "")
        if cmd[0] == "ping":
            if cmd[-1] == "192.168.1.1":
                return CommandResult(0, "64 bytes from 192.168.1.1: time=1.0 ms\n", "")
            if "-I" in cmd and "tun0" in cmd:
                return CommandResult(0, "64 bytes from 1.1.1.1: time=20.0 ms\n", "") if vpn_ok else CommandResult(1, "", "")
            if "-I" in cmd and "wlan0" in cmd:
                return CommandResult(0, "64 bytes from 1.1.1.1: time=10.0 ms\n", "")
        if cmd[0] == "curl":
            return CommandResult(28, "", "timeout")
        if cmd[0] == "getent":
            return CommandResult(0, "104.16.132.229 STREAM cloudflare.com\n", "") if vpn_ok else CommandResult(2, "", "")
        return CommandResult(1, "", "")

    config = VpnConfig(base_dir=tmp_path, config_path=ovpn)
    service = VpnService(config=config, runner=FakeDiagnosticRunner(handler))

    with caplog.at_level(logging.INFO, logger="openvpn_cockpit"):
        fault_report = service.diagnose()
    assert fault_report.verdict == FaultSource.VPN
    assert any(rec.levelno == logging.WARNING and "verdict=VPN" in rec.message for rec in caplog.records)

    caplog.clear()
    vpn_ok = True
    with caplog.at_level(logging.INFO, logger="openvpn_cockpit"):
        ok_report = service.diagnose()
    assert ok_report.verdict == FaultSource.HEALTHY
    assert any(rec.levelno == logging.INFO and "verdict=HEALTHY" in rec.message for rec in caplog.records)
