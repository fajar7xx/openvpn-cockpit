"""Tests for the Textual cockpit TUI dashboard, log diffing, panes, tabs, and telemetry."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from textual.widgets import RichLog, Sparkline, Static, TabbedContent

from openvpn_cockpit.models import CommandResult, VpnConfig
from openvpn_cockpit.service import VpnService
from openvpn_cockpit.tui import (
    ProfileOptionList,
    VpnTuiApp,
    compute_new_log_lines,
    style_log_line,
)


class FakeTuiRunner:
    def __init__(self, *, pid: int | None = None, interface_ip: str | None = None) -> None:
        self.sudo_ok = True
        self.pid = pid
        self.interface_ip = interface_ip
        self.public_ip = "198.51.100.7"
        self.log_file: Path | None = None
        self.down_called = False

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
            if len(args) >= 2 and args[1] == "route":
                if self.interface_ip:
                    return CommandResult(
                        0,
                        "10.8.0.0/24 proto kernel scope link src 10.8.0.15\n"
                        "172.16.0.0/16 via 10.8.0.1\n",
                        "",
                    )
                return CommandResult(1, "", "")
            if self.interface_ip:
                return CommandResult(0, f"tun0 UNKNOWN {self.interface_ip}\n", "")
            return CommandResult(1, "", "")
        if exe == "ps":
            return CommandResult(0, "125\n", "") if self.pid else CommandResult(1, "", "")
        if exe == "openvpn":
            self.pid = 8080
            self.interface_ip = "10.8.0.15/24"
            if self.log_file is not None:
                self.log_file.write_text("Initialization Sequence Completed\n", encoding="utf-8")
            return CommandResult(0, "", "")
        if exe in ("kill", "pkill"):
            self.down_called = True
            self.pid = None
            self.interface_ip = None
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")


def _setup_workspace(tmp_path: Path) -> tuple[VpnService, FakeTuiRunner]:
    p1 = tmp_path / "client.ovpn"
    p2 = tmp_path / "backup.ovpn"
    p1.write_text(
        "\n".join(
            [
                "client",
                "remote 203.0.113.10 1194",
                "proto udp",
                "dev tun",
                "<key>",
                "-----BEGIN PRIVATE KEY-----",
                "SUPER_SECRET_PRIMARY_KEY",
                "-----END PRIVATE KEY-----",
                "</key>",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    p2.write_text(
        "\n".join(
            [
                "client",
                "remote 10.20.30.40 443",
                "proto tcp",
                "dev tun",
                "<tls-auth>",
                "SUPER_SECRET_BACKUP_TLS",
                "</tls-auth>",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".vpnpass").write_text("dummy\n", encoding="utf-8")
    log_file = tmp_path / "vpn.log"
    log_file.write_text("OpenVPN 2.6 ready\n", encoding="utf-8")

    runner = FakeTuiRunner()
    runner.log_file = log_file
    config = VpnConfig(
        base_dir=tmp_path,
        config_path=p1,
        pass_file=tmp_path / ".vpnpass",
        pid_file=tmp_path / "vpn.pid",
        log_file=log_file,
        connect_timeout_s=3,
    )
    service = VpnService(config=config, runner=runner, poll_interval_s=0.0)
    return service, runner


def test_compute_new_log_lines_incremental_and_deduplicated() -> None:
    assert compute_new_log_lines([], ["a", "b"]) == ["a", "b"]
    assert compute_new_log_lines(["a", "b"], ["a", "b"]) == []
    assert compute_new_log_lines(["a", "b"], ["a", "b", "c"]) == ["c"]
    assert compute_new_log_lines(["a", "b", "c"], ["b", "c", "d", "e"]) == ["d", "e"]
    assert compute_new_log_lines(["a", "b"], ["x", "y"]) == ["x", "y"]


def test_style_log_line_colors_and_escapes() -> None:
    assert "[bold green]" in style_log_line("Initialization Sequence Completed")
    assert "[bold red]" in style_log_line("AUTH_FAILED: bad [credentials]")
    assert "[yellow]" in style_log_line("SIGTERM[hard,] received")
    assert "\\[info]" in style_log_line("[info] hello")


async def test_tui_layout_controls_and_lifecycle(tmp_path: Path) -> None:
    service, runner = _setup_workspace(tmp_path)
    app = VpnTuiApp(service, poll_enabled=False)

    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()
        await pilot.pause(0.05)

        top_bar = app.query_one("#top-bar")
        bottom_bar = app.query_one("#bottom-bar")
        assert top_bar.region.height == 1
        assert bottom_bar.region.height == 1

        for pane_id in ("#pane-profiles", "#pane-tunnel", "#pane-traffic", "#pane-main"):
            pane = app.query_one(pane_id)
            assert pane.region.width > 0
            assert pane.region.height > 0
            assert pane.region.x >= 0
            assert pane.region.y >= 0
            assert pane.region.x + pane.region.width <= 120
            assert pane.region.y + pane.region.height <= 36

        badge = app.query_one("#state-badge", Static)
        assert "DISCONNECTED" in str(badge.render())

        log_view = app.query_one("#log-view", RichLog)

        await pilot.press("u")
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()
        await pilot.pause(0.05)

        assert runner.pid == 8080
        assert "CONNECTED" in str(badge.render())
        connect_log_text = "\n".join(line.text for line in log_view.lines)
        assert "Proses openvpn: jalan (pid 8080)" in connect_log_text
        assert "tun0 UNKNOWN 10.8.0.15/24" in connect_log_text
        assert "IP publik: 198.51.100.7" in connect_log_text
        assert "Initialization Sequence Completed" in connect_log_text

        pane_main = app.query_one("#pane-main")
        assert "Follow: ON" in str(pane_main.border_subtitle)
        await pilot.press("f")
        await pilot.pause(0.05)
        assert app.auto_follow is False
        assert "Follow: OFF" in str(pane_main.border_subtitle)

        await pilot.press("c")
        await pilot.pause(0.05)
        assert len(log_view.lines) >= 1

        await pilot.press("d")
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()
        await pilot.pause(0.05)

        assert runner.pid is None
        assert "DISCONNECTED" in str(badge.render())
        disconnect_log_text = "\n".join(line.text for line in log_view.lines)
        assert "Proses openvpn: tidak jalan" in disconnect_log_text
        assert "tun0: tidak ada" in disconnect_log_text
        assert "IP publik: 198.51.100.7" in disconnect_log_text


async def test_tui_inline_profile_switch_via_vim_keys(tmp_path: Path) -> None:
    service, _ = _setup_workspace(tmp_path)
    app = VpnTuiApp(service, poll_enabled=False)

    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()

        await pilot.press("p")
        await pilot.pause(0.05)
        option_list = app.query_one("#profile-list", ProfileOptionList)
        assert app.focused is option_list

        await pilot.press("j")
        await pilot.pause(0.05)
        assert option_list.highlighted == 1

        await pilot.press("enter")
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()

        assert service.active_profile().name == "backup.ovpn"
        config_text = str(app.query_one("#config-view", Static).render())
        assert "10.20.30.40 443" in config_text
        assert "SUPER_SECRET_BACKUP_TLS" not in config_text


async def test_tui_tabs_config_security_and_routes(tmp_path: Path) -> None:
    service, runner = _setup_workspace(tmp_path)
    app = VpnTuiApp(service, poll_enabled=False)

    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()

        tabs = app.query_one("#main-tabs", TabbedContent)
        assert tabs.active == "tab-logs"

        await pilot.press("]")
        await pilot.pause(0.05)
        assert tabs.active == "tab-config"
        config_text = str(app.query_one("#config-view", Static).render())
        assert "remote 203.0.113.10 1194" in config_text
        assert "SUPER_SECRET_PRIMARY_KEY" not in config_text
        assert "BEGIN PRIVATE KEY" not in config_text

        await pilot.press("]")
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()
        assert tabs.active == "tab-routes"
        routes_text = str(app.query_one("#routes-view", Static).render())
        assert "no active routes" in routes_text

        runner.pid = 7070
        runner.interface_ip = "10.8.0.15/24"
        app.poll_routes()
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()
        routes_text = str(app.query_one("#routes-view", Static).render())
        assert "10.8.0.0/24" in routes_text
        assert "172.16.0.0/16 via 10.8.0.1" in routes_text

        await pilot.press("[")
        await pilot.pause(0.05)
        assert tabs.active == "tab-config"

        await pilot.press("[")
        await pilot.pause(0.05)
        assert tabs.active == "tab-logs"


async def test_tui_zoom_and_pane_focus_shortcuts(tmp_path: Path) -> None:
    service, _ = _setup_workspace(tmp_path)
    app = VpnTuiApp(service, poll_enabled=False)

    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()

        await pilot.press("1")
        await pilot.pause(0.05)
        assert app.focused is app.query_one("#profile-list")

        await pilot.press("2")
        await pilot.pause(0.05)
        assert app.focused is app.query_one("#pane-tunnel")

        await pilot.press("3")
        await pilot.pause(0.05)
        assert app.focused is app.query_one("#pane-traffic")

        await pilot.press("4")
        await pilot.pause(0.05)
        assert app.focused is app.query_one("#log-view")

        workspace = app.query_one("#workspace")
        left_col = app.query_one("#left-col")
        pane_traffic = app.query_one("#pane-traffic")
        assert not workspace.has_class("zoomed")

        await pilot.press("z")
        await pilot.pause(0.05)
        assert workspace.has_class("zoomed")
        assert left_col.styles.display == "none"
        assert pane_traffic.styles.display == "none"

        await pilot.press("z")
        await pilot.pause(0.05)
        assert not workspace.has_class("zoomed")
        assert left_col.styles.display != "none"
        assert pane_traffic.styles.display != "none"


async def test_tui_traffic_sparkline_updates_and_handles_missing_tun(tmp_path: Path) -> None:
    service, _ = _setup_workspace(tmp_path)
    samples: list[tuple[int, int] | None] = [
        None,
        (10_000, 5_000),
        (110_000, 25_000),
    ]

    def fake_read_traffic_bytes(sys_net_dir: Path = Path("/sys/class/net")) -> tuple[int, int] | None:
        return samples.pop(0) if samples else None

    service.read_traffic_bytes = fake_read_traffic_bytes  # type: ignore[method-assign]
    app = VpnTuiApp(service, poll_enabled=False)

    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()

        assert "0 B/s" in str(app.query_one("#rx-rate", Static).render())
        assert app.query_one("#pane-traffic").border_subtitle == "Offline"

        app.poll_traffic()
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()
        assert app.query_one("#pane-traffic").border_subtitle == "Live"

        app._prev_traffic_time = (app._prev_traffic_time or 0.0) - 1.0
        app.poll_traffic()
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()

        spark_rx = app.query_one("#spark-rx", Sparkline)
        spark_tx = app.query_one("#spark-tx", Sparkline)
        assert spark_rx.data is not None and max(spark_rx.data) > 0
        assert spark_tx.data is not None and max(spark_tx.data) > 0
        assert "0 B/s" not in str(app.query_one("#rx-rate", Static).render())
        assert "0 B/s" not in str(app.query_one("#tx-rate", Static).render())


async def test_tui_quit_does_not_stop_vpn(tmp_path: Path) -> None:
    service, runner = _setup_workspace(tmp_path)
    runner.pid = 9001
    runner.interface_ip = "10.8.0.9/24"
    app = VpnTuiApp(service, poll_enabled=False)

    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()
        await pilot.press("q")

    assert runner.pid == 9001
    assert runner.down_called is False


async def test_tui_health_diagnose_shortcut_updates_tunnel_tab_and_logs(tmp_path: Path) -> None:
    service, base_runner = _setup_workspace(tmp_path)

    class HealthTuiRunner(FakeTuiRunner):
        def run(
            self,
            args: Sequence[str],
            *,
            sudo: bool = False,
            timeout: float = 15.0,
        ) -> CommandResult:
            if args[:3] == ["ip", "-4", "route"]:
                return CommandResult(
                    0,
                    "0.0.0.0/1 via 10.8.0.1 dev tun0\n"
                    "default via 192.168.1.1 dev wlan0 metric 600\n",
                    "",
                )
            if args[:3] == ["ip", "-br", "link"]:
                return CommandResult(0, "wlan0 UP 00:11:22:33:44:55\n", "")
            if args[0] == "ping":
                if args[-1] == "192.168.1.1":
                    return CommandResult(0, "64 bytes from 192.168.1.1: time=1.4 ms\n", "")
                if "-I" in args and "tun0" in args:
                    return CommandResult(1, "", "100% packet loss")
                if "-I" in args and "wlan0" in args:
                    return CommandResult(0, "64 bytes from 1.1.1.1: time=15.0 ms\n", "")
            if args[0] == "curl":
                return CommandResult(28, "", "timeout")
            if args[0] == "getent":
                return CommandResult(2, "", "")
            return super().run(args, sudo=sudo, timeout=timeout)

    runner = HealthTuiRunner(pid=9090, interface_ip="10.8.0.15/24")
    runner.log_file = base_runner.log_file
    service.runner = runner
    app = VpnTuiApp(service, poll_enabled=False)

    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()

        await pilot.press("x")
        await pilot.pause(0.1)
        await app.workers.wait_for_complete()
        await pilot.pause(0.05)

        tunnel_text = str(app.query_one("#tunnel-details", Static).render())
        assert "Health" in tunnel_text
        assert "FAULT: VPN" in tunnel_text

        log_view = app.query_one("#log-view", RichLog)
        log_text = "\n".join(line.text for line in log_view.lines)
        assert "Menjalankan diagnostik koneksi" in log_text
        assert "[Health:VPN]" in log_text

        tabs = app.query_one("#main-tabs", TabbedContent)
        tabs.active = "tab-health"
        await pilot.pause(0.05)
        health_text = str(app.query_one("#health-view", Static).render())
        assert "Verdict:" in health_text
        assert "VPN" in health_text
        assert "Rekomendasi:" in health_text
        assert app.query_one("#pane-main").border_subtitle == "VPN"
