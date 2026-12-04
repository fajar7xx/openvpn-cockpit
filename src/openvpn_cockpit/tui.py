"""Interactive Textual cockpit TUI for managing and monitoring OpenVPN."""

from __future__ import annotations

import time
from collections import deque
from datetime import datetime
from pathlib import Path

from rich.markup import escape
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import OptionList, RichLog, Sparkline, Static, TabbedContent, TabPane
from textual.widgets.option_list import Option

from openvpn_cockpit.models import (
    ActionResult,
    DiagnosticReport,
    FaultSource,
    TrafficSample,
    VpnProfile,
    VpnSnapshot,
    VpnState,
)
from openvpn_cockpit.service import (
    VpnService,
    compute_traffic_sample,
    discover_profiles,
    format_bytes,
    format_rate,
    format_status_lines,
    format_uptime,
    read_safe_ovpn_lines,
)

TAB_IDS: tuple[str, ...] = ("tab-logs", "tab-config", "tab-routes", "tab-health")

PANE_REGISTRY: tuple[tuple[str, str], ...] = (
    ("#pane-profiles", "#profile-list"),
    ("#pane-tunnel", "#pane-tunnel"),
    ("#pane-traffic", "#pane-traffic"),
    ("#pane-main", "#log-view"),
)


def compute_new_log_lines(previous: list[str], current: list[str]) -> list[str]:
    """Return only newly appended lines when comparing two rolling log snapshots."""
    if not current:
        return []
    if not previous:
        return list(current)
    if current == previous:
        return []

    max_overlap = min(len(previous), len(current))
    for overlap in range(max_overlap, 0, -1):
        if previous[-overlap:] == current[:overlap]:
            return list(current[overlap:])
    return list(current)


def style_log_line(line: str) -> str:
    """Apply safe Rich markup highlighting to an OpenVPN log line."""
    escaped = escape(line)
    if "Initialization Sequence Completed" in line:
        return f"[bold green]{escaped}[/]"
    if any(token in line for token in ("AUTH_FAILED", "ERROR", "FATAL", "Cannot open", "Exiting")):
        return f"[bold red]{escaped}[/]"
    if any(token in line for token in ("SIGTERM", "WARNING", "WARN", "Restart pause")):
        return f"[yellow]{escaped}[/]"
    return escaped


class ProfileOptionList(OptionList):
    """OptionList with vim-style j/k navigation."""

    BINDINGS = [
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
    ]


class FocusablePane(Vertical, can_focus=True):
    """Vertical pane container that can receive direct keyboard focus."""


class VpnTuiApp(App[None]):
    """Hybrid lazygit/lazydocker + btop cockpit TUI for OpenVPN."""

    TITLE = "OpenVPN Cockpit"
    SUB_TITLE = "TUI Monitor"

    BINDINGS = [
        Binding("u", "vpn_up", "Connect"),
        Binding("d", "vpn_down", "Disconnect"),
        Binding("r", "vpn_restart", "Restart"),
        Binding("i", "refresh_ip", "IP"),
        Binding("x", "run_diagnose", "Health"),
        Binding("p", "focus_profiles", "Profiles"),
        Binding("1", "focus_pane(1)", "Pane 1", show=False),
        Binding("2", "focus_pane(2)", "Pane 2", show=False),
        Binding("3", "focus_pane(3)", "Pane 3", show=False),
        Binding("4", "focus_pane(4)", "Pane 4", show=False),
        Binding("[", "prev_tab", "Prev Tab", show=False),
        Binding("]", "next_tab", "Next Tab", show=False),
        Binding("z", "toggle_zoom", "Zoom"),
        Binding("f", "toggle_follow", "Follow"),
        Binding("c", "clear_logs", "Clear"),
        Binding("q", "quit", "Quit"),
    ]

    CSS = """
    Screen {
        background: #0d1117;
        color: #e6edf3;
    }

    #top-bar {
        height: 1;
        width: 100%;
        background: #161b22;
        color: #c9d1d9;
        padding: 0 1;
    }

    #state-badge {
        width: auto;
        padding: 0 1;
        text-style: bold;
        margin-right: 1;
    }

    .state-connected {
        background: #1a472a;
        color: #3fb950;
    }

    .state-connecting {
        background: #4d3800;
        color: #d29922;
    }

    .state-disconnected {
        background: #490202;
        color: #f85149;
    }

    .state-error {
        background: #490202;
        color: #ff7b72;
    }

    #top-meta {
        width: 1fr;
        color: #c9d1d9;
    }

    #top-clock {
        width: auto;
        color: #8b949e;
        text-align: right;
    }

    #workspace {
        height: 1fr;
        width: 100%;
        padding: 0;
    }

    #left-col {
        width: 34;
        height: 1fr;
    }

    #right-col {
        width: 1fr;
        height: 1fr;
    }

    #workspace.zoomed #left-col {
        display: none;
    }

    #workspace.zoomed #pane-traffic {
        display: none;
    }

    .pane {
        border: round #30363d;
        background: #0d1117;
        border-title-color: #8b949e;
        border-title-style: bold;
        border-subtitle-color: #8b949e;
        padding: 0 1;
    }

    .pane:focus,
    .pane:focus-within {
        border: round #39c5cf;
        border-title-color: #39c5cf;
        border-subtitle-color: #79c0ff;
    }

    #pane-profiles {
        height: 1fr;
    }

    #profile-list {
        height: 1fr;
        background: #0d1117;
        border: none;
        padding: 0;
    }

    #profile-list:focus {
        border: none;
    }

    #pane-tunnel {
        height: 11;
    }

    #tunnel-details {
        height: 1fr;
        color: #c9d1d9;
    }

    #pane-traffic {
        height: 6;
    }

    .traffic-row {
        height: 1;
        margin-top: 1;
        align-vertical: middle;
    }

    .traffic-label-rx {
        width: 6;
        color: #3fb950;
        text-style: bold;
    }

    .traffic-label-tx {
        width: 6;
        color: #d2a8ff;
        text-style: bold;
    }

    .traffic-rate {
        width: 12;
        text-align: right;
        margin-right: 1;
    }

    .traffic-total {
        width: 11;
        color: #8b949e;
        text-align: right;
        margin-right: 1;
    }

    #spark-rx {
        width: 1fr;
        height: 1;
    }

    #spark-rx > .sparkline--max-color {
        color: #3fb950;
    }

    #spark-rx > .sparkline--min-color {
        color: #1f6feb;
    }

    #spark-tx {
        width: 1fr;
        height: 1;
    }

    #spark-tx > .sparkline--max-color {
        color: #d2a8ff;
    }

    #spark-tx > .sparkline--min-color {
        color: #d29922;
    }

    #pane-main {
        height: 1fr;
    }

    #main-tabs {
        height: 1fr;
        background: #0d1117;
    }

    #main-tabs > ContentSwitcher {
        height: 1fr;
    }

    TabPane {
        padding: 0;
        height: 1fr;
    }

    #log-view {
        height: 1fr;
        background: #0d1117;
        scrollbar-size: 1 1;
    }

    #config-scroll,
    #routes-scroll,
    #health-scroll {
        height: 1fr;
        background: #0d1117;
        scrollbar-size: 1 1;
    }

    #config-view,
    #routes-view,
    #health-view {
        width: 100%;
        color: #c9d1d9;
    }

    #bottom-bar {
        height: 1;
        width: 100%;
        background: #161b22;
        color: #8b949e;
        padding: 0 1;
    }
    """

    def __init__(self, service: VpnService, *, poll_enabled: bool = True) -> None:
        super().__init__()
        self.service = service
        self._poll_enabled = poll_enabled
        self.auto_follow = True
        self._zoomed = False
        self._cached_public_ip: str | None = None
        self._last_state: VpnState | None = None
        self._last_error: str | None = None
        self._seen_log_lines: list[str] = []
        self._last_log_error: str | None = None
        self._profiles: list[VpnProfile] = []
        self._last_snapshot: VpnSnapshot | None = None
        self._last_sudo_ok: bool = False
        self._last_report: DiagnosticReport | None = None
        self._last_fault: FaultSource | None = None
        self._rx_history: deque[float] = deque([0.0] * 40, maxlen=40)
        self._tx_history: deque[float] = deque([0.0] * 40, maxlen=40)
        self._prev_traffic_bytes: tuple[int, int] | None = None
        self._prev_traffic_time: float | None = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="top-bar"):
            yield Static("● DISCONNECTED", id="state-badge", classes="state-disconnected")
            yield Static(
                f"{self.service.config.interface} -  │  pub ...  │  up -  │  pid -  │  sudo ...",
                id="top-meta",
            )
            yield Static(datetime.now().strftime("%H:%M:%S"), id="top-clock")

        with Horizontal(id="workspace"):
            with Vertical(id="left-col"):
                pane_profiles = Vertical(id="pane-profiles", classes="pane")
                pane_profiles.border_title = "[1] Profiles"
                with pane_profiles:
                    yield ProfileOptionList(id="profile-list")

                pane_tunnel = FocusablePane(id="pane-tunnel", classes="pane")
                pane_tunnel.border_title = "[2] Tunnel & Health"
                with pane_tunnel:
                    yield Static("", id="tunnel-details")

            with Vertical(id="right-col"):
                pane_traffic = FocusablePane(id="pane-traffic", classes="pane")
                pane_traffic.border_title = f"[3] Traffic · {self.service.config.interface}"
                pane_traffic.border_subtitle = "Offline"
                with pane_traffic:
                    with Horizontal(id="traffic-rx-row", classes="traffic-row"):
                        yield Static("▼ RX", classes="traffic-label-rx")
                        yield Static("0 B/s", id="rx-rate", classes="traffic-rate")
                        yield Static("0 B", id="rx-total", classes="traffic-total")
                        yield Sparkline(list(self._rx_history), summary_function=max, id="spark-rx")
                    with Horizontal(id="traffic-tx-row", classes="traffic-row"):
                        yield Static("▲ TX", classes="traffic-label-tx")
                        yield Static("0 B/s", id="tx-rate", classes="traffic-rate")
                        yield Static("0 B", id="tx-total", classes="traffic-total")
                        yield Sparkline(list(self._tx_history), summary_function=max, id="spark-tx")

                pane_main = FocusablePane(id="pane-main", classes="pane")
                pane_main.border_title = "[4] Logs | Config | Routes | Health"
                pane_main.border_subtitle = "Follow: ON"
                with pane_main:
                    with TabbedContent(initial="tab-logs", id="main-tabs"):
                        with TabPane("Logs", id="tab-logs"):
                            yield RichLog(id="log-view", highlight=True, markup=True, auto_scroll=True)
                        with TabPane("Config", id="tab-config"):
                            with VerticalScroll(id="config-scroll"):
                                yield Static("", id="config-view")
                        with TabPane("Routes", id="tab-routes"):
                            with VerticalScroll(id="routes-scroll"):
                                yield Static(
                                    f"[dim](no active routes on {escape(self.service.config.interface)})[/]",
                                    id="routes-view",
                                )
                        with TabPane("Health", id="tab-health"):
                            with VerticalScroll(id="health-scroll"):
                                yield Static(
                                    "[dim]Tekan 'x' untuk menjalankan diagnostik koneksi (LAN/ISP/VPN).[/]",
                                    id="health-view",
                                )

        yield Static(
            "[bold #39c5cf]u[/] Connect  "
            "[bold #39c5cf]d[/] Disconnect  "
            "[bold #39c5cf]r[/] Restart  "
            "[bold #39c5cf]i[/] IP  "
            "[bold #39c5cf]x[/] Health  "
            "[bold #39c5cf]Enter[/] Switch  "
            "[bold #39c5cf]1-4/Tab[/] Pane  "
            "[bold #39c5cf][ / ][/] Tab  "
            "[bold #39c5cf]z[/] Zoom  "
            "[bold #39c5cf]f[/] Follow  "
            "[bold #39c5cf]c[/] Clear  "
            "[bold #39c5cf]q[/] Quit",
            id="bottom-bar",
        )

    def on_mount(self) -> None:
        self._load_profiles()
        self._render_config_view(self.service.config.config_path)
        self._render_tunnel_details(None, False)
        self._update_main_pane_chrome()
        self.log_tui_event("Monitor siap. Tekan 'u' untuk menyambung atau 'q' untuk keluar.")
        self.poll_status(force_ip=True)
        self.poll_logs()
        self.poll_traffic()
        self.poll_routes()
        if self._poll_enabled:
            self.set_interval(2.0, self.poll_status)
            self.set_interval(1.5, self.poll_logs)
            self.set_interval(1.0, self.poll_traffic)
            self.set_interval(1.0, self._update_clock)
            self.set_interval(15.0, self._poll_health_if_connected)

    def _update_clock(self) -> None:
        self.query_one("#top-clock", Static).update(datetime.now().strftime("%H:%M:%S"))

    def _load_profiles(self) -> None:
        self._profiles = discover_profiles(self.service.config.base_dir)
        option_list = self.query_one("#profile-list", ProfileOptionList)
        prev_highlighted = option_list.highlighted
        option_list.clear_options()

        active_resolved = self.service.config.config_path.resolve()
        active_index = 0
        for idx, profile in enumerate(self._profiles):
            is_active = profile.path.resolve() == active_resolved
            if is_active:
                active_index = idx
            marker = "[bold #3fb950]●[/]" if is_active else " "
            proto = f" [dim]{escape(profile.proto)}[/]" if profile.proto else ""
            label = f"{marker} {escape(profile.name)}{proto}"
            option_list.add_option(Option(label, id=str(idx)))

        if self._profiles:
            if prev_highlighted is not None and 0 <= prev_highlighted < len(self._profiles):
                option_list.highlighted = prev_highlighted
            else:
                option_list.highlighted = active_index

        pane = self.query_one("#pane-profiles")
        pane.border_subtitle = f"{len(self._profiles)}"

    def _render_config_view(self, path: Path) -> None:
        lines = read_safe_ovpn_lines(path)
        config_view = self.query_one("#config-view", Static)
        header = f"[bold #79c0ff]# {escape(path.name)}[/] [dim](safe directives only)[/]\n"
        if not lines:
            config_view.update(header + "[dim](no readable directives)[/]")
            return
        body_lines: list[str] = []
        for line in lines:
            parts = line.split(None, 1)
            if len(parts) == 2:
                body_lines.append(f"[bold #39c5cf]{escape(parts[0])}[/] {escape(parts[1])}")
            else:
                body_lines.append(f"[bold #39c5cf]{escape(parts[0])}[/]")
        config_view.update(header + "\n".join(body_lines))

    def _render_routes_view(self, routes: list[str]) -> None:
        routes_view = self.query_one("#routes-view", Static)
        if not routes:
            routes_view.update(
                f"[dim](no active routes on {escape(self.service.config.interface)})[/]"
            )
            return
        routes_view.update("\n".join(escape(route) for route in routes))

    def _render_health_view(self, report: DiagnosticReport | None) -> None:
        health_view = self.query_one("#health-view", Static)
        if report is None:
            health_view.update("[dim]Tekan 'x' untuk menjalankan diagnostik koneksi (LAN/ISP/VPN).[/]")
            return

        verdict_color = {
            FaultSource.HEALTHY: "bold #3fb950",
            FaultSource.UNKNOWN: "bold #d29922",
            FaultSource.VPN: "bold #f85149",
            FaultSource.LAN: "bold #f85149",
            FaultSource.ISP: "bold #f85149",
        }.get(report.verdict, "bold #c9d1d9")

        vpn_label = "CONNECTED" if report.vpn_connected else "DISCONNECTED"
        lan_label = f"{report.lan_interface or '-'} (gw {report.lan_gateway or '-'})"
        checked_str = report.checked_at.astimezone().strftime("%H:%M:%S")

        lines = [
            f"[bold]Verdict:[/] [{verdict_color}]{report.verdict.value}[/]  "
            f"[dim]│  VPN: {vpn_label}  │  LAN: {escape(lan_label)}  │  {checked_str}[/]",
            escape(report.summary),
            "",
            "[bold #79c0ff]Probes:[/]",
        ]

        for probe in report.probes:
            if probe.ok:
                status_badge = "[bold #3fb950]OK          [/]"
            elif probe.skipped:
                status_badge = "[bold #d29922]SKIPPED     [/]"
            elif probe.inconclusive:
                status_badge = "[bold #d29922]INCONCLUSIVE[/]"
            else:
                status_badge = "[bold #f85149]FAIL        [/]"
            latency = f"{probe.latency_ms:6.1f} ms" if probe.latency_ms is not None else "        -"
            layer = f"{probe.layer.value:<10}"
            lines.append(
                f"  [bold #39c5cf]{layer}[/]  {status_badge}  [dim]{latency}[/]  "
                f"{escape(probe.target)}  [dim]- {escape(probe.detail)}[/]"
            )

        lines.extend(["", f"[bold]Rekomendasi:[/] {escape(report.recommendation)}"])
        health_view.update("\n".join(lines))

    def _update_main_pane_chrome(self) -> None:
        pane_main = self.query_one("#pane-main")
        tabs = self.query_one("#main-tabs", TabbedContent)
        active = tabs.active or "tab-logs"

        labels = (
            ("tab-logs", "Logs"),
            ("tab-config", "Config"),
            ("tab-routes", "Routes"),
            ("tab-health", "Health"),
        )
        title_parts = [
            f"[bold]{name}[/]" if tab_id == active else name for tab_id, name in labels
        ]
        pane_main.border_title = f"[4] {' | '.join(title_parts)}"

        subtitle_parts: list[str] = []
        if active == "tab-logs":
            subtitle_parts.append(f"Follow: {'ON' if self.auto_follow else 'OFF'}")
        elif active == "tab-config":
            subtitle_parts.append(self.service.active_profile().name)
        elif active == "tab-routes":
            subtitle_parts.append(self.service.config.interface)
        else:
            subtitle_parts.append(
                self._last_report.verdict.value if self._last_report is not None else "Ready"
            )
        if self._zoomed:
            subtitle_parts.append("ZOOM")
        pane_main.border_subtitle = " · ".join(subtitle_parts)

    def _render_tunnel_details(self, snapshot: VpnSnapshot | None, sudo_ok: bool) -> None:
        profile = self.service.active_profile()
        if snapshot is not None:
            display_state = (
                VpnState.ERROR
                if (self._last_error and snapshot.state == VpnState.DISCONNECTED)
                else snapshot.state
            )
            state_str = display_state.value
            endpoint = snapshot.remote or profile.endpoint
            local_ip = snapshot.interface_ip or "-"
            public_ip = snapshot.public_ip or "-"
            pid_str = str(snapshot.pid) if snapshot.pid is not None else "-"
            uptime_str = format_uptime(snapshot.uptime_s)
        else:
            state_str = VpnState.DISCONNECTED.value
            endpoint = profile.endpoint
            local_ip = "-"
            public_ip = self._cached_public_ip or "..."
            pid_str = "-"
            uptime_str = "-"

        proto_dev = f"{profile.proto or '-'} / {profile.dev or self.service.config.interface}"
        sudo_str = "[green]OK[/]" if sudo_ok else "[yellow]Locked[/]"
        state_color = {
            "CONNECTED": "bold #3fb950",
            "CONNECTING": "bold #d29922",
            "DISCONNECTING": "bold #d29922",
            "ERROR": "bold #ff7b72",
        }.get(state_str, "bold #f85149")

        if self._last_report is None:
            health_str = "[dim]-[/]"
        elif self._last_report.verdict == FaultSource.HEALTHY:
            health_str = "[bold #3fb950]OK[/]"
        elif self._last_report.verdict == FaultSource.UNKNOWN:
            health_str = "[bold #d29922]UNKNOWN[/]"
        else:
            health_str = f"[bold #f85149]FAULT: {self._last_report.verdict.value}[/]"

        rows = [
            f"[dim]State    [/] [{state_color}]{state_str}[/]",
            f"[dim]Endpoint [/] {escape(endpoint)}",
            f"[dim]Proto/Dev[/] {escape(proto_dev)}",
            f"[dim]Local IP [/] [bold]{escape(local_ip)}[/]",
            f"[dim]Public IP[/] [bold]{escape(public_ip)}[/]",
            f"[dim]PID      [/] {escape(pid_str)}",
            f"[dim]Uptime   [/] {escape(uptime_str)}",
            f"[dim]Sudo     [/] {sudo_str}",
            f"[dim]Health   [/] {health_str}",
        ]
        self.query_one("#tunnel-details", Static).update("\n".join(rows))

    def _update_top_bar(self, snapshot: VpnSnapshot, sudo_ok: bool) -> None:
        sudo_label = "[green]OK[/]" if sudo_ok else "[yellow]Locked[/]"
        iface = escape(self.service.config.interface)
        iface_ip = escape(snapshot.interface_ip or "-")
        pub_ip = escape(snapshot.public_ip or "-")
        uptime = escape(format_uptime(snapshot.uptime_s))
        pid_str = str(snapshot.pid) if snapshot.pid is not None else "-"
        self.query_one("#top-meta", Static).update(
            f"{iface} [bold]{iface_ip}[/]  │  "
            f"pub [bold]{pub_ip}[/]  │  "
            f"up [bold]{uptime}[/]  │  "
            f"pid [bold]{pid_str}[/]  │  "
            f"sudo {sudo_label}"
        )

    def log_tui_event(self, message: str, level: str = "info") -> None:
        timestamp = datetime.now().strftime("%H:%M:%S")
        color = {
            "info": "cyan",
            "success": "bold green",
            "warning": "yellow",
            "error": "bold red",
        }.get(level, "cyan")
        log_view = self.query_one("#log-view", RichLog)
        log_view.write(f"[dim]{timestamp}[/] [{color}][TUI][/] {escape(message)}")

    def _apply_state_badge(self, state: VpnState) -> None:
        badge = self.query_one("#state-badge", Static)
        badge.update(f"● {state.value}")
        badge.remove_class("state-connected", "state-connecting", "state-disconnected", "state-error")
        if state == VpnState.CONNECTED:
            badge.add_class("state-connected")
        elif state in (VpnState.CONNECTING, VpnState.DISCONNECTING):
            badge.add_class("state-connecting")
        elif state == VpnState.ERROR:
            badge.add_class("state-error")
        else:
            badge.add_class("state-disconnected")

    def _apply_snapshot(
        self,
        snapshot: VpnSnapshot,
        sudo_ok: bool,
        *,
        trigger_ip_refresh: bool = True,
    ) -> None:
        self._last_snapshot = snapshot
        self._last_sudo_ok = sudo_ok

        display_state = (
            VpnState.ERROR
            if (self._last_error and snapshot.state == VpnState.DISCONNECTED)
            else snapshot.state
        )
        self._apply_state_badge(display_state)
        self._update_top_bar(snapshot, sudo_ok)
        self._render_tunnel_details(snapshot, sudo_ok)

        prev_state = self._last_state
        self._last_state = snapshot.state
        if prev_state is None and snapshot.state == VpnState.CONNECTED and self._poll_enabled:
            self.poll_health()
        if prev_state is not None and prev_state != snapshot.state:
            if snapshot.state == VpnState.CONNECTED:
                self._last_error = None
                if self._poll_enabled:
                    self.poll_health()
            self.poll_routes()
            if trigger_ip_refresh and (
                snapshot.state == VpnState.CONNECTED or prev_state == VpnState.CONNECTED
            ):
                self.action_refresh_ip()

    def _apply_traffic_sample(self, sample: TrafficSample) -> None:
        self._rx_history.append(sample.rx_rate_bps)
        self._tx_history.append(sample.tx_rate_bps)

        self.query_one("#rx-rate", Static).update(f"[bold #3fb950]{format_rate(sample.rx_rate_bps)}[/]")
        self.query_one("#rx-total", Static).update(format_bytes(sample.rx_bytes))
        self.query_one("#tx-rate", Static).update(f"[bold #d2a8ff]{format_rate(sample.tx_rate_bps)}[/]")
        self.query_one("#tx-total", Static).update(format_bytes(sample.tx_bytes))

        self.query_one("#spark-rx", Sparkline).data = list(self._rx_history)
        self.query_one("#spark-tx", Sparkline).data = list(self._tx_history)

        pane_traffic = self.query_one("#pane-traffic")
        pane_traffic.border_subtitle = "Live" if sample.available else "Offline"

    def _append_log_lines(self, new_lines: list[str], error: str | None) -> None:
        log_view = self.query_one("#log-view", RichLog)
        for line in new_lines:
            log_view.write(style_log_line(line))
        if error and error != self._last_log_error:
            self._last_log_error = error
            self.log_tui_event(f"Log error: {error}", level="warning")
        elif error is None:
            self._last_log_error = None

    @work(thread=True, exclusive=True, group="poll_status")
    def poll_status(self, force_ip: bool = False) -> None:
        sudo_ok = self.service.runner.has_sudo()
        snapshot = self.service.status(
            check_public_ip=force_ip,
            cached_public_ip=self._cached_public_ip,
        )
        if force_ip and snapshot.public_ip is not None:
            self._cached_public_ip = snapshot.public_ip
        self.call_from_thread(self._apply_snapshot, snapshot, sudo_ok)

    @work(thread=True, exclusive=True, group="poll_logs")
    def poll_logs(self) -> None:
        lines, err = self.service.read_logs(lines=100)
        new_lines = compute_new_log_lines(self._seen_log_lines, lines)
        if lines:
            self._seen_log_lines = list(lines)
        if new_lines or err != self._last_log_error:
            self.call_from_thread(self._append_log_lines, new_lines, err)

    @work(thread=True, exclusive=True, group="poll_traffic")
    def poll_traffic(self) -> None:
        now = time.monotonic()
        current = self.service.read_traffic_bytes()
        elapsed_s = (now - self._prev_traffic_time) if self._prev_traffic_time is not None else 0.0
        sample = compute_traffic_sample(self._prev_traffic_bytes, current, elapsed_s)
        self._prev_traffic_bytes = current
        self._prev_traffic_time = now if current is not None else None
        self.call_from_thread(self._apply_traffic_sample, sample)

    def _apply_diagnostic_report(self, report: DiagnosticReport) -> None:
        prev_fault = self._last_fault
        self._last_report = report
        self._last_fault = report.verdict
        self._render_health_view(report)
        self._render_tunnel_details(self._last_snapshot, self._last_sudo_ok)
        self._update_main_pane_chrome()

        if report.disrupted:
            if prev_fault != report.verdict:
                level = "warning" if report.verdict == FaultSource.UNKNOWN else "error"
                self.log_tui_event(f"[Health:{report.verdict.value}] {report.summary}", level=level)
        elif prev_fault is not None and prev_fault != FaultSource.HEALTHY:
            self.log_tui_event(f"[Health:OK] Koneksi pulih ({report.summary})", level="success")

    def _poll_health_if_connected(self) -> None:
        if self._last_state == VpnState.CONNECTED:
            self.poll_health()

    @work(thread=True, exclusive=True, group="poll_routes")
    def poll_routes(self) -> None:
        routes = self.service.read_routes()
        self.call_from_thread(self._render_routes_view, routes)

    @work(thread=True, exclusive=True, group="poll_health")
    def poll_health(self) -> None:
        report = self.service.diagnose(snapshot=self._last_snapshot)
        self.call_from_thread(self._apply_diagnostic_report, report)

    @work(thread=True, exclusive=True, group="refresh_ip")
    def _refresh_public_ip_worker(self) -> None:
        ip = self.service.runner.fetch_public_ip()
        self._cached_public_ip = ip

        def apply_ip() -> None:
            if self._last_snapshot is not None:
                from dataclasses import replace

                updated = replace(self._last_snapshot, public_ip=ip)
                self._last_snapshot = updated
                self._update_top_bar(updated, self._last_sudo_ok)
                self._render_tunnel_details(updated, self._last_sudo_ok)
            self.log_tui_event(
                f"Public IP: {ip or 'gagal dicek'}",
                "info" if ip else "warning",
            )

        self.call_from_thread(apply_ip)

    def _finish_action(
        self,
        result: ActionResult,
        snapshot: VpnSnapshot | None,
        sudo_ok: bool,
    ) -> None:
        if result.ok:
            self._last_error = None
            self.log_tui_event(result.message, level="success")
        else:
            self._last_error = result.message
            self.log_tui_event(result.message, level="error")
            if result.detail:
                for line in result.detail.splitlines()[-5:]:
                    self.log_tui_event(line, level="warning")

        if snapshot is not None:
            if snapshot.public_ip is not None:
                self._cached_public_ip = snapshot.public_ip
            self._apply_snapshot(snapshot, sudo_ok, trigger_ip_refresh=False)
            for status_line in format_status_lines(snapshot, self.service.config.interface):
                self.log_tui_event(status_line, level="info")
        else:
            self.poll_status(force_ip=result.ok)
        self.poll_logs()
        self.poll_routes()
        self.poll_traffic()

    @work(thread=True, exclusive=True, group="vpn_action")
    def _run_vpn_action(self, action: str) -> None:
        def on_progress(msg: str) -> None:
            self.call_from_thread(self.log_tui_event, msg, "info")
            self.call_from_thread(self.poll_logs)

        if action == "up":
            self._seen_log_lines = []
            self.call_from_thread(self._apply_state_badge, VpnState.CONNECTING)
            result = self.service.up(on_progress=on_progress)
        elif action == "down":
            self.call_from_thread(self._apply_state_badge, VpnState.DISCONNECTING)
            self.call_from_thread(self.log_tui_event, "Memutuskan koneksi VPN...", "info")
            result = self.service.down()
        else:
            self._seen_log_lines = []
            self.call_from_thread(self._apply_state_badge, VpnState.CONNECTING)
            self.call_from_thread(self.log_tui_event, "Me-restart koneksi VPN...", "info")
            result = self.service.restart(on_progress=on_progress)

        sudo_ok = self.service.runner.has_sudo()
        snapshot = self.service.status(check_public_ip=True) if result.ok else None
        self.call_from_thread(self._finish_action, result, snapshot, sudo_ok)

    def action_vpn_up(self) -> None:
        self._run_vpn_action("up")

    def action_vpn_down(self) -> None:
        self._run_vpn_action("down")

    def action_vpn_restart(self) -> None:
        self._run_vpn_action("restart")

    def action_refresh_ip(self) -> None:
        self._refresh_public_ip_worker()

    def action_run_diagnose(self) -> None:
        self.log_tui_event("Menjalankan diagnostik koneksi (LAN/ISP/VPN)...", level="info")
        self.poll_health()

    def action_clear_logs(self) -> None:
        log_view = self.query_one("#log-view", RichLog)
        log_view.clear()
        self.log_tui_event("Tampilan log dibersihkan.")

    def action_toggle_follow(self) -> None:
        self.auto_follow = not self.auto_follow
        log_view = self.query_one("#log-view", RichLog)
        log_view.auto_scroll = self.auto_follow
        state_text = "ON" if self.auto_follow else "OFF"
        self._update_main_pane_chrome()
        self.log_tui_event(f"Auto-follow log: {state_text}")

    def action_focus_profiles(self) -> None:
        if self._zoomed:
            self.action_toggle_zoom()
        self.query_one("#profile-list", ProfileOptionList).focus()

    def action_focus_pane(self, pane_index: int) -> None:
        idx = pane_index - 1
        if not (0 <= idx < len(PANE_REGISTRY)):
            return
        if self._zoomed and pane_index != 4:
            self.action_toggle_zoom()
        pane_id, target_id = PANE_REGISTRY[idx]
        if pane_id == "#pane-main":
            tabs = self.query_one("#main-tabs", TabbedContent)
            active = tabs.active or "tab-logs"
            target_id = {
                "tab-logs": "#log-view",
                "tab-config": "#config-scroll",
                "tab-routes": "#routes-scroll",
                "tab-health": "#health-scroll",
            }.get(active, "#log-view")
        self.query_one(target_id).focus()

    def action_toggle_zoom(self) -> None:
        workspace = self.query_one("#workspace")
        self._zoomed = not self._zoomed
        workspace.set_class(self._zoomed, "zoomed")
        self._update_main_pane_chrome()

    def _cycle_tab(self, delta: int) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        current = tabs.active or TAB_IDS[0]
        idx = TAB_IDS.index(current) if current in TAB_IDS else 0
        tabs.active = TAB_IDS[(idx + delta) % len(TAB_IDS)]

    def action_next_tab(self) -> None:
        self._cycle_tab(1)

    def action_prev_tab(self) -> None:
        self._cycle_tab(-1)

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        self._update_main_pane_chrome()
        if event.pane.id == "tab-routes":
            self.poll_routes()
        elif event.pane.id == "tab-config":
            self._render_config_view(self.service.config.config_path)
        elif event.pane.id == "tab-health" and self._last_report is None and self._poll_enabled:
            self.poll_health()

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if event.option_list.id != "profile-list":
            return
        if event.option_id is not None and event.option_id.isdigit():
            idx = int(event.option_id)
            if 0 <= idx < len(self._profiles):
                self._render_config_view(self._profiles[idx].path)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_list.id != "profile-list":
            return
        if event.option_id is not None and event.option_id.isdigit():
            idx = int(event.option_id)
            if 0 <= idx < len(self._profiles):
                profile = self._profiles[idx]
                self.service.switch_profile(profile)
                self._load_profiles()
                self._render_config_view(profile.path)
                self._update_main_pane_chrome()
                self.log_tui_event(
                    f"Profile diganti ke {profile.name} ({profile.endpoint}).",
                    level="success",
                )
                self.poll_status(force_ip=False)
