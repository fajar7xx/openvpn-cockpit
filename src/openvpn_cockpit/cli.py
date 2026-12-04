"""Command-line interface entrypoint for OpenVPN Cockpit."""

from __future__ import annotations

import argparse
import json
import logging
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from openvpn_cockpit.applog import install_excepthook, setup_logging
from openvpn_cockpit.models import (
    DEFAULT_PROFILE_NAME,
    PROFILES_DIR_NAME,
    FaultSource,
    VpnConfig,
    VpnState,
)
from openvpn_cockpit.runner import CommandRunner, SubprocessRunner
from openvpn_cockpit.service import VpnService, discover_profiles, format_status_lines, format_uptime
from openvpn_cockpit.tui import VpnTuiApp, compute_new_log_lines


def _has_ovpn_profiles(directory: Path) -> bool:
    profiles_dir = directory / PROFILES_DIR_NAME
    if profiles_dir.is_dir() and any(p.is_file() for p in profiles_dir.glob("*.ovpn")):
        return True
    return (directory / DEFAULT_PROFILE_NAME).is_file() or any(
        p.is_file() for p in directory.glob("*.ovpn")
    )


def _default_base_dir() -> Path:
    user_config_dir = Path.home() / ".config" / "openvpn-cockpit"
    if _has_ovpn_profiles(user_config_dir):
        return user_config_dir
    project_root = Path(__file__).resolve().parents[2]
    if _has_ovpn_profiles(project_root):
        return project_root
    return Path.cwd()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openvpn-cockpit",
        description="Interactive CLI and TUI cockpit for OpenVPN.",
    )
    parser.add_argument(
        "--dir",
        dest="base_dir",
        type=Path,
        default=None,
        help="Directory containing .ovpn profiles and .vpnpass",
    )
    parser.add_argument(
        "--config",
        dest="config_path",
        type=Path,
        default=None,
        help="Path to a specific .ovpn profile",
    )

    subparsers = parser.add_subparsers(dest="command")

    tui_parser = subparsers.add_parser("tui", help="Launch interactive TUI dashboard")
    tui_parser.add_argument(
        "--no-sudo-check",
        action="store_true",
        help="Skip interactive 'sudo -v' pre-check before launching TUI",
    )

    up_parser = subparsers.add_parser("up", help="Connect VPN in background")
    up_parser.add_argument(
        "--no-follow",
        action="store_true",
        help="Do not follow OpenVPN logs after connecting",
    )
    subparsers.add_parser("down", help="Disconnect VPN")
    restart_parser = subparsers.add_parser("restart", help="Restart VPN connection")
    restart_parser.add_argument(
        "--no-follow",
        action="store_true",
        help="Do not follow OpenVPN logs after restarting",
    )

    status_parser = subparsers.add_parser("status", help="Show VPN status")
    status_parser.add_argument("--json", action="store_true", help="Output status as JSON")
    status_parser.add_argument("--no-ip", action="store_true", help="Skip public IP lookup")

    log_parser = subparsers.add_parser("log", help="View OpenVPN logs")
    log_parser.add_argument("-n", "--lines", type=int, default=50, help="Number of log lines to show")
    log_parser.add_argument("-f", "--follow", action="store_true", help="Follow log output")

    subparsers.add_parser("profiles", help="List available .ovpn profiles")

    diagnose_parser = subparsers.add_parser(
        "diagnose",
        help="Diagnose connectivity and isolate VPN/LAN/ISP faults",
    )
    diagnose_parser.add_argument("--json", action="store_true", help="Output diagnostic report as JSON")
    return parser


def _ensure_sudo_interactive(runner: CommandRunner, console: Console) -> bool:
    if runner.has_sudo():
        return True
    if not sys.stdin.isatty():
        return False
    console.print("[yellow]Memerlukan autentikasi sudo untuk mengontrol OpenVPN...[/]")
    try:
        res = subprocess.run(["sudo", "-v"], check=False)
        return res.returncode == 0
    except OSError:
        return False


def _state_style(state: VpnState) -> str:
    return {
        VpnState.CONNECTED: "bold green",
        VpnState.CONNECTING: "bold yellow",
        VpnState.DISCONNECTING: "bold yellow",
        VpnState.DISCONNECTED: "bold red",
        VpnState.ERROR: "bold red",
    }.get(state, "white")


def _verdict_style(verdict: FaultSource) -> str:
    return {
        FaultSource.HEALTHY: "bold green",
        FaultSource.UNKNOWN: "bold yellow",
        FaultSource.VPN: "bold red",
        FaultSource.LAN: "bold red",
        FaultSource.ISP: "bold red",
    }.get(verdict, "white")


def _cmd_status(service: VpnService, console: Console, *, as_json: bool, no_ip: bool) -> int:
    snapshot = service.status(check_public_ip=not no_ip)
    if as_json:
        payload = {
            "state": snapshot.state.value,
            "profile": snapshot.profile_name,
            "endpoint": snapshot.remote,
            "pid": snapshot.pid,
            "interface": service.config.interface,
            "interface_ip": snapshot.interface_ip,
            "public_ip": snapshot.public_ip,
            "uptime_s": snapshot.uptime_s,
            "uptime": format_uptime(snapshot.uptime_s),
            "checked_at": snapshot.checked_at.isoformat(),
        }
        print(json.dumps(payload, indent=2))
        return 0

    table = Table(title="OpenVPN Cockpit Status", show_header=False)
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")

    style = _state_style(snapshot.state)
    table.add_row("State", f"[{style}]{snapshot.state.value}[/{style}]")
    table.add_row("Profile", escape(snapshot.profile_name))
    table.add_row("Endpoint", escape(snapshot.remote or "unknown"))
    table.add_row("PID", str(snapshot.pid) if snapshot.pid is not None else "-")
    table.add_row(escape(service.config.interface), escape(snapshot.interface_ip or "-"))
    table.add_row("Public IP", escape(snapshot.public_ip) if snapshot.public_ip else ("(skipped)" if no_ip else "unavailable"))
    table.add_row("Uptime", format_uptime(snapshot.uptime_s))
    console.print(table)
    return 0


def _cmd_profiles(service: VpnService, console: Console) -> int:
    profiles = discover_profiles(service.config.base_dir)
    if not profiles:
        console.print(f"[yellow]Tidak ada file .ovpn di {service.config.base_dir}[/]")
        return 0

    table = Table(title=f"OpenVPN Profiles ({service.config.base_dir})")
    table.add_column("Profile", style="bold")
    table.add_column("Endpoint")
    table.add_column("Proto")
    table.add_column("Dev")
    table.add_column("Active")

    active_resolved = service.config.config_path.resolve()
    for profile in profiles:
        is_active = profile.path.resolve() == active_resolved
        table.add_row(
            escape(profile.name),
            escape(profile.endpoint),
            escape(profile.proto or "-"),
            escape(profile.dev or "-"),
            "[green]*[/]" if is_active else "",
        )
    console.print(table)
    return 0


def _cmd_diagnose(service: VpnService, console: Console, *, as_json: bool) -> int:
    report = service.diagnose()
    if as_json:
        payload = {
            "verdict": report.verdict.value,
            "disrupted": report.disrupted,
            "vpn_connected": report.vpn_connected,
            "summary": report.summary,
            "recommendation": report.recommendation,
            "lan_interface": report.lan_interface,
            "lan_gateway": report.lan_gateway,
            "checked_at": report.checked_at.isoformat(),
            "probes": [
                {
                    "layer": probe.layer.value,
                    "target": probe.target,
                    "ok": probe.ok,
                    "latency_ms": probe.latency_ms,
                    "detail": probe.detail,
                    "inconclusive": probe.inconclusive,
                    "skipped": probe.skipped,
                }
                for probe in report.probes
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0 if not report.disrupted else 1

    style = _verdict_style(report.verdict)
    vpn_label = "CONNECTED" if report.vpn_connected else "DISCONNECTED"
    lan_label = f"{report.lan_interface or '-'} (gw {report.lan_gateway or '-'})"
    console.print(f"Verdict: [{style}]{report.verdict.value}[/{style}]  |  VPN: {vpn_label}  |  LAN: {escape(lan_label)}")
    console.print(escape(report.summary))

    table = Table(title="Network Diagnostics")
    table.add_column("Layer", style="bold cyan")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Latency", justify="right")
    table.add_column("Detail")

    for probe in report.probes:
        if probe.ok:
            status_str = "[bold green]OK[/]"
        elif probe.skipped:
            status_str = "[bold yellow]SKIPPED[/]"
        elif probe.inconclusive:
            status_str = "[bold yellow]INCONCLUSIVE[/]"
        else:
            status_str = "[bold red]FAIL[/]"
        latency_str = f"{probe.latency_ms:.1f} ms" if probe.latency_ms is not None else "-"
        table.add_row(
            probe.layer.value,
            escape(probe.target),
            status_str,
            latency_str,
            escape(probe.detail),
        )

    console.print(table)
    console.print(f"[bold]Rekomendasi:[/] {escape(report.recommendation)}")
    return 0 if not report.disrupted else 1


def _cmd_log(service: VpnService, console: Console, *, lines: int, follow: bool) -> int:
    initial_lines, err = service.read_logs(lines=lines)
    if err:
        console.print(f"[red]{err}[/]")
        return 1

    for line in initial_lines:
        print(line)

    if not follow:
        return 0

    seen = list(initial_lines)
    try:
        while True:
            time.sleep(1.0)
            current, poll_err = service.read_logs(lines=max(lines, 100))
            if poll_err:
                console.print(f"[red]{poll_err}[/]")
                return 1
            new_lines = compute_new_log_lines(seen, current)
            for line in new_lines:
                print(line, flush=True)
            if current:
                seen = list(current)
    except KeyboardInterrupt:
        return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: CommandRunner | None = None,
    console: Console | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    out = console if console is not None else Console()

    base_dir = args.base_dir.expanduser().resolve() if args.base_dir is not None else _default_base_dir()
    config_path = args.config_path.expanduser().resolve() if args.config_path is not None else None
    if setup_logging(base_dir) is not None:
        install_excepthook()
    config = VpnConfig(base_dir=base_dir, config_path=config_path)
    active_runner = runner if runner is not None else SubprocessRunner()
    service = VpnService(config=config, runner=active_runner)

    command = args.command or "tui"

    if command == "tui":
        no_sudo_check = getattr(args, "no_sudo_check", False)
        if not no_sudo_check and not active_runner.has_sudo():
            if not _ensure_sudo_interactive(active_runner, out):
                out.print(
                    "[yellow]Sudo belum aktif. TUI tetap dibuka dalam mode monitor.[/]"
                )
        app = VpnTuiApp(service)
        app.run()
        crash = getattr(app, "_exception", None)
        if crash is not None:
            logging.getLogger("openvpn_cockpit").critical("TUI crashed", exc_info=crash)
            return 1
        return 0

    if command in ("up", "down", "restart"):
        _ensure_sudo_interactive(active_runner, out)
        if command == "up":
            res = service.up(on_progress=lambda msg: out.print(f"[cyan]{msg}[/]"))
        elif command == "down":
            res = service.down()
        else:
            res = service.restart(on_progress=lambda msg: out.print(f"[cyan]{msg}[/]"))

        if res.ok:
            out.print(f"[bold green]{escape(res.message)}[/]")
            snapshot = service.status(check_public_ip=True)
            for status_line in format_status_lines(snapshot, service.config.interface):
                out.print(escape(status_line))
            if command in ("up", "restart") and not getattr(args, "no_follow", False):
                out.print("[cyan]Mengikuti log OpenVPN (Ctrl+C untuk keluar)...[/]")
                return _cmd_log(service, out, lines=50, follow=True)
            return 0
        out.print(f"[bold red]{escape(res.message)}[/]")
        if res.detail:
            out.print(escape(res.detail))
        return 1

    if command == "status":
        return _cmd_status(service, out, as_json=args.json, no_ip=args.no_ip)

    if command == "log":
        return _cmd_log(service, out, lines=args.lines, follow=args.follow)

    if command == "profiles":
        return _cmd_profiles(service, out)

    if command == "diagnose":
        return _cmd_diagnose(service, out, as_json=args.json)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
