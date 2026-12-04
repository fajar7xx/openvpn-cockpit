"""Core OpenVPN lifecycle and monitoring service."""

from __future__ import annotations

import logging
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from openvpn_cockpit.diagnostics import NetworkDiagnostics
from openvpn_cockpit.models import (
    DEFAULT_PROFILE_NAME,
    PROFILES_DIR_NAME,
    ActionResult,
    DiagnosticReport,
    TrafficSample,
    VpnConfig,
    VpnProfile,
    VpnSnapshot,
    VpnState,
)
from openvpn_cockpit.runner import CommandRunner, SubprocessRunner

_log = logging.getLogger("openvpn_cockpit")

_IPV4_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_XML_OPEN_RE = re.compile(r"^<([a-zA-Z0-9_-]+)>$")
_DEFAULT_PROFILE_NAME = DEFAULT_PROFILE_NAME
_SUDO_REQUIRED_MSG = (
    "Akses sudo diperlukan. Jalankan dengan sudo atau autentikasi 'sudo -v' terlebih dahulu."
)


def parse_ovpn_metadata(path: Path) -> VpnProfile:
    """Extract only non-secret connection metadata from an .ovpn file."""
    remote: str | None = None
    port: int | None = None
    proto: str | None = None
    dev: str | None = None

    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            in_block: str | None = None
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue

                if in_block is not None:
                    if line == f"</{in_block}>" or line.startswith("</"):
                        in_block = None
                    continue

                open_match = _XML_OPEN_RE.match(line)
                if open_match:
                    in_block = open_match.group(1)
                    continue

                if line.startswith("#") or line.startswith(";"):
                    continue

                parts = line.split()
                directive = parts[0].lower()

                if directive == "remote" and len(parts) >= 2 and remote is None:
                    remote = parts[1]
                    if len(parts) >= 3 and port is None:
                        try:
                            port = int(parts[2])
                        except ValueError:
                            pass
                    if len(parts) >= 4 and proto is None:
                        proto = parts[3]
                elif directive == "port" and len(parts) >= 2 and port is None:
                    try:
                        port = int(parts[1])
                    except ValueError:
                        pass
                elif directive == "proto" and len(parts) >= 2 and proto is None:
                    proto = parts[1]
                elif directive == "dev" and len(parts) >= 2 and dev is None:
                    dev = parts[1]
    except OSError:
        pass

    return VpnProfile(
        name=path.name,
        path=path,
        remote=remote,
        port=port,
        proto=proto,
        dev=dev,
    )


def discover_profiles(base_dir: Path) -> list[VpnProfile]:
    """Discover all .ovpn profiles in profiles/ and base_dir, default profile first."""
    base = Path(base_dir)
    profiles_dir = base / PROFILES_DIR_NAME

    found: dict[Path, tuple[bool, Path]] = {}
    if profiles_dir.is_dir():
        for path in profiles_dir.glob("*.ovpn"):
            if path.is_file():
                found.setdefault(path.resolve(), (True, path))
    if base.is_dir():
        for path in base.glob("*.ovpn"):
            if path.is_file():
                found.setdefault(path.resolve(), (False, path))

    ordered = sorted(
        found.values(),
        key=lambda item: (
            0 if item[1].name == DEFAULT_PROFILE_NAME else 1,
            0 if item[0] else 1,
            item[1].name.lower(),
        ),
    )
    return [parse_ovpn_metadata(path) for _, path in ordered]


def read_safe_ovpn_lines(path: Path) -> list[str]:
    """Extract non-secret configuration directives from an .ovpn file."""
    safe_lines: list[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            in_block: str | None = None
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue

                if in_block is not None:
                    if line == f"</{in_block}>" or line.startswith("</"):
                        in_block = None
                    continue

                open_match = _XML_OPEN_RE.match(line)
                if open_match:
                    in_block = open_match.group(1)
                    continue

                if line.startswith("<") and ">" in line:
                    if "</" not in line:
                        tag = line[1 : line.index(">")].strip()
                        if tag and not tag.startswith("/"):
                            in_block = tag
                    continue

                if line.startswith("#") or line.startswith(";"):
                    continue

                safe_lines.append(line)
    except OSError:
        return []
    return safe_lines


def format_bytes(num_bytes: float) -> str:
    """Format a byte count into a compact human-readable string."""
    value = max(0.0, float(num_bytes))
    units = ("B", "KB", "MB", "GB", "TB")
    unit_idx = 0
    while value >= 1024.0 and unit_idx < len(units) - 1:
        value /= 1024.0
        unit_idx += 1

    unit = units[unit_idx]
    if unit == "B":
        return f"{int(round(value))} B"
    if value < 10.0:
        return f"{value:.2f} {unit}"
    if value < 100.0:
        return f"{value:.1f} {unit}"
    return f"{value:.0f} {unit}"


def format_rate(bps: float) -> str:
    """Format a throughput value in bytes/sec into a compact human-readable string."""
    return f"{format_bytes(bps)}/s"


def read_interface_bytes(
    interface: str,
    sys_net_dir: Path = Path("/sys/class/net"),
) -> tuple[int, int] | None:
    """Read cumulative RX and TX byte counters for a network interface without sudo."""
    stats_dir = Path(sys_net_dir) / interface / "statistics"
    try:
        rx = int((stats_dir / "rx_bytes").read_text(encoding="utf-8").strip())
        tx = int((stats_dir / "tx_bytes").read_text(encoding="utf-8").strip())
        return (rx, tx)
    except (OSError, ValueError):
        return None


def compute_traffic_sample(
    previous: tuple[int, int] | None,
    current: tuple[int, int] | None,
    elapsed_s: float,
) -> TrafficSample:
    """Compute a non-negative TrafficSample from consecutive byte counter readings."""
    if current is None:
        return TrafficSample(available=False)

    rx_bytes, tx_bytes = current
    if previous is not None and elapsed_s > 0:
        rx_rate = max(0, rx_bytes - previous[0]) / elapsed_s
        tx_rate = max(0, tx_bytes - previous[1]) / elapsed_s
    else:
        rx_rate = 0.0
        tx_rate = 0.0

    return TrafficSample(
        rx_bytes=rx_bytes,
        tx_bytes=tx_bytes,
        rx_rate_bps=rx_rate,
        tx_rate_bps=tx_rate,
        available=True,
    )


def format_uptime(seconds: int | None) -> str:
    """Format elapsed seconds into HH:MM:SS or Dd HH:MM:SS."""
    if seconds is None or seconds < 0:
        return "-"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def format_status_lines(snapshot: VpnSnapshot, interface: str = "tun0") -> list[str]:
    """Format connection status lines for CLI and TUI logs."""
    if snapshot.pid is not None:
        proc_line = f"Proses openvpn: jalan (pid {snapshot.pid})"
    else:
        proc_line = "Proses openvpn: tidak jalan"

    if snapshot.interface_raw:
        iface_line = snapshot.interface_raw
    elif snapshot.interface_ip:
        iface_line = f"{interface} {snapshot.interface_ip}"
    else:
        iface_line = f"{interface}: tidak ada"

    ip_line = f"IP publik: {snapshot.public_ip or 'gagal cek'}"
    return [proc_line, iface_line, ip_line]


class VpnService:
    """Controller for starting, stopping, and monitoring the OpenVPN daemon."""

    def __init__(
        self,
        config: VpnConfig,
        runner: CommandRunner | None = None,
        poll_interval_s: float = 1.0,
    ) -> None:
        self.config = config
        self.runner: CommandRunner = runner if runner is not None else SubprocessRunner()
        self.poll_interval_s = poll_interval_s

    def active_profile(self) -> VpnProfile:
        return parse_ovpn_metadata(self.config.config_path)

    def switch_profile(self, profile: VpnProfile) -> VpnConfig:
        _log.info("profile switched to %s", profile.name)
        self.config = replace(self.config, config_path=profile.path)
        return self.config

    def find_pid(self) -> int | None:
        patterns = (
            f"openvpn --config {re.escape(str(self.config.config_path))}",
            "openvpn --daemon openvpn-cockpit",
        )
        for pattern in patterns:
            res = self.runner.run(["pgrep", "-f", pattern], sudo=False, timeout=5.0)
            if res.returncode == 0 and res.stdout.strip():
                for line in res.stdout.splitlines():
                    token = line.strip()
                    if token.isdigit():
                        return int(token)
        return None

    def get_interface_info(self) -> tuple[str | None, str | None]:
        res = self.runner.run(
            ["ip", "-br", "addr", "show", self.config.interface],
            sudo=False,
            timeout=5.0,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return (None, None)
        raw_line = res.stdout.strip().splitlines()[0].strip()
        match = _IPV4_CIDR_RE.search(raw_line)
        if match:
            return (match.group(0), raw_line)
        fallback = _IPV4_RE.search(raw_line)
        return (fallback.group(0) if fallback else None, raw_line)

    def get_interface_ip(self) -> str | None:
        iface_ip, _ = self.get_interface_info()
        return iface_ip

    def get_uptime_s(self, pid: int) -> int | None:
        res = self.runner.run(
            ["ps", "-p", str(pid), "-o", "etimes="],
            sudo=False,
            timeout=5.0,
        )
        if res.returncode != 0:
            return None
        raw = res.stdout.strip()
        if raw.isdigit():
            return int(raw)
        return None

    def status(
        self,
        check_public_ip: bool = False,
        cached_public_ip: str | None = None,
    ) -> VpnSnapshot:
        pid = self.find_pid()
        iface_ip, iface_raw = self.get_interface_info()
        uptime_s = self.get_uptime_s(pid) if pid is not None else None

        if pid is not None and iface_ip is not None:
            state = VpnState.CONNECTED
        elif pid is not None:
            state = VpnState.CONNECTING
        else:
            state = VpnState.DISCONNECTED

        public_ip = self.runner.fetch_public_ip() if check_public_ip else cached_public_ip
        profile = self.active_profile()

        return VpnSnapshot(
            state=state,
            pid=pid,
            interface_ip=iface_ip,
            interface_raw=iface_raw,
            public_ip=public_ip,
            uptime_s=uptime_s,
            profile_name=profile.name,
            remote=profile.endpoint,
            last_error=None,
            checked_at=datetime.now(timezone.utc),
        )

    def _log_contains(self, needle: str) -> bool:
        lines, _ = self.read_logs(lines=200)
        return any(needle in line for line in lines)

    def _log_tail_text(self, lines: int = 20) -> str:
        log_lines, err = self.read_logs(lines=lines)
        if log_lines:
            return "\n".join(log_lines)
        return err or ""

    def _record(self, action: str, result: ActionResult) -> ActionResult:
        level = logging.INFO if result.ok else logging.ERROR
        _log.log(level, "%s ok=%s msg=%s", action, result.ok, result.message)
        if result.detail:
            _log.log(level, "%s detail:\n%s", action, result.detail)
        return result

    def up(self, on_progress: Callable[[str], None] | None = None) -> ActionResult:
        _log.info("up requested profile=%s", self.config.config_path.name)
        return self._record("up", self._up(on_progress))

    def _up(self, on_progress: Callable[[str], None] | None) -> ActionResult:
        if self.config.config_path.is_symlink():
            return ActionResult(False, f"Config tidak boleh berupa symlink: {self.config.config_path}")
        if not self.config.config_path.is_file():
            return ActionResult(False, f"Config tidak ditemukan: {self.config.config_path}")

        if self.config.pass_file.is_symlink():
            return ActionResult(False, f"Passphrase key tidak boleh berupa symlink: {self.config.pass_file}")
        try:
            pass_stat = self.config.pass_file.stat()
            if not self.config.pass_file.is_file() or pass_stat.st_size <= 0:
                return ActionResult(
                    False,
                    f"Passphrase key tidak ditemukan atau kosong: {self.config.pass_file}",
                )
        except OSError:
            return ActionResult(
                False,
                f"Passphrase key tidak ditemukan atau kosong: {self.config.pass_file}",
            )

        if self.config.log_file.is_symlink():
            return ActionResult(False, f"File log tidak boleh berupa symlink: {self.config.log_file}")

        if self.find_pid() is not None:
            return ActionResult(True, "VPN sudah berjalan.")

        if not self.runner.has_sudo():
            return ActionResult(False, _SUDO_REQUIRED_MSG)

        try:
            self.config.log_file.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return ActionResult(False, f"Tidak dapat membuat folder log: {self.config.log_file.parent}", detail=str(exc))

        profile = self.active_profile()
        if on_progress is not None:
            on_progress(f"Menyambung ke {profile.endpoint} ({profile.name})...")

        start_res = self.runner.run(
            [
                "openvpn",
                "--config",
                str(self.config.config_path),
                "--script-security",
                "0",
                "--askpass",
                str(self.config.pass_file),
                "--daemon",
                "openvpn-cockpit",
                "--writepid",
                str(self.config.pid_file),
                "--log-append",
                str(self.config.log_file),
            ],
            sudo=True,
            timeout=15.0,
        )
        if start_res.returncode != 0:
            return ActionResult(
                False,
                "Gagal menjalankan OpenVPN.",
                detail=(start_res.stderr or start_res.stdout).strip(),
            )

        max_attempts = max(1, self.config.connect_timeout_s)
        for attempt in range(max_attempts):
            iface_ip = self.get_interface_ip()
            if iface_ip is not None and self._log_contains("Initialization Sequence Completed"):
                return ActionResult(True, f"VPN tersambung ({iface_ip}).")

            if self.find_pid() is None:
                return ActionResult(
                    False,
                    "Proses OpenVPN berhenti sebelum tersambung.",
                    detail=self._log_tail_text(20),
                )

            if on_progress is not None and attempt > 0 and attempt % 5 == 0:
                on_progress(f"Menunggu koneksi VPN ({attempt}/{max_attempts}s)...")

            if self.poll_interval_s > 0:
                time.sleep(self.poll_interval_s)

        return ActionResult(
            False,
            f"Timeout setelah {self.config.connect_timeout_s} detik.",
            detail=self._log_tail_text(20),
        )

    def _pid_file_exists(self) -> bool:
        try:
            return self.config.pid_file.exists()
        except OSError:
            return False

    @staticmethod
    def _is_openvpn_or_unverified_pid(pid: int, proc_dir: Path = Path("/proc")) -> bool:
        comm_path = proc_dir / str(pid) / "comm"
        try:
            return comm_path.read_text(encoding="utf-8").strip() == "openvpn"
        except OSError:
            return True

    def down(self) -> ActionResult:
        _log.info("down requested")
        return self._record("down", self._down())

    def _down(self) -> ActionResult:
        running_pid = self.find_pid()
        has_pid_file = self._pid_file_exists()

        if running_pid is None and not has_pid_file:
            return ActionResult(True, "VPN sudah nonaktif.")

        if not self.runner.has_sudo():
            return ActionResult(False, _SUDO_REQUIRED_MSG)

        if has_pid_file:
            pid_text = ""
            try:
                pid_text = self.config.pid_file.read_text(encoding="utf-8").strip()
            except OSError:
                cat_res = self.runner.run(["cat", str(self.config.pid_file)], sudo=True, timeout=5.0)
                if cat_res.returncode == 0:
                    pid_text = cat_res.stdout.strip()

            if pid_text.isdigit() and self._is_openvpn_or_unverified_pid(int(pid_text)):
                self.runner.run(["kill", pid_text], sudo=True, timeout=5.0)
            self.runner.run(["rm", "-f", str(self.config.pid_file)], sudo=True, timeout=5.0)

        self.runner.run(
            ["pkill", "-f", f"openvpn --config {re.escape(str(self.config.config_path))}"],
            sudo=True,
            timeout=5.0,
        )
        self.runner.run(
            ["pkill", "-f", "openvpn --daemon openvpn-cockpit"],
            sudo=True,
            timeout=5.0,
        )
        return ActionResult(True, "VPN dimatikan.")

    def restart(self, on_progress: Callable[[str], None] | None = None) -> ActionResult:
        down_res = self.down()
        if not down_res.ok:
            return down_res
        return self.up(on_progress=on_progress)

    def read_traffic_bytes(
        self,
        sys_net_dir: Path = Path("/sys/class/net"),
    ) -> tuple[int, int] | None:
        return read_interface_bytes(self.config.interface, sys_net_dir=sys_net_dir)

    def read_routes(self) -> list[str]:
        res = self.runner.run(
            ["ip", "route", "show", "dev", self.config.interface],
            sudo=False,
            timeout=5.0,
        )
        if res.returncode != 0:
            return []
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]

    def diagnose(self, *, snapshot: VpnSnapshot | None = None) -> DiagnosticReport:
        snap = snapshot if snapshot is not None else self.status(check_public_ip=False)
        profile = self.active_profile()
        diagnostics = NetworkDiagnostics(self.runner, vpn_interface=self.config.interface)
        report = diagnostics.run(
            vpn_connected=snap.state == VpnState.CONNECTED,
            vpn_remote=profile.remote,
        )
        level = logging.WARNING if report.disrupted else logging.INFO
        _log.log(
            level,
            "diagnose verdict=%s disrupted=%s vpn_connected=%s summary=%s",
            report.verdict.value,
            report.disrupted,
            report.vpn_connected,
            report.summary,
        )
        return report

    def read_logs(self, lines: int = 100) -> tuple[list[str], str | None]:
        try:
            with self.config.log_file.open("r", encoding="utf-8", errors="replace") as handle:
                recent = deque(handle, maxlen=max(1, lines))
            return ([line.rstrip("\r\n") for line in recent], None)
        except FileNotFoundError:
            return ([], None)
        except PermissionError:
            res = self.runner.run(
                ["tail", "-n", str(max(1, lines)), str(self.config.log_file)],
                sudo=True,
                timeout=5.0,
            )
            if res.returncode == 0:
                return (res.stdout.splitlines(), None)
            return ([], res.stderr.strip() or "Tidak dapat membaca log VPN.")
        except OSError as exc:
            return ([], str(exc))
