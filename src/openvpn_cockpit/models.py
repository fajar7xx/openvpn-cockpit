"""Domain models for OpenVPN Cockpit state and configuration."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path

DEFAULT_PROFILE_NAME = "client.ovpn"
PROFILES_DIR_NAME = "profiles"


def resolve_default_config(base_dir: Path) -> Path:
    """Resolve the default .ovpn config path from profiles/ or base_dir."""
    base = Path(base_dir)
    profiles_dir = base / PROFILES_DIR_NAME

    preferred_in_profiles = profiles_dir / DEFAULT_PROFILE_NAME
    if preferred_in_profiles.is_file():
        return preferred_in_profiles

    preferred_in_root = base / DEFAULT_PROFILE_NAME
    if preferred_in_root.is_file():
        return preferred_in_root

    if profiles_dir.is_dir():
        profiles_ovpn = sorted(
            (p for p in profiles_dir.glob("*.ovpn") if p.is_file()),
            key=lambda p: p.name.lower(),
        )
        if profiles_ovpn:
            return profiles_ovpn[0]

    if base.is_dir():
        root_ovpn = sorted(
            (p for p in base.glob("*.ovpn") if p.is_file()),
            key=lambda p: p.name.lower(),
        )
        if root_ovpn:
            return root_ovpn[0]

    return preferred_in_profiles


class VpnState(Enum):
    DISCONNECTED = "DISCONNECTED"
    CONNECTING = "CONNECTING"
    CONNECTED = "CONNECTED"
    DISCONNECTING = "DISCONNECTING"
    ERROR = "ERROR"


@dataclass(frozen=True)
class VpnProfile:
    name: str
    path: Path
    remote: str | None = None
    port: int | None = None
    proto: str | None = None
    dev: str | None = None

    @property
    def endpoint(self) -> str:
        if self.remote and self.port is not None:
            return f"{self.remote}:{self.port}"
        return self.remote or "unknown"


@dataclass(frozen=True)
class VpnConfig:
    base_dir: Path
    config_path: Path = None  # type: ignore[assignment]
    pass_file: Path = None  # type: ignore[assignment]
    pid_file: Path = Path("/run/openvpn-cockpit.pid")
    log_file: Path = None  # type: ignore[assignment]
    interface: str = "tun0"
    connect_timeout_s: int = 45
    profiles_dir: Path = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        base = Path(self.base_dir)
        object.__setattr__(self, "base_dir", base)
        if self.profiles_dir is None:
            object.__setattr__(self, "profiles_dir", base / PROFILES_DIR_NAME)
        else:
            object.__setattr__(self, "profiles_dir", Path(self.profiles_dir))
        if self.config_path is None:
            object.__setattr__(self, "config_path", resolve_default_config(base))
        else:
            object.__setattr__(self, "config_path", Path(self.config_path))
        if self.pass_file is None:
            object.__setattr__(self, "pass_file", base / ".vpnpass")
        else:
            object.__setattr__(self, "pass_file", Path(self.pass_file))
        object.__setattr__(self, "pid_file", Path(self.pid_file))
        if self.log_file is None:
            object.__setattr__(self, "log_file", base / "logs" / "openvpn.log")
        else:
            object.__setattr__(self, "log_file", Path(self.log_file))


@dataclass(frozen=True)
class VpnSnapshot:
    state: VpnState
    pid: int | None
    interface_ip: str | None
    public_ip: str | None
    uptime_s: int | None
    profile_name: str
    remote: str | None
    last_error: str | None
    checked_at: datetime
    interface_raw: str | None = None


@dataclass(frozen=True)
class ActionResult:
    ok: bool
    message: str
    detail: str = ""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class TrafficSample:
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_rate_bps: float = 0.0
    tx_rate_bps: float = 0.0
    available: bool = False


class FaultSource(Enum):
    HEALTHY = "HEALTHY"
    VPN = "VPN"
    LAN = "LAN"
    ISP = "ISP"
    UNKNOWN = "UNKNOWN"


class ProbeLayer(Enum):
    LAN = "LAN"
    ISP = "ISP"
    VPN_TUNNEL = "VPN_TUNNEL"
    DNS = "DNS"


@dataclass(frozen=True)
class LanRoute:
    interface: str
    gateway: str | None
    metric: int = 0


@dataclass(frozen=True)
class ProbeResult:
    layer: ProbeLayer
    target: str
    ok: bool
    latency_ms: float | None = None
    detail: str = ""
    inconclusive: bool = False
    skipped: bool = False


@dataclass(frozen=True)
class DiagnosticReport:
    verdict: FaultSource
    vpn_connected: bool
    disrupted: bool
    summary: str
    recommendation: str
    lan_interface: str | None
    lan_gateway: str | None
    probes: tuple[ProbeResult, ...]
    checked_at: datetime
