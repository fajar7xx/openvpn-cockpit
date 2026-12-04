"""Network connectivity diagnostics and fault isolation (LAN vs ISP vs VPN)."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path

from openvpn_cockpit.models import DiagnosticReport, FaultSource, LanRoute, ProbeLayer, ProbeResult
from openvpn_cockpit.runner import CommandRunner

_PING_TIME_RE = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.IGNORECASE)
_PING_RTT_AVG_RE = re.compile(
    r"rtt\s+min/avg/max(?:/\w+)?\s*=\s*[0-9.]+/([0-9.]+)/",
    re.IGNORECASE,
)
_DNS_PROBE_HOST = "cloudflare.com"
_PUBLIC_PROBE_IPS = ("1.1.1.1", "8.8.8.8")
_HTTP_PROBE_URL = "http://1.1.1.1"


def _is_ipv4(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def parse_lan_route(
    route_output: str,
    vpn_interface: str = "tun0",
    vpn_remote: str | None = None,
) -> LanRoute | None:
    """Parse `ip -4 route show` output to find the underlying LAN interface and gateway."""
    default_candidates: list[LanRoute] = []
    remote_candidates: list[LanRoute] = []
    gateway_candidates: list[LanRoute] = []

    remote_targets = {vpn_remote, f"{vpn_remote}/32"} if _is_ipv4(vpn_remote) else set()

    for raw_line in route_output.splitlines():
        tokens = raw_line.strip().split()
        if not tokens:
            continue

        dest = tokens[0]
        gateway: str | None = None
        interface: str | None = None
        metric = 0

        idx = 1
        while idx < len(tokens) - 1:
            key = tokens[idx]
            val = tokens[idx + 1]
            if key == "via":
                gateway = val
                idx += 2
            elif key == "dev":
                interface = val
                idx += 2
            elif key == "metric":
                try:
                    metric = int(val)
                except ValueError:
                    metric = 0
                idx += 2
            else:
                idx += 1

        if not interface or interface in (vpn_interface, "lo"):
            continue

        candidate = LanRoute(interface=interface, gateway=gateway, metric=metric)
        if dest == "default":
            default_candidates.append(candidate)
        elif gateway is not None:
            if dest in remote_targets:
                remote_candidates.append(candidate)
            gateway_candidates.append(candidate)

    if default_candidates:
        return min(default_candidates, key=lambda r: r.metric)
    if remote_candidates:
        return min(remote_candidates, key=lambda r: r.metric)
    if gateway_candidates:
        return min(gateway_candidates, key=lambda r: r.metric)
    return None


def parse_ping_rtt_ms(stdout: str) -> float | None:
    """Extract ping round-trip latency in milliseconds from Linux ping output."""
    match = _PING_TIME_RE.search(stdout)
    if match:
        try:
            return float(match.group(1))
        except ValueError:
            return None

    avg_match = _PING_RTT_AVG_RE.search(stdout)
    if avg_match:
        try:
            return float(avg_match.group(1))
        except ValueError:
            return None
    return None


def is_strict_rp_filter(
    interface: str,
    proc_net_dir: Path = Path("/proc/sys/net/ipv4/conf"),
) -> bool:
    """Return True if Linux strict reverse-path filtering (rp_filter=1) applies to interface."""
    base = Path(proc_net_dir)

    def _read_value(path: Path) -> int:
        try:
            return int(path.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return 0

    all_val = _read_value(base / "all" / "rp_filter")
    iface_val = _read_value(base / interface / "rp_filter")
    return max(all_val, iface_val) == 1


def classify_fault(
    *,
    vpn_connected: bool,
    lan_probe: ProbeResult,
    isp_probe: ProbeResult | None,
    vpn_tunnel_probe: ProbeResult | None,
    dns_probe: ProbeResult | None,
) -> tuple[FaultSource, str, str]:
    """Deterministically classify connectivity fault source and produce summary/recommendation."""
    if not lan_probe.ok:
        if lan_probe.skipped:
            return (
                FaultSource.UNKNOWN,
                "Alat diagnostik jaringan tidak tersedia untuk memeriksa koneksi LAN.",
                "Pastikan utilitas jaringan (ip, ping) terpasang di sistem Anda.",
            )
        return (
            FaultSource.LAN,
            "Gangguan pada jaringan lokal (LAN): gateway/interface lokal tidak dapat dijangkau.",
            "Periksa koneksi Wi-Fi/kabel LAN dan router lokal Anda.",
        )

    if vpn_connected:
        if vpn_tunnel_probe is not None and vpn_tunnel_probe.ok:
            if dns_probe is not None and not dns_probe.ok and not dns_probe.skipped:
                return (
                    FaultSource.VPN,
                    "VPN terhubung tetapi resolusi DNS gagal. Koneksi terganggu karena konfigurasi DNS VPN.",
                    "Periksa konfigurasi DNS profil .ovpn atau restart VPN ('r').",
                )
            return (
                FaultSource.HEALTHY,
                "Koneksi normal melalui VPN.",
                "Tidak ada tindakan diperlukan.",
            )

        if isp_probe is not None and isp_probe.ok:
            return (
                FaultSource.VPN,
                "Koneksi terganggu saat VPN terhubung: penyebab VPN (LAN dan ISP normal, tetapi trafik melalui tunnel VPN gagal).",
                "Restart VPN ('r'), ganti profil .ovpn, atau matikan VPN sementara ('d').",
            )
        if isp_probe is None or isp_probe.inconclusive or isp_probe.skipped:
            return (
                FaultSource.UNKNOWN,
                "Tunnel VPN tidak merespons, tetapi uji bypass ISP tidak dapat dipastikan (terhalang rp_filter atau izin kernel).",
                "Matikan VPN sementara ('d') lalu jalankan diagnose lagi untuk memastikan ISP vs VPN.",
            )
        return (
            FaultSource.ISP,
            "Koneksi terganggu karena ISP: LAN normal, tetapi jalur internet utama (tanpa VPN) tidak dapat dijangkau.",
            "Periksa modem/ISP Anda atau coba ganti jaringan internet.",
        )

    if isp_probe is not None and not isp_probe.ok:
        if isp_probe.skipped or isp_probe.inconclusive:
            return (
                FaultSource.UNKNOWN,
                "VPN nonaktif; status koneksi ISP tidak dapat dipastikan.",
                "Pastikan utilitas jaringan (ping/curl) tersedia dan coba jalankan diagnose lagi.",
            )
        return (
            FaultSource.ISP,
            "VPN nonaktif; gangguan pada ISP (LAN normal, tetapi internet tidak dapat dijangkau).",
            "Periksa modem/ISP Anda atau coba ganti jaringan internet.",
        )

    if dns_probe is not None and not dns_probe.ok and not dns_probe.skipped:
        return (
            FaultSource.ISP,
            "VPN nonaktif; LAN dan koneksi IP internet normal, tetapi resolusi DNS gagal.",
            "Periksa DNS router/ISP atau ubah DNS ke 1.1.1.1 / 8.8.8.8.",
        )

    return (
        FaultSource.HEALTHY,
        "VPN nonaktif; koneksi LAN dan ISP normal.",
        "Tidak ada tindakan diperlukan.",
    )


class NetworkDiagnostics:
    """Executes layered LAN, ISP, VPN tunnel, and DNS probes via CommandRunner."""

    def __init__(
        self,
        runner: CommandRunner,
        vpn_interface: str = "tun0",
        proc_net_dir: Path = Path("/proc/sys/net/ipv4/conf"),
    ) -> None:
        self.runner = runner
        self.vpn_interface = vpn_interface
        self.proc_net_dir = Path(proc_net_dir)

    def _probe_lan(self, lan_route: LanRoute | None) -> ProbeResult:
        if lan_route is None:
            return ProbeResult(
                layer=ProbeLayer.LAN,
                target="gateway",
                ok=False,
                detail="Tidak ada rute/gateway LAN aktif",
            )

        link_res = self.runner.run(
            ["ip", "-br", "link", "show", lan_route.interface],
            sudo=False,
            timeout=5.0,
        )
        if link_res.returncode == 0 and link_res.stdout.strip():
            link_tokens = link_res.stdout.strip().splitlines()[0].split()
            if len(link_tokens) >= 2 and link_tokens[1].upper() == "DOWN":
                return ProbeResult(
                    layer=ProbeLayer.LAN,
                    target=lan_route.gateway or lan_route.interface,
                    ok=False,
                    detail=f"Interface LAN ({lan_route.interface}) dalam status DOWN",
                )

        if lan_route.gateway is None:
            return ProbeResult(
                layer=ProbeLayer.LAN,
                target=lan_route.interface,
                ok=True,
                detail="Link point-to-point aktif",
            )

        ping_res = self.runner.run(
            ["ping", "-4", "-c", "1", "-W", "2", lan_route.gateway],
            sudo=False,
            timeout=5.0,
        )
        if ping_res.returncode == 127:
            return ProbeResult(
                layer=ProbeLayer.LAN,
                target=lan_route.gateway,
                ok=False,
                detail=ping_res.stderr.strip() or "Perintah 'ping' tidak ditemukan",
                skipped=True,
            )
        if ping_res.returncode == 0:
            return ProbeResult(
                layer=ProbeLayer.LAN,
                target=lan_route.gateway,
                ok=True,
                latency_ms=parse_ping_rtt_ms(ping_res.stdout),
                detail=f"Gateway terjangkau via {lan_route.interface}",
            )
        return ProbeResult(
            layer=ProbeLayer.LAN,
            target=lan_route.gateway,
            ok=False,
            detail=(ping_res.stderr or ping_res.stdout).strip()
            or f"Gateway {lan_route.gateway} tidak merespons",
        )

    def _probe_vpn_tunnel(self) -> ProbeResult:
        last_err = ""
        for target in _PUBLIC_PROBE_IPS:
            res = self.runner.run(
                ["ping", "-4", "-c", "1", "-W", "2", "-I", self.vpn_interface, target],
                sudo=False,
                timeout=5.0,
            )
            if res.returncode == 0:
                return ProbeResult(
                    layer=ProbeLayer.VPN_TUNNEL,
                    target=target,
                    ok=True,
                    latency_ms=parse_ping_rtt_ms(res.stdout),
                    detail=f"ICMP via {self.vpn_interface}",
                )
            if res.returncode == 127:
                return ProbeResult(
                    layer=ProbeLayer.VPN_TUNNEL,
                    target=target,
                    ok=False,
                    detail=res.stderr.strip() or "Perintah 'ping' tidak ditemukan",
                    skipped=True,
                )
            last_err = (res.stderr or res.stdout).strip()

        http_res = self.runner.run(
            [
                "curl",
                "-4",
                "-s",
                "--interface",
                self.vpn_interface,
                "--max-time",
                "3",
                "-o",
                "/dev/null",
                _HTTP_PROBE_URL,
            ],
            sudo=False,
            timeout=5.0,
        )
        if http_res.returncode == 0:
            return ProbeResult(
                layer=ProbeLayer.VPN_TUNNEL,
                target=_HTTP_PROBE_URL,
                ok=True,
                detail=f"HTTP via {self.vpn_interface} (ICMP diblokir)",
            )
        return ProbeResult(
            layer=ProbeLayer.VPN_TUNNEL,
            target=_PUBLIC_PROBE_IPS[0],
            ok=False,
            detail=last_err or f"Tunnel {self.vpn_interface} tidak merespons",
        )

    def _probe_isp_underlay(
        self,
        lan_interface: str,
        *,
        vpn_remote: str | None = None,
    ) -> ProbeResult:
        last_err = ""
        perm_denied = False

        for target in _PUBLIC_PROBE_IPS:
            res = self.runner.run(
                ["ping", "-4", "-c", "1", "-W", "2", "-I", lan_interface, target],
                sudo=False,
                timeout=5.0,
            )
            if res.returncode == 0:
                return ProbeResult(
                    layer=ProbeLayer.ISP,
                    target=target,
                    ok=True,
                    latency_ms=parse_ping_rtt_ms(res.stdout),
                    detail=f"Underlay terjangkau via {lan_interface}",
                )
            if res.returncode == 127:
                return ProbeResult(
                    layer=ProbeLayer.ISP,
                    target=target,
                    ok=False,
                    detail=res.stderr.strip() or "Perintah 'ping' tidak ditemukan",
                    skipped=True,
                )
            stderr_lower = res.stderr.lower()
            if "operation not permitted" in stderr_lower or "permission denied" in stderr_lower:
                perm_denied = True
            last_err = (res.stderr or res.stdout).strip()

        if _is_ipv4(vpn_remote):
            assert vpn_remote is not None
            remote_res = self.runner.run(
                ["ping", "-4", "-c", "1", "-W", "2", vpn_remote],
                sudo=False,
                timeout=5.0,
            )
            if remote_res.returncode == 0:
                return ProbeResult(
                    layer=ProbeLayer.ISP,
                    target=vpn_remote,
                    ok=True,
                    latency_ms=parse_ping_rtt_ms(remote_res.stdout),
                    detail=f"VPN remote {vpn_remote} terjangkau via rute langsung",
                )

        if perm_denied or is_strict_rp_filter(lan_interface, self.proc_net_dir):
            detail = (
                "Uji bypass ISP diblokir oleh izin kernel (SO_BINDTODEVICE)"
                if perm_denied
                else f"Uji bypass ISP tidak pasti karena rp_filter=1 pada {lan_interface}"
            )
            return ProbeResult(
                layer=ProbeLayer.ISP,
                target=_PUBLIC_PROBE_IPS[0],
                ok=False,
                detail=detail,
                inconclusive=True,
            )

        return ProbeResult(
            layer=ProbeLayer.ISP,
            target=_PUBLIC_PROBE_IPS[0],
            ok=False,
            detail=last_err or f"Jalur ISP via {lan_interface} tidak merespons",
        )

    def _probe_isp_direct(self) -> ProbeResult:
        last_err = ""
        for target in _PUBLIC_PROBE_IPS:
            res = self.runner.run(
                ["ping", "-4", "-c", "1", "-W", "2", target],
                sudo=False,
                timeout=5.0,
            )
            if res.returncode == 0:
                return ProbeResult(
                    layer=ProbeLayer.ISP,
                    target=target,
                    ok=True,
                    latency_ms=parse_ping_rtt_ms(res.stdout),
                    detail="ICMP internet terjangkau",
                )
            if res.returncode == 127:
                return ProbeResult(
                    layer=ProbeLayer.ISP,
                    target=target,
                    ok=False,
                    detail=res.stderr.strip() or "Perintah 'ping' tidak ditemukan",
                    skipped=True,
                )
            last_err = (res.stderr or res.stdout).strip()

        http_res = self.runner.run(
            ["curl", "-4", "-s", "--max-time", "3", "-o", "/dev/null", _HTTP_PROBE_URL],
            sudo=False,
            timeout=5.0,
        )
        if http_res.returncode == 0:
            return ProbeResult(
                layer=ProbeLayer.ISP,
                target=_HTTP_PROBE_URL,
                ok=True,
                detail="HTTP internet terjangkau (ICMP diblokir)",
            )
        return ProbeResult(
            layer=ProbeLayer.ISP,
            target=_PUBLIC_PROBE_IPS[0],
            ok=False,
            detail=last_err or "Jalur internet ISP tidak merespons",
        )

    def _probe_dns(self) -> ProbeResult:
        res = self.runner.run(
            ["getent", "ahosts", _DNS_PROBE_HOST],
            sudo=False,
            timeout=3.0,
        )
        if res.returncode == 127:
            return ProbeResult(
                layer=ProbeLayer.DNS,
                target=_DNS_PROBE_HOST,
                ok=False,
                detail=res.stderr.strip() or "Perintah 'getent' tidak ditemukan",
                skipped=True,
            )
        if res.returncode == 0 and res.stdout.strip():
            return ProbeResult(
                layer=ProbeLayer.DNS,
                target=_DNS_PROBE_HOST,
                ok=True,
                detail="Resolusi DNS berhasil",
            )
        return ProbeResult(
            layer=ProbeLayer.DNS,
            target=_DNS_PROBE_HOST,
            ok=False,
            detail=(res.stderr or res.stdout).strip() or "Resolusi DNS gagal",
        )

    def run(
        self,
        *,
        vpn_connected: bool,
        vpn_remote: str | None = None,
    ) -> DiagnosticReport:
        now = datetime.now(timezone.utc)
        route_res = self.runner.run(["ip", "-4", "route", "show"], sudo=False, timeout=5.0)
        if route_res.returncode == 127:
            lan_probe = ProbeResult(
                layer=ProbeLayer.LAN,
                target="ip route",
                ok=False,
                detail=route_res.stderr.strip() or "Perintah 'ip' tidak ditemukan",
                skipped=True,
            )
            verdict, summary, recommendation = classify_fault(
                vpn_connected=vpn_connected,
                lan_probe=lan_probe,
                isp_probe=None,
                vpn_tunnel_probe=None,
                dns_probe=None,
            )
            return DiagnosticReport(
                verdict=verdict,
                vpn_connected=vpn_connected,
                disrupted=verdict != FaultSource.HEALTHY,
                summary=summary,
                recommendation=recommendation,
                lan_interface=None,
                lan_gateway=None,
                probes=(lan_probe,),
                checked_at=now,
            )

        lan_route = parse_lan_route(
            route_res.stdout,
            vpn_interface=self.vpn_interface,
            vpn_remote=vpn_remote,
        )
        lan_probe = self._probe_lan(lan_route)

        if not lan_probe.ok:
            verdict, summary, recommendation = classify_fault(
                vpn_connected=vpn_connected,
                lan_probe=lan_probe,
                isp_probe=None,
                vpn_tunnel_probe=None,
                dns_probe=None,
            )
            return DiagnosticReport(
                verdict=verdict,
                vpn_connected=vpn_connected,
                disrupted=verdict != FaultSource.HEALTHY,
                summary=summary,
                recommendation=recommendation,
                lan_interface=lan_route.interface if lan_route else None,
                lan_gateway=lan_route.gateway if lan_route else None,
                probes=(lan_probe,),
                checked_at=now,
            )

        assert lan_route is not None
        isp_probe: ProbeResult | None = None
        vpn_tunnel_probe: ProbeResult | None = None
        dns_probe: ProbeResult | None = None
        probes: list[ProbeResult] = [lan_probe]

        if vpn_connected:
            vpn_tunnel_probe = self._probe_vpn_tunnel()
            dns_probe = self._probe_dns()
            if vpn_tunnel_probe.ok:
                isp_probe = ProbeResult(
                    layer=ProbeLayer.ISP,
                    target=f"underlay via {lan_route.interface}",
                    ok=True,
                    detail="Terverifikasi via tunnel VPN aktif",
                )
            else:
                isp_probe = self._probe_isp_underlay(
                    lan_route.interface,
                    vpn_remote=vpn_remote,
                )
            probes.extend([isp_probe, vpn_tunnel_probe, dns_probe])
        else:
            isp_probe = self._probe_isp_direct()
            probes.append(isp_probe)
            if isp_probe.ok:
                dns_probe = self._probe_dns()
                probes.append(dns_probe)

        verdict, summary, recommendation = classify_fault(
            vpn_connected=vpn_connected,
            lan_probe=lan_probe,
            isp_probe=isp_probe,
            vpn_tunnel_probe=vpn_tunnel_probe,
            dns_probe=dns_probe,
        )
        return DiagnosticReport(
            verdict=verdict,
            vpn_connected=vpn_connected,
            disrupted=verdict != FaultSource.HEALTHY,
            summary=summary,
            recommendation=recommendation,
            lan_interface=lan_route.interface,
            lan_gateway=lan_route.gateway,
            probes=tuple(probes),
            checked_at=now,
        )
