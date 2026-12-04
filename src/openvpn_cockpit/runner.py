"""Boundary adapter for executing system commands and fetching public IP."""

from __future__ import annotations

import ipaddress
import os
import subprocess
from collections.abc import Sequence
from typing import Protocol

from openvpn_cockpit.models import CommandResult


class CommandRunner(Protocol):
    def run(
        self,
        args: Sequence[str],
        *,
        sudo: bool = False,
        timeout: float = 15.0,
    ) -> CommandResult: ...

    def fetch_public_ip(self, timeout: float = 6.0) -> str | None: ...

    def has_sudo(self) -> bool: ...


class SubprocessRunner:
    """Executes system commands via subprocess without ever blocking on sudo prompts."""

    def run(
        self,
        args: Sequence[str],
        *,
        sudo: bool = False,
        timeout: float = 15.0,
    ) -> CommandResult:
        cmd = list(args)
        if sudo and os.geteuid() != 0:
            cmd = ["sudo", "-n", *cmd]

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CommandResult(
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        except FileNotFoundError:
            binary = cmd[0] if cmd else ""
            return CommandResult(
                returncode=127,
                stdout="",
                stderr=f"Command not found: {binary}",
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            return CommandResult(
                returncode=124,
                stdout=stdout,
                stderr=f"Command timed out after {timeout}s: {' '.join(cmd)}",
            )
        except OSError as exc:
            return CommandResult(
                returncode=1,
                stdout="",
                stderr=str(exc),
            )

    def has_sudo(self) -> bool:
        if os.geteuid() == 0:
            return True
        res = self.run(["true"], sudo=True, timeout=5.0)
        return res.returncode == 0

    def fetch_public_ip(self, timeout: float = 6.0) -> str | None:
        res = self.run(
            ["curl", "-4", "-s", "--max-time", str(timeout), "https://ifconfig.me"],
            sudo=False,
            timeout=timeout + 2.0,
        )
        if res.returncode == 0:
            ip = res.stdout.strip()
            try:
                return str(ipaddress.IPv4Address(ip))
            except ValueError:
                return None
        return None
