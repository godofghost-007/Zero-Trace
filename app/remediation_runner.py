"""Bounded, human-triggered remediation execution.

Two separate things live here, deliberately:

* ``build_remediation_script`` renders the reviewable shell script an operator
  copies to the *target* host. ZeroTrace never sends it anywhere.
* ``RemediationRunner`` performs one concrete, reversible action on the host
  running ZeroTrace: block (or unblock) an inbound TCP/UDP port with the
  platform firewall.

There is no shell interpolation, no arbitrary command execution, and no remote
access. A request can only carry a protocol (tcp/udp) and a port (1-65535), and
the runner maps that to a fixed argument list. This keeps the "no autonomous
remediation" guarantee while still letting a human apply a real change.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import platform
import shutil
import subprocess
import time

_ALLOWED_PROTOCOLS = {"tcp", "udp"}
_DEFAULT_TIMEOUT_SECONDS = 30


def build_remediation_script(
    *, target: str, cve_id: str, protocol: str, port: int
) -> str:
    """Render the reviewable script for the target host (never executed here)."""

    protocol = protocol.lower()
    if protocol not in _ALLOWED_PROTOCOLS:
        raise ValueError("protocol must be tcp or udp")
    if not 1 <= int(port) <= 65_535:
        raise ValueError("port must be between 1 and 65535")
    return "\n".join(
        [
            "#!/usr/bin/env bash",
            "# ZeroTrace remediation script - review before use",
            f"# Target: {target}",
            f"# CVE: {cve_id}",
            f"# Service: {protocol}/{port}",
            "# Generated from a matched finding. ZeroTrace does not send or run this script.",
            "set -euo pipefail",
            f'PORT="{int(port)}"',
            f'PROTO="{protocol}"',
            "if command -v ufw >/dev/null 2>&1; then",
            '  sudo ufw deny "${PORT}/${PROTO}"',
            "elif command -v firewall-cmd >/dev/null 2>&1; then",
            '  sudo firewall-cmd --permanent --add-rich-rule="rule family=\\"ipv4\\" port port=\\"${PORT}\\" protocol=\\"${PROTO}\\" reject"',
            "  sudo firewall-cmd --reload",
            "elif command -v nft >/dev/null 2>&1; then",
            '  sudo nft add rule inet filter input "${PROTO}" dport "${PORT}" drop',
            "else",
            '  sudo iptables -A INPUT -p "${PROTO}" --dport "${PORT}" -j DROP',
            "fi",
            f'echo "Blocked {protocol}/{port} for {cve_id}"',
        ]
    )


@dataclass(frozen=True)
class ExecutionResult:
    ok: bool
    action: str
    command: str
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    message: str

    def as_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "action": self.action,
            "command": self.command,
            "exitCode": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "durationMs": self.duration_ms,
            "message": self.message,
        }


def _rule_name(protocol: str, port: int) -> str:
    return f"ZeroTrace Remediation {protocol}/{port}"


def _validate(protocol: str, port: int) -> tuple[str, int]:
    normalized = str(protocol).strip().lower()
    if normalized not in _ALLOWED_PROTOCOLS:
        raise ValueError("protocol must be tcp or udp")
    try:
        number = int(port)
    except (TypeError, ValueError) as error:
        raise ValueError("port must be an integer") from error
    if not 1 <= number <= 65_535:
        raise ValueError("port must be between 1 and 65535")
    return normalized, number


class RemediationRunner:
    """Applies or reverts one firewall rule on the local host."""

    def __init__(self, timeout_seconds: int = _DEFAULT_TIMEOUT_SECONDS) -> None:
        if timeout_seconds < 1:
            raise ValueError("timeout must be positive")
        self.timeout_seconds = timeout_seconds

    def apply(self, protocol: str, port: int) -> ExecutionResult:
        protocol, port = _validate(protocol, port)
        return self._execute("apply", protocol, port)

    def revert(self, protocol: str, port: int) -> ExecutionResult:
        protocol, port = _validate(protocol, port)
        return self._execute("revert", protocol, port)

    def _commands(self, action: str, protocol: str, port: int) -> list[list[str]]:
        name = _rule_name(protocol, port)
        if os.name == "nt":
            netsh = shutil.which("netsh") or "netsh"
            if action == "apply":
                return [
                    [
                        netsh,
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        f"name={name}",
                        "dir=in",
                        "action=block",
                        f"protocol={protocol.upper()}",
                        f"localport={port}",
                    ]
                ]
            return [
                [
                    netsh,
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    f"name={name}",
                ]
            ]

        if shutil.which("ufw"):
            rule = f"{port}/{protocol}"
            if action == "apply":
                return [["ufw", "--force", "deny", rule]]
            return [["ufw", "--force", "delete", "deny", rule]]
        if shutil.which("firewall-cmd"):
            rich = (
                f"rule family=ipv4 port port={port} protocol={protocol} reject"
            )
            flag = "--add-rich-rule" if action == "apply" else "--remove-rich-rule"
            return [
                ["firewall-cmd", "--permanent", f"{flag}={rich}"],
                ["firewall-cmd", "--reload"],
            ]
        if shutil.which("nft"):
            if action == "apply":
                return [
                    [
                        "nft",
                        "add",
                        "rule",
                        "inet",
                        "filter",
                        "input",
                        protocol,
                        "dport",
                        str(port),
                        "drop",
                    ]
                ]
            return [
                [
                    "nft",
                    "delete",
                    "rule",
                    "inet",
                    "filter",
                    "input",
                    protocol,
                    "dport",
                    str(port),
                ]
            ]
        iptables = shutil.which("iptables")
        if iptables:
            flag = "-I" if action == "apply" else "-D"
            return [
                [
                    iptables,
                    flag,
                    "INPUT",
                    "-p",
                    protocol,
                    "--dport",
                    str(port),
                    "-j",
                    "DROP",
                ]
            ]
        raise ValueError("no supported firewall tool was found on this host")

    def _execute(self, action: str, protocol: str, port: int) -> ExecutionResult:
        started = time.monotonic()
        try:
            commands = self._commands(action, protocol, port)
        except ValueError as error:
            return ExecutionResult(
                ok=False,
                action=action,
                command="",
                exit_code=None,
                stdout="",
                stderr="",
                duration_ms=int((time.monotonic() - started) * 1000),
                message=str(error),
            )

        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        exit_code: int | None = None
        for command in commands:
            rendered = " ".join(command)
            try:
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return ExecutionResult(
                    ok=False,
                    action=action,
                    command=rendered,
                    exit_code=None,
                    stdout="\n".join(stdout_parts).strip(),
                    stderr="\n".join(stderr_parts).strip(),
                    duration_ms=int((time.monotonic() - started) * 1000),
                    message="firewall command timed out",
                )
            except OSError as error:
                return ExecutionResult(
                    ok=False,
                    action=action,
                    command=rendered,
                    exit_code=None,
                    stdout="\n".join(stdout_parts).strip(),
                    stderr="\n".join(stderr_parts).strip(),
                    duration_ms=int((time.monotonic() - started) * 1000),
                    message=f"firewall command could not start: {error}",
                )
            exit_code = completed.returncode
            if completed.stdout:
                stdout_parts.append(completed.stdout.strip())
            if completed.stderr:
                stderr_parts.append(completed.stderr.strip())
            if completed.returncode != 0:
                break

        ok = exit_code == 0
        message = (
            f"{'Applied' if action == 'apply' else 'Reverted'} inbound block for "
            f"{protocol}/{port} on this host"
            if ok
            else "The firewall command did not succeed"
        )
        if not ok and os.name != "nt":
            message += " (administrator or root privileges are usually required)"
        return ExecutionResult(
            ok=ok,
            action=action,
            command=" && ".join(" ".join(command) for command in commands),
            exit_code=exit_code,
            stdout="\n".join(stdout_parts).strip(),
            stderr="\n".join(stderr_parts).strip(),
            duration_ms=int((time.monotonic() - started) * 1000),
            message=message,
        )

    @staticmethod
    def platform_name() -> str:
        return platform.system() or os.name
