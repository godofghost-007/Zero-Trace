"""Operator-provided scanner configuration.

ZeroTrace ships bounded, inbuilt nmap and subfinder invocations. An operator
may override them with their own argument template through the admin page. Until
a template is saved (or it is disabled), the inbuilt behaviour is used. Only
argument templates are accepted - never a shell command - so the override cannot
introduce arbitrary execution.
"""

from __future__ import annotations

import json
from pathlib import Path
import shlex
from threading import RLock
from typing import Any


_DEFAULT = {
    "nmap": {"enabled": False, "args": "", "script": ""},
    "subfinder": {"enabled": False, "args": "", "script": ""},
}
_SHELL_METACHARS = (";", "|", "&", "`", "$", ">", "<", "\n", "\r", "\x00")
_DISALLOWED_NMAP_FLAGS = frozenset({
    "-il",
    "-on",
    "-og",
    "-oa",
    "-os",
    "--datadir",
    "--servicedb",
    "--versiondb",
    "--script-args-file",
    "--resume",
    "--stylesheet",
    "--webxml",
    "--interactive",
})


def validate_scanner_args(tool: str, raw: str) -> list[str]:
    """Validate and split operator-supplied scanner argument templates."""

    if not isinstance(raw, str):
        raise ValueError(f"{tool}.args must be a string")
    if any(ch in raw for ch in _SHELL_METACHARS):
        raise ValueError(f"{tool}.args may not contain shell metacharacters")
    tokens = shlex.split(raw)
    if tool == "nmap":
        for token in tokens:
            flag = token.split("=", 1)[0].lower()
            if flag in _DISALLOWED_NMAP_FLAGS:
                raise ValueError(f"nmap flag {flag!r} is not permitted")
    return tokens


class ScannerConfigStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        if not self.path.exists():
            self.save(_DEFAULT)

    def load(self) -> dict[str, Any]:
        with self._lock:
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {}
        result = {key: dict(_DEFAULT[key]) for key in _DEFAULT}
        if isinstance(data, dict):
            for key in _DEFAULT:
                if isinstance(data.get(key), dict):
                    enabled = data[key].get("enabled")
                    args = data[key].get("args")
                    script = data[key].get("script")
                    if isinstance(enabled, bool):
                        result[key]["enabled"] = enabled
                    if isinstance(args, str):
                        result[key]["args"] = args
                    if isinstance(script, str):
                        result[key]["script"] = script
        return result

    def save(self, payload: dict[str, Any]) -> dict[str, Any]:
        current = self.load()
        for key in _DEFAULT:
            if isinstance(payload.get(key), dict):
                enabled = payload[key].get("enabled")
                args = payload[key].get("args")
                script = payload[key].get("script")
                if isinstance(enabled, bool):
                    current[key]["enabled"] = enabled
                if isinstance(args, str):
                    current[key]["args"] = args
                if isinstance(script, str):
                    current[key]["script"] = script
        with self._lock:
            self.path.write_text(
                json.dumps(current, indent=2, sort_keys=True), encoding="utf-8"
            )
        return current
