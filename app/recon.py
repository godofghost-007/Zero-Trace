from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import threading
import time
from collections import defaultdict, deque
from typing import Callable, Mapping, Protocol
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit
import xml.etree.ElementTree as ElementTree
from uuid import uuid4

from .events import EventEnvelope
from .scanner_config import validate_scanner_args


class ReconError(ValueError):
    """Raised when a recon request or result violates a safety boundary."""


class ReconTimeoutError(ReconError):
    """Raised when a bounded scanner or connection exceeds its deadline."""


class ReconCancelledError(ReconError):
    """Raised when a scan is cancelled before completion."""


class ReconRunState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    FAILED = "failed"


@dataclass(frozen=True)
class Target:
    value: str
    kind: str

    def __post_init__(self) -> None:
        if self.kind != "domain":
            raise ReconError("unsupported target kind")
        normalized = _normalize_domain(self.value)
        object.__setattr__(self, "value", normalized)


@dataclass(frozen=True)
class Scope:
    scope_id: str
    owner_id: str
    targets: tuple[str, ...]
    environment: str
    approved: bool
    expires_at: datetime
    profiles: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.environment not in {"synthetic", "isolated_lab"}:
            raise ReconError("scope environment is not allowed")
        if not self.targets or not self.profiles:
            raise ReconError("scope targets and profiles are required")
        object.__setattr__(
            self,
            "targets",
            tuple(_normalize_domain(value) for value in self.targets),
        )
        if self.expires_at.tzinfo is None:
            raise ReconError("scope expiry must include timezone information")

    def require_target(self, target: Target, profile_id: str, now: datetime) -> None:
        if not self.approved:
            raise ReconError("scope is not approved")
        if _utc(now) >= self.expires_at:
            raise ReconError("scope has expired")
        if profile_id not in self.profiles:
            raise ReconError("profile is not approved for this scope")
        if target.value not in self.targets:
            raise ReconError("target is outside the approved scope")


@dataclass(frozen=True)
class ReconProfile:
    profile_id: str
    adapter_name: str
    timeout_seconds: int
    max_targets: int
    max_output_bytes: int
    max_results: int
    rate_limit_per_minute: int
    level: str = "normal"

    def __post_init__(self) -> None:
        if self.level not in {"normal", "medium", "high", "deep"}:
            raise ReconError("profile level is invalid")
        if min(
            self.timeout_seconds,
            self.max_targets,
            self.max_output_bytes,
            self.max_results,
            self.rate_limit_per_minute,
        ) < 1:
            raise ReconError("profile limits must be positive")


class ReconRateLimiter:
    def __init__(self) -> None:
        self._calls: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def acquire(
        self,
        scope_id: str,
        *,
        rate_per_minute: int,
        now: float | None = None,
    ) -> None:
        if rate_per_minute < 1:
            raise ReconError("rate limit must be positive")
        current = time.monotonic() if now is None else now
        with self._lock:
            calls = self._calls[scope_id]
            while calls and current - calls[0] >= 60.0:
                calls.popleft()
            if len(calls) >= rate_per_minute:
                raise ReconError("recon rate limit exceeded")
            calls.append(current)


PROFILES: Mapping[str, ReconProfile] = {
    "synthetic_inventory_v1": ReconProfile(
        "synthetic_inventory_v1", "synthetic", 30, 10, 64 * 1024, 100, 60
    ),
    "passive_subdomain_v1": ReconProfile(
        "passive_subdomain_v1", "subfinder", 180, 10, 32 * 1024 * 1024, 100_000, 60
    ),
    "passive_subdomain_normal_v1": ReconProfile(
        "passive_subdomain_normal_v1",
        "subfinder",
        120,
        10,
        32 * 1024 * 1024,
        100_000,
        60,
        level="normal",
    ),
    "passive_subdomain_medium_v1": ReconProfile(
        "passive_subdomain_medium_v1",
        "subfinder",
        300,
        10,
        32 * 1024 * 1024,
        100_000,
        30,
        level="medium",
    ),
    "passive_subdomain_high_v1": ReconProfile(
        "passive_subdomain_high_v1",
        "subfinder",
        600,
        10,
        32 * 1024 * 1024,
        100_000,
        10,
        level="high",
    ),
    "passive_subdomain_deep_v1": ReconProfile(
        "passive_subdomain_deep_v1",
        "subfinder",
        900,
        10,
        32 * 1024 * 1024,
        100_000,
        5,
        level="deep",
    ),
    "service_inventory_v1": ReconProfile(
        "service_inventory_v1", "nmap", 900, 100, 16 * 1024 * 1024, 10_000, 60
    ),
    "service_inventory_normal_v1": ReconProfile(
        "service_inventory_normal_v1",
        "nmap",
        300,
        100,
        4 * 1024 * 1024,
        10_000,
        60,
        level="normal",
    ),
    "service_inventory_medium_v1": ReconProfile(
        "service_inventory_medium_v1",
        "nmap",
        600,
        100,
        8 * 1024 * 1024,
        20_000,
        30,
        level="medium",
    ),
    "service_inventory_high_v1": ReconProfile(
        "service_inventory_high_v1",
        "nmap",
        900,
        100,
        16 * 1024 * 1024,
        50_000,
        10,
        level="high",
    ),
    "service_inventory_deep_v1": ReconProfile(
        "service_inventory_deep_v1",
        "nmap",
        1800,
        100,
        32 * 1024 * 1024,
        100_000,
        5,
        level="deep",
    ),
    "tls_metadata_v1": ReconProfile(
        "tls_metadata_v1", "tls", 15, 100, 64 * 1024, 1_000, 60
    ),
    "web_exposure_v1": ReconProfile(
        "web_exposure_v1", "web_exposure", 60, 100, 64 * 1024, 1_000, 60
    ),
    "s3_read_only_v1": ReconProfile(
        "s3_read_only_v1", "s3_read_only", 30, 100, 64 * 1024, 1_000, 30
    ),
}

AUTHORIZATION_REQUIRED_LEVELS = frozenset({"high", "deep"})


def profile_requires_authorization(profile_id: str) -> bool:
    """Return whether a profile needs DNS TXT ownership verification."""

    profile = PROFILES.get(profile_id)
    return profile is not None and profile.level in AUTHORIZATION_REQUIRED_LEVELS


@dataclass(frozen=True)
class NormalizedService:
    asset: str
    protocol: str
    port: int
    product: str | None = None
    version: str | None = None
    tls_status: str | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.port <= 65_535:
            raise ReconError("service port is invalid")
        if self.protocol not in {"tcp", "udp"}:
            raise ReconError("service protocol is invalid")


@dataclass(frozen=True)
class AdapterResult:
    assets: tuple[str, ...]
    services: tuple[
        tuple[str, str, int, str] | tuple[str, str, int, str, str | None],
        ...,
    ]
    warnings: tuple[str, ...]
    state: ReconRunState = ReconRunState.COMPLETED
    tls_findings: tuple[Mapping[str, str], ...] = ()


@dataclass(frozen=True)
class ReconResult:
    assets: tuple[str, ...]
    services: tuple[NormalizedService, ...]
    tls_findings: tuple[Mapping[str, str], ...] = ()
    inventory_delta: "InventoryDelta | None" = None


@dataclass(frozen=True)
class InventoryDelta:
    added_assets: tuple[str, ...] = ()
    removed_assets: tuple[str, ...] = ()
    added_services: tuple[tuple[str, str, int], ...] = ()
    removed_services: tuple[tuple[str, str, int], ...] = ()


@dataclass(frozen=True)
class ReconRun:
    run_id: str
    scope_id: str
    profile_id: str
    target: Target
    state: ReconRunState
    warnings: tuple[str, ...] = ()


class ReconAdapter(Protocol):
    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        ...


class SyntheticAdapter:
    def __init__(self, result: AdapterResult) -> None:
        self.result = result
        self.calls = 0

    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        self.calls += 1
        if len(self.result.assets) > profile.max_results:
            raise ReconError("adapter result limit exceeded")
        return self.result


class ReconRepository(Protocol):
    def create_run(
        self,
        run: ReconRun,
        request_hash: str,
        idempotency_key: str | None,
    ) -> ReconRun:
        ...

    def commit_results(self, run_id: str, result: ReconResult) -> None:
        ...


class InMemoryReconRepository:
    def __init__(self) -> None:
        self.runs: dict[str, ReconRun] = {}
        self.results: dict[str, ReconResult] = {}
        self.requests: dict[str, tuple[str, str]] = {}
        self.events: list[dict[str, object]] = []
        self.results_committed = False
        self.on_event: Callable[[dict[str, object]], None] | None = None
        self.latest_results: dict[tuple[str, str, str], ReconResult] = {}

    def create_run(
        self,
        run: ReconRun,
        request_hash: str,
        idempotency_key: str | None,
    ) -> ReconRun:
        if idempotency_key is not None:
            existing = self.requests.get(idempotency_key)
            if existing is not None:
                if existing[0] != request_hash:
                    raise ReconError("idempotency key was reused with a different request")
                return self.runs[existing[1]]
        self.runs[run.run_id] = run
        if idempotency_key is not None:
            self.requests[idempotency_key] = (request_hash, run.run_id)
        return run

    def commit_results(self, run_id: str, result: ReconResult) -> None:
        if run_id not in self.runs:
            raise ReconError("run does not exist")
        self.results[run_id] = result
        run = self.runs[run_id]
        self.latest_results[(run.scope_id, run.target.value, run.profile_id)] = result
        self.results_committed = True

    def update_run(self, run: ReconRun) -> None:
        self.runs[run.run_id] = run

    def publish_event(self, event: dict[str, object]) -> None:
        self.events.append(event)
        if self.on_event is not None:
            self.on_event(event)


class ReconEngine:
    def __init__(
        self,
        repository: InMemoryReconRepository,
        adapters: Mapping[str, ReconAdapter],
        *,
        event_publisher: Callable[[dict[str, object]], None] | None = None,
        rate_limiter: ReconRateLimiter | None = None,
        dns_resolver: Callable[[str], tuple[str, ...]] | None = None,
        max_concurrent_runs: int = 1,
        max_retries: int = 0,
        retry_delay_seconds: float = 0.1,
    ) -> None:
        self.repository = repository
        self.adapters = adapters
        self.event_publisher = event_publisher
        self._lock = threading.Lock()
        if max_concurrent_runs < 1:
            raise ReconError("concurrency limit must be positive")
        if max_retries < 0:
            raise ReconError("max_retries must be non-negative")
        if retry_delay_seconds < 0:
            raise ReconError("retry_delay_seconds must be non-negative")
        self.rate_limiter = rate_limiter or ReconRateLimiter()
        self.dns_resolver = dns_resolver
        self._concurrency = threading.BoundedSemaphore(max_concurrent_runs)
        self.max_retries = max_retries
        self.retry_delay_seconds = retry_delay_seconds

    def create_run(
        self,
        scope: Scope,
        target: Target,
        *,
        profile_id: str = "synthetic_inventory_v1",
        idempotency_key: str | None = None,
    ) -> ReconRun:
        profile = PROFILES.get(profile_id)
        if profile is None:
            raise ReconError("profile is not allowlisted")
        if len(scope.targets) > profile.max_targets:
            raise ReconError("scope exceeds the profile target limit")
        now = datetime.now(timezone.utc)
        scope.require_target(target, profile_id, now)
        adapter = self.adapters.get(profile_id) or self.adapters.get(profile.adapter_name)
        if adapter is None:
            raise ReconError("required recon adapter is unavailable")
        if profile.adapter_name in {"nmap", "tls", "s3_read_only", "web_exposure"}:
            if self.dns_resolver is None:
                raise ReconError("DNS gate is unavailable for active profile")
            try:
                addresses = self.dns_resolver(target.value)
            except OSError as error:
                raise ReconError("target DNS resolution failed") from error
            if not addresses:
                raise ReconError("target DNS resolution returned no addresses")

        # Rate limiting is enforced BEFORE any run is created, so a rejected
        # request never leaves orphaned RUNNING state in the repository.
        self.rate_limiter.acquire(
            scope.scope_id,
            rate_per_minute=profile.rate_limit_per_minute,
        )

        request_hash = _request_hash(scope.scope_id, profile_id, target)
        with self._lock:
            run = ReconRun(str(uuid4()), scope.scope_id, profile_id, target, ReconRunState.RUNNING)
            existing = self.repository.create_run(run, request_hash, idempotency_key)
            if existing.run_id != run.run_id:
                return existing

        acquired = self._concurrency.acquire(blocking=False)
        if not acquired:
            failed = replace(
                run,
                state=ReconRunState.FAILED,
                warnings=("recon concurrency limit exceeded",),
            )
            self.repository.update_run(failed)
            return failed

        last_error: Exception | None = None
        try:
            for attempt in range(self.max_retries + 1):
                try:
                    adapter_result = adapter.run(target, profile)
                    normalized = _normalize_result(adapter_result, profile)
                    previous = self.repository.latest_results.get(
                        (scope.scope_id, target.value, profile_id)
                    )
                    normalized = replace(
                        normalized,
                        inventory_delta=_inventory_delta(previous, normalized),
                    )
                    completed = replace(
                        run,
                        state=adapter_result.state,
                        warnings=adapter_result.warnings,
                    )
                    self.repository.commit_results(run.run_id, normalized)
                    self.repository.update_run(completed)
                    if self.event_publisher is not None:
                        self.event_publisher(_scan_event(completed))
                    return completed
                except ReconTimeoutError:
                    timed_out = replace(
                        run,
                        state=ReconRunState.TIMED_OUT,
                        warnings=("recon execution timed out",),
                    )
                    self.repository.update_run(timed_out)
                    return timed_out
                except ReconCancelledError:
                    cancelled = replace(
                        run,
                        state=ReconRunState.CANCELLED,
                        warnings=("recon execution cancelled",),
                    )
                    self.repository.update_run(cancelled)
                    return cancelled
                except Exception as error:
                    last_error = error
                    if attempt < self.max_retries and self.retry_delay_seconds > 0:
                        time.sleep(self.retry_delay_seconds)
                    continue
        finally:
            self._concurrency.release()

        # All retries exhausted for transient failures
        failed = replace(
            run,
            state=ReconRunState.FAILED,
            warnings=(
                f"recon failure: {type(last_error).__name__}"
                if last_error is not None
                else "recon failure",
            ),
        )
        self.repository.update_run(failed)
        return failed


class CommandRunner(Protocol):
    def run(self, args: tuple[str, ...], timeout_seconds: int, max_output_bytes: int) -> bytes:
        ...


SAFE_SUBPROCESS_ENV = frozenset({
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
})


def scanner_environment() -> dict[str, str]:
    """Return only the environment a scanner needs, never application secrets."""
    return {
        key: value
        for key, value in os.environ.items()
        if key.upper() in SAFE_SUBPROCESS_ENV
    }


class SubprocessRunner:
    def run(self, args: tuple[str, ...], timeout_seconds: int, max_output_bytes: int) -> bytes:
        if not args or any("\x00" in argument for argument in args):
            raise ReconError("invalid subprocess arguments")
        executable = Path(args[0]).resolve()
        if not executable.is_file():
            raise ReconError("scanner executable is unavailable")
        process = subprocess.Popen(
            args,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=False,
            env=scanner_environment(),
            start_new_session=os.name != "nt",
            creationflags=(
                subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            ),
        )
        try:
            stdout, stderr = process.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as error:
            if os.name == "nt":
                process.kill()
            else:
                os.killpg(process.pid, 9)
            process.communicate()
            raise ReconTimeoutError("scanner timed out") from error
        if len(stdout) > max_output_bytes:
            raise ReconError("scanner output exceeds the configured limit")
        if process.returncode != 0:
            # Nmap can exit non-zero after a partial run while still writing a
            # usable XML document. Keep the data instead of discarding it, so a
            # single bad host does not turn into a failed scan.
            if stdout.lstrip().startswith(b"<?xml") and b"<nmaprun" in stdout:
                return stdout
            detail = [
                line.strip()
                for line in stderr.decode("utf-8", errors="replace").splitlines()
                if line.strip()
            ]
            summary = detail[-1][:200] if detail else ""
            raise ReconError(
                "scanner exited unsuccessfully" + (f": {summary}" if summary else "")
            )
        return stdout


SUBFINDER_LEVEL_ARGUMENTS: Mapping[str, tuple[str, ...]] = {
    "normal": (),
    "medium": ("-all",),
    "high": ("-all", "-recursive"),
    "deep": ("-all", "-recursive", "-timeout", "60", "-max-time", "12"),
}


class SubfinderAdapter:
    def __init__(self, executable: str, runner: CommandRunner) -> None:
        self.executable = executable
        self.runner = runner

    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        level_arguments = SUBFINDER_LEVEL_ARGUMENTS[profile.level]
        output = self.runner.run(
            (
                self.executable,
                "-d",
                target.value,
                *level_arguments,
                "-silent",
                "-json",
            ),
            profile.timeout_seconds,
            profile.max_output_bytes,
        )
        assets: list[str] = []
        warnings: list[str] = []
        for line in output.decode("utf-8", errors="replace").splitlines():
            try:
                record = json.loads(line)
                host = _normalize_domain(record["host"])
                if host not in assets:
                    assets.append(host)
            except (KeyError, TypeError, ValueError, ReconError):
                warnings.append("malformed passive-discovery record")
            if len(assets) >= profile.max_results:
                warnings.append("passive discovery result limit reached")
                break
        state = ReconRunState.PARTIAL if warnings else ReconRunState.COMPLETED
        return AdapterResult(tuple(assets), (), tuple(warnings), state)


def _fetch_crtsh(
    domain: str, timeout_seconds: int, max_output_bytes: int
) -> bytes:
    """Fetch passive certificate-transparency records from crt.sh.

    This is the passive half of the operator-provided subfinder.py script. It
    queries crt.sh only; it does not resolve the target, probe the target, or
    make any HTTP request to the target itself.
    """

    url = f"https://crt.sh/?q=%25.{quote(domain, safe='')}&output=json"
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ZeroTrace-passive-ct/1.0",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        payload = response.read(max_output_bytes + 1)
    if len(payload) > max_output_bytes:
        raise ReconError("passive source output exceeds the configured limit")
    return payload


def _fetch_certspotter(
    domain: str, timeout_seconds: int, max_output_bytes: int
) -> bytes:
    """Second passive CT source, used when crt.sh is slow or unavailable.

    Cert Spotter only returns public certificate-transparency data. The response
    is normalised to the crt.sh shape so both sources share one parser.
    """

    url = (
        "https://api.certspotter.com/v1/issuances"
        f"?domain={quote(domain, safe='')}&include_subdomains=true&expand=dns_names"
    )
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ZeroTrace-passive-ct/1.0",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        payload = response.read(max_output_bytes + 1)
    if len(payload) > max_output_bytes:
        raise ReconError("passive source output exceeds the configured limit")
    try:
        records = json.loads(payload)
    except (TypeError, ValueError):
        return b"[]"
    if not isinstance(records, list):
        return b"[]"
    normalized: list[dict[str, str]] = []
    for entry in records:
        if not isinstance(entry, dict):
            continue
        names = entry.get("dns_names")
        if isinstance(names, list):
            text = "\n".join(name for name in names if isinstance(name, str))
            if text:
                normalized.append({"name_value": text})
    return json.dumps(normalized).encode()


class CtLogSubfinderAdapter:
    """Passive subdomain discovery through certificate-transparency logs.

    The operator-provided subfinder.py also performs active DNS resolution.
    That step is intentionally omitted here: Subfinder stays passive, and the
    only network reads are third-party CT log queries. Two independent CT
    sources are tried in order so a single outage does not empty the result.
    """

    def __init__(
        self,
        fetcher: Callable[[str, int, int], bytes] | None = None,
        *,
        retries: int = 3,
        retry_delay_seconds: float = 2.0,
        fallbacks: tuple[Callable[[str, int, int], bytes], ...] | None = None,
        config_provider: Callable[[], dict[str, object]] | None = None,
    ) -> None:
        if fetcher is not None:
            self.fetchers: tuple[Callable[[str, int, int], bytes], ...] = (fetcher,)
        else:
            self.fetchers = (_fetch_crtsh, _fetch_certspotter, *(fallbacks or ()))
        self.retries = max(1, retries)
        self.retry_delay_seconds = max(0.0, retry_delay_seconds)
        self.config_provider = config_provider

    def _custom_config(self) -> dict[str, object]:
        if self.config_provider is None:
            return {}
        try:
            config = self.config_provider() or {}
        except Exception:
            return {}
        if not isinstance(config, dict):
            return {}
        sub = config.get("subfinder", {})
        return sub if isinstance(sub, dict) else {}

    def _run_custom_script(
        self, script: str, target: Target, profile: ReconProfile
    ) -> AdapterResult:
        import json as _json
        import tempfile

        with tempfile.NamedTemporaryFile(
            "w", suffix=".py", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(script)
            path = handle.name
        try:
            completed = __import__("subprocess").run(
                [__import__("sys").executable, path, target.value],
                capture_output=True,
                text=True,
                timeout=min(profile.timeout_seconds, 120),
                env=scanner_environment(),
            )
        except Exception as error:
            return AdapterResult(
                (),
                (),
                (f"subfinder custom script failed to run: {error}",),
                ReconRunState.PARTIAL,
            )
        finally:
            try:
                __import__("os").unlink(path)
            except OSError:
                pass

        stdout = completed.stdout or ""
        try:
            data = _json.loads(stdout)
            if isinstance(data, dict):
                assets = tuple(str(x) for x in data.get("assets", ()))
                warnings = tuple(str(x) for x in data.get("warnings", ()))
                state = ReconRunState.PARTIAL if warnings else ReconRunState.COMPLETED
                if not assets and not warnings:
                    warnings = ("no passive records discovered",)
                    state = ReconRunState.PARTIAL
                return AdapterResult(assets, (), warnings, state)
        except ValueError:
            pass
        detail = (completed.stderr or "").strip().splitlines()
        summary = detail[-1][:200] if detail else "no output"
        return AdapterResult(
            (),
            (),
            (f"subfinder custom script failed: {summary}",),
            ReconRunState.PARTIAL,
        )

    def _fetch(self, target: Target, profile: ReconProfile) -> bytes | None:
        timeout_seconds = min(30, profile.timeout_seconds)
        for source in self.fetchers:
            for attempt in range(self.retries):
                try:
                    return source(
                        target.value, timeout_seconds, profile.max_output_bytes
                    )
                except Exception:
                    if attempt + 1 < self.retries and self.retry_delay_seconds:
                        time.sleep(self.retry_delay_seconds)
        return None

    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        config = self._custom_config()
        if config.get("enabled"):
            script = config.get("script", "")
            if isinstance(script, str) and script.strip():
                return self._run_custom_script(script, target, profile)

        payload = self._fetch(target, profile)
        if payload is None:
            return AdapterResult(
                (),
                (),
                ("passive source unavailable",),
                ReconRunState.PARTIAL,
            )

        try:
            records = json.loads(payload or b"[]")
        except (TypeError, ValueError):
            return AdapterResult(
                (),
                (),
                ("passive source response is malformed",),
                ReconRunState.PARTIAL,
            )
        if not isinstance(records, list):
            return AdapterResult(
                (),
                (),
                ("passive source response is malformed",),
                ReconRunState.PARTIAL,
            )

        assets: set[str] = set()
        warnings: list[str] = []
        limit_reached = False
        for entry in records:
            if not isinstance(entry, dict):
                warnings.append("malformed passive-discovery record")
                continue
            name_value = entry.get("name_value", "")
            if not isinstance(name_value, str):
                warnings.append("malformed passive-discovery record")
                continue
            for raw_name in name_value.splitlines():
                name = raw_name.strip().lower()
                if not name:
                    continue
                if name.startswith("*."):
                    name = name[2:]
                if name != target.value and not name.endswith("." + target.value):
                    continue
                if len(assets) >= profile.max_results:
                    warnings.append("passive discovery result limit reached")
                    limit_reached = True
                    break
                assets.add(name)
            if limit_reached:
                break

        if not assets and not warnings:
            warnings.append("no passive records discovered")
        state = ReconRunState.PARTIAL if warnings else ReconRunState.COMPLETED
        return AdapterResult(tuple(sorted(assets)), (), tuple(dict.fromkeys(warnings)), state)


# The scanner is intentionally limited to an explicit, small set of high-value
# service ports. This keeps the active scan bounded and avoids broad internet
# port sweeps.
NMAP_TARGET_PORTS = "21,22,23,80,139,445,1433,3306,3389,8080,27017"
NMAP_LEVEL_ARGUMENTS: Mapping[str, tuple[str, ...]] = {
    "normal": ("-sV", "--script", "vuln", "--script-timeout", "20s", "-p", NMAP_TARGET_PORTS),
    "medium": ("-sV", "--script", "vuln", "--script-timeout", "20s", "-p", NMAP_TARGET_PORTS),
    "high": ("-sV", "--script", "vuln", "--script-timeout", "20s", "-p", NMAP_TARGET_PORTS),
    "deep": ("-sV", "--script", "vuln", "--script-timeout", "20s", "-p", NMAP_TARGET_PORTS),
}


class NmapAdapter:
    def __init__(
        self,
        executable: str,
        runner: CommandRunner,
        *,
        ports: str | None = None,
    ) -> None:
        self.executable = executable
        self.runner = runner
        self.ports = _validate_ports(ports)

    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        if self.ports is not None:
            port_arguments = ("-sV", "--script", "vuln", "--script-timeout", "20s", "-p", self.ports)
        else:
            port_arguments = NMAP_LEVEL_ARGUMENTS[profile.level]
        output = self.runner.run(
            (
                self.executable,
                "-sT",
                *port_arguments,
                "-oX",
                "-",
                target.value,
            ),
            profile.timeout_seconds,
            profile.max_output_bytes,
        )
        try:
            root = ElementTree.fromstring(output)
        except ElementTree.ParseError as error:
            raise ReconError("scanner XML is malformed") from error
        services: list[
            tuple[str, str, int, str] | tuple[str, str, int, str, str | None]
        ] = []
        for port in root.findall(".//port"):
            state = port.find("state")
            service = port.find("service")
            if state is None or state.attrib.get("state") != "open":
                continue
            try:
                number = int(port.attrib["portid"])
            except (KeyError, ValueError) as error:
                raise ReconError("scanner port is malformed") from error
            name = "unknown" if service is None else service.attrib.get("name", "unknown")
            if profile.level == "normal":
                services.append(
                    (target.value, port.attrib.get("protocol", "tcp"), number, name)
                )
                continue
            product = "unknown" if service is None else service.attrib.get("product", name)
            version = None if service is None else service.attrib.get("version")
            services.append(
                (
                    target.value,
                    port.attrib.get("protocol", "tcp"),
                    number,
                    product,
                    version,
                )
            )
        warnings = ("no ports observed / may be filtered",) if not services else ()
        return AdapterResult((target.value,), tuple(services), warnings)


def _parse_nmap_root(output: bytes) -> ElementTree.Element:
    try:
        return ElementTree.fromstring(output)
    except ElementTree.ParseError as error:
        raise ReconError("scanner XML is malformed") from error


def _open_port_numbers(root: ElementTree.Element) -> tuple[int, ...]:
    ports: list[int] = []
    for port in root.findall(".//port"):
        state = port.find("state")
        if state is None or state.attrib.get("state") != "open":
            continue
        try:
            number = int(port.attrib["portid"])
        except (KeyError, ValueError) as error:
            raise ReconError("scanner port is malformed") from error
        if not 1 <= number <= 65_535:
            raise ReconError("scanner port is invalid")
        if number not in ports:
            ports.append(number)
    return tuple(ports)


def _parse_open_services(
    root: ElementTree.Element, target: str
) -> tuple[tuple[str, str, int, str, str | None], ...]:
    services: list[tuple[str, str, int, str, str | None]] = []
    for port in root.findall(".//port"):
        state = port.find("state")
        if state is None or state.attrib.get("state") != "open":
            continue
        try:
            number = int(port.attrib["portid"])
        except (KeyError, ValueError) as error:
            raise ReconError("scanner port is malformed") from error
        if not 1 <= number <= 65_535:
            raise ReconError("scanner port is invalid")
        service = port.find("service")
        name = "unknown" if service is None else service.attrib.get("name", "unknown")
        product = "unknown" if service is None else service.attrib.get("product", name)
        version = None if service is None else service.attrib.get("version")
        services.append(
            (
                target,
                port.attrib.get("protocol", "tcp"),
                number,
                product,
                version,
            )
        )
    return tuple(services)


class NmapScriptAdapter:
    """Two-stage Nmap flow adapted from the operator-provided nmap.py.

    Stage one performs a bounded discovery sweep over the fixed high-value port
    list. Stage two runs service/version and vulnerability scripts only against
    the ports that were actually open, which keeps the scan focused and avoids
    spending the full timeout on closed ports.

    Every stage is time-budgeted and failure-isolated: if the vulnerability
    script stage times out, the adapter retries with service detection only and
    returns PARTIAL instead of failing the whole scan. A slow or filtered host
    therefore degrades one result instead of terminating the queue.
    """

    discovery_budget_seconds = 60
    vuln_budget_seconds = 180
    service_budget_seconds = 90

    def __init__(
        self,
        executable: str,
        runner: CommandRunner,
        *,
        ports: str | None = None,
        config_provider: Callable[[], dict[str, object]] | None = None,
    ) -> None:
        self.executable = executable
        self.runner = runner
        self.target_ports = _validate_ports(ports) or NMAP_TARGET_PORTS
        self.config_provider = config_provider

    def _custom_config(self) -> dict[str, object]:
        if self.config_provider is None:
            return {}
        try:
            config = self.config_provider() or {}
        except Exception:
            return {}
        if not isinstance(config, dict):
            return {}
        nmap_config = config.get("nmap", {})
        return nmap_config if isinstance(nmap_config, dict) else {}

    def _run_custom_script(
        self, script: str, target: Target, profile: ReconProfile
    ) -> AdapterResult:
        import json as _json
        import tempfile

        with tempfile.NamedTemporaryFile(
            "w", suffix=".py", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(script)
            path = handle.name
        try:
            completed = __import__("subprocess").run(
                [__import__("sys").executable, path, target.value],
                capture_output=True,
                text=True,
                timeout=min(profile.timeout_seconds, 120),
                env=scanner_environment(),
            )
        except Exception as error:
            return AdapterResult(
                (target.value,),
                (),
                (f"nmap custom script failed to run: {error}",),
                ReconRunState.PARTIAL,
            )
        finally:
            try:
                __import__("os").unlink(path)
            except OSError:
                pass

        stdout = completed.stdout or ""
        # Try JSON contract first.
        try:
            data = _json.loads(stdout)
            if isinstance(data, dict):
                assets = tuple(str(x) for x in data.get("assets", ()))
                services_raw = data.get("services", ())
                services = []
                for item in services_raw:
                    if isinstance(item, (list, tuple)):
                        services.append(tuple(item))
                warnings = tuple(str(x) for x in data.get("warnings", ()))
                state_name = str(data.get("state", "completed")).lower()
                state = (
                    ReconRunState.PARTIAL
                    if state_name == "partial"
                    else ReconRunState.COMPLETED
                )
                if warnings and state == ReconRunState.COMPLETED:
                    state = ReconRunState.PARTIAL
                return AdapterResult(
                    assets or (target.value,), tuple(services), warnings, state
                )
        except ValueError:
            pass

        # Fall back to nmap XML parsing.
        if stdout.lstrip().startswith(b"<?xml".decode()):
            try:
                root = _parse_nmap_root(stdout.encode())
                services = _parse_open_services(root, target.value)
                warnings = () if services else ("no ports observed / may be filtered",)
                state = ReconRunState.PARTIAL if warnings else ReconRunState.COMPLETED
                return AdapterResult((target.value,), services, warnings, state)
            except ReconError as error:
                return AdapterResult(
                    (target.value,),
                    (),
                    (f"nmap custom script output unusable: {error}",),
                    ReconRunState.PARTIAL,
                )

        detail = (completed.stderr or "").strip().splitlines()
        summary = detail[-1][:200] if detail else "no output"
        return AdapterResult(
            (target.value,),
            (),
            (f"nmap custom script failed: {summary}",),
            ReconRunState.PARTIAL,
        )

    def _custom_script_result(
        self, target: Target, profile: ReconProfile
    ) -> AdapterResult | None:
        config = self._custom_config()
        if not config.get("enabled"):
            return None
        script = config.get("script", "")
        if not isinstance(script, str) or not script.strip():
            return None
        return self._run_custom_script(script, target, profile)

    def _discovery_arguments(self) -> tuple[str, ...]:
        return (
            self.executable,
            "-sT",
            "-Pn",
            "-T4",
            "--min-rate",
            "1000",
            "--max-retries",
            "1",
            "--initial-rtt-timeout",
            "500ms",
            "--max-rtt-timeout",
            "1s",
            "--host-timeout",
            f"{self.discovery_budget_seconds - 5}s",
            "--open",
            "-p",
            self.target_ports,
            "-oX",
            "-",
        )

    def _service_arguments(self, ports: str, *, with_scripts: bool) -> tuple[str, ...]:
        budget = (
            self.vuln_budget_seconds if with_scripts else self.service_budget_seconds
        )
        arguments: list[str] = [
            self.executable,
            "-sT",
            "-Pn",
            "-T4",
            "-sV",
            "--version-light",
        ]
        if with_scripts:
            arguments += ["--script", "vuln", "--script-timeout", "10s"]
        arguments += [
            "--max-retries",
            "1",
            "--host-timeout",
            f"{budget}s",
            "--stats-every",
            "15s",
            "-p",
            ports,
            "-oX",
            "-",
        ]
        return tuple(arguments)

    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        custom = self._custom_script_result(target, profile)
        if custom is not None:
            return custom

        try:
            discovery = self.runner.run(
                (*self._discovery_arguments(), target.value),
                min(profile.timeout_seconds, self.discovery_budget_seconds),
                profile.max_output_bytes,
            )
        except ReconTimeoutError:
            return AdapterResult(
                (target.value,),
                (),
                ("nmap discovery timed out; no ports confirmed",),
                ReconRunState.PARTIAL,
            )
        except ReconError as error:
            return AdapterResult(
                (target.value,),
                (),
                (f"nmap discovery failed: {error}",),
                ReconRunState.PARTIAL,
            )

        try:
            open_ports = _open_port_numbers(_parse_nmap_root(discovery))
        except ReconError as error:
            return AdapterResult(
                (target.value,),
                (),
                (f"nmap discovery output was unusable: {error}",),
                ReconRunState.PARTIAL,
            )
        if not open_ports:
            return AdapterResult(
                (target.value,),
                (),
                ("no open ports observed / may be filtered",),
                ReconRunState.PARTIAL,
            )

        port_list = ",".join(str(port) for port in open_ports)
        warnings: list[str] = []

        custom_args: list[str] = []
        if self.config_provider is not None:
            try:
                config = self.config_provider() or {}
            except Exception:
                config = {}
            nmap_config = config.get("nmap", {}) if isinstance(config, dict) else {}
            if isinstance(nmap_config, dict) and nmap_config.get("enabled"):
                raw = nmap_config.get("args", "")
                if isinstance(raw, str) and raw.strip():
                    try:
                        custom_args = validate_scanner_args("nmap", raw)
                    except ValueError as error:
                        return AdapterResult(
                            (target.value,),
                            (),
                            (f"nmap custom arguments rejected: {error}",),
                            ReconRunState.PARTIAL,
                        )

        if custom_args:
            if "-p" not in custom_args and "--ports" not in custom_args:
                custom_args = custom_args + ["-p", port_list]
            if "-oX" not in custom_args:
                custom_args = custom_args + ["-oX", "-"]
            try:
                deep_scan = self.runner.run(
                    (self.executable, *custom_args, target.value),
                    min(profile.timeout_seconds, self.vuln_budget_seconds),
                    profile.max_output_bytes,
                )
            except (ReconTimeoutError, ReconError) as error:
                reason = (
                    "timed out"
                    if isinstance(error, ReconTimeoutError)
                    else f"failed: {error}"
                )
                warnings.append(f"nmap custom script {reason}")
                return AdapterResult(
                    (target.value,), (), tuple(warnings), ReconRunState.PARTIAL
                )
        else:
            try:
                deep_scan = self.runner.run(
                    (*self._service_arguments(port_list, with_scripts=True), target.value),
                    min(profile.timeout_seconds, self.vuln_budget_seconds),
                    profile.max_output_bytes,
                )
            except (ReconTimeoutError, ReconError) as error:
                reason = (
                    "timed out"
                    if isinstance(error, ReconTimeoutError)
                    else f"failed: {error}"
                )
                warnings.append(
                    f"nmap vulnerability stage {reason}; retried with service detection only"
                )
                try:
                    deep_scan = self.runner.run(
                        (
                            *self._service_arguments(port_list, with_scripts=False),
                            target.value,
                        ),
                        min(profile.timeout_seconds, self.service_budget_seconds),
                        profile.max_output_bytes,
                    )
                except (ReconTimeoutError, ReconError) as fallback_error:
                    reason = (
                        "timed out"
                        if isinstance(fallback_error, ReconTimeoutError)
                        else f"failed: {fallback_error}"
                    )
                    warnings.append(f"nmap service detection {reason}")
                    return AdapterResult(
                        (target.value,), (), tuple(warnings), ReconRunState.PARTIAL
                    )

        services = _parse_open_services(_parse_nmap_root(deep_scan), target.value)
        if not services:
            warnings.append("no ports observed / may be filtered")
        state = ReconRunState.PARTIAL if warnings else ReconRunState.COMPLETED
        return AdapterResult((target.value,), services, tuple(warnings), state)


class ReadOnlyS3Adapter:
    def __init__(self, checker: Callable[[str], str]) -> None:
        self.checker = checker

    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        status = self.checker(target.value)
        if status not in {"public_readable", "public_listable", "denied", "unknown", "transient_error"}:
            raise ReconError("invalid S3 check result")
        return AdapterResult((target.value,), (), (f"s3:{status}",))


class TLSAdapter:
    def __init__(
        self,
        connector: Callable[[str, int, int], Mapping[str, str]] | None = None,
        *,
        port: int = 443,
        verify: bool = True,
    ) -> None:
        if not 1 <= port <= 65_535:
            raise ReconError("TLS port is invalid")
        self.connector = connector or (
            lambda host, port, timeout: _connect_tls(
                host, port, timeout, verify=verify
            )
        )
        self.port = port
        self.verify = verify

    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        try:
            finding = dict(self.connector(target.value, self.port, profile.timeout_seconds))
        except TimeoutError:
            return AdapterResult(
                (target.value,),
                (),
                ("tls:timeout",),
                ReconRunState.PARTIAL,
            )
        except (OSError, ReconError):
            # A certificate that fails verification, or a peer that closes the
            # handshake early, should still yield usable metadata. Retry once
            # without verification and mark the result unverified.
            if self.verify:
                try:
                    finding = dict(
                        _connect_tls(
                            target.value,
                            self.port,
                            profile.timeout_seconds,
                            verify=False,
                        )
                    )
                except (TimeoutError, OSError, ReconError):
                    return AdapterResult(
                        (target.value,),
                        (),
                        ("tls:unreachable",),
                        ReconRunState.PARTIAL,
                    )
                finding["status"] = "unverified"
                return AdapterResult(
                    (target.value,),
                    (),
                    ("tls:verification-failed",),
                    ReconRunState.PARTIAL,
                    tls_findings=(finding,),
                )
            return AdapterResult(
                (target.value,),
                (),
                ("tls:unreachable",),
                ReconRunState.PARTIAL,
            )
        required = {"subject", "issuer", "expires_at", "status"}
        if set(finding) != required or finding["status"] not in {
            "valid",
            "unverified",
            "expired",
            "expires_soon",
            "unknown",
        }:
            return AdapterResult(
                (target.value,),
                (),
                ("tls:metadata-malformed",),
                ReconRunState.PARTIAL,
            )
        return AdapterResult((target.value,), (), (), tls_findings=(finding,))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _default_web_fetch(url: str, timeout_seconds: int) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url, headers={"User-Agent": "ZeroTrace-web-exposure/1.0"}
    )
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_tls_context(True)),
        _NoRedirectHandler(),
    )
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            return int(response.status), response.read(512)
    except urllib.error.HTTPError as error:
        return int(error.code), b""


def _looks_like_html(text: str) -> bool:
    head = text.lstrip().lower()[:128]
    return head.startswith(("<!doctype", "<html", "<head", "<body", "<script", "<?xml"))


def _is_exposed_body(path: str, text: str) -> bool:
    if not text.strip() or _looks_like_html(text):
        return False
    if path == "/.git/HEAD":
        stripped = text.strip()
        return stripped.startswith("ref: refs/") or bool(
            re.fullmatch(r"[0-9a-f]{40}", stripped)
        )
    if path == "/.git/config":
        return "[core]" in text or "repositoryformatversion" in text
    if path == "/.env":
        return bool(
            re.search(r"^[A-Za-z_][A-Za-z0-9_]*=", text, flags=re.MULTILINE)
        )
    return False


class WebExposureAdapter:
    """Active, bounded probe for publicly exposed files on web services.

    Checks a small allowlist of sensitive paths (``/.git/HEAD``,
    ``/.git/config``, ``/.env``) on the standard web ports. Only the target's
    own HTTP(S) endpoints are contacted; no exploitation or brute force is
    performed.
    """

    _PATHS = ("/.git/HEAD", "/.git/config", "/.env")
    _DEFAULT_SCHEMES = {80: "http", 443: "https", 8080: "http", 8443: "https"}

    def __init__(
        self,
        ports: tuple[int, ...] = (80, 443, 8080, 8443),
        *,
        timeout_seconds: int = 3,
        fetcher: Callable[[str, int], tuple[int, bytes]] | None = None,
    ) -> None:
        self.ports = tuple(port for port in ports if 1 <= port <= 65535)
        self.timeout_seconds = max(1, timeout_seconds)
        self.fetcher = fetcher or _default_web_fetch

    def _scheme_for(self, port: int) -> str:
        if port in self._DEFAULT_SCHEMES:
            return self._DEFAULT_SCHEMES[port]
        return "https" if str(port).endswith("443") else "http"

    def _probe_port(
        self, target: Target, port: int, deadline: float
    ) -> tuple[bool, list[tuple[str, str, int, str]], list[str]]:
        scheme = self._scheme_for(port)
        port_reachable = False
        port_services: list[tuple[str, str, int, str]] = []
        port_warnings: list[str] = []
        for path in self._PATHS:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            url = f"{scheme}://{target.value}:{port}{path}"
            try:
                status, body = self.fetcher(
                    url, max(1, min(self.timeout_seconds, int(remaining)))
                )
            except (TimeoutError, OSError, urllib.error.URLError, ssl.SSLError):
                # Port/scheme unreachable or timed out; skip remaining paths on this port.
                break
            port_reachable = True
            if status == 200 and body:
                text = body.decode("utf-8", errors="replace")
                if _is_exposed_body(path, text):
                    port_services.append(
                        (target.value, "tcp", port, f"exposed:{path}")
                    )
                    port_warnings.append(f"exposed file: {path} on port {port}")
        return port_reachable, port_services, port_warnings

    def run(self, target: Target, profile: ReconProfile) -> AdapterResult:
        assets: list[str] = [target.value]
        services: list[tuple[str, str, int, str]] = []
        warnings: list[str] = []
        reachable = False
        deadline = time.monotonic() + min(profile.timeout_seconds, 15)
        if self.ports:
            with ThreadPoolExecutor(max_workers=len(self.ports)) as pool:
                results = list(
                    pool.map(
                        lambda port: self._probe_port(target, port, deadline),
                        self.ports,
                    )
                )
            for port_reachable, port_services, port_warnings in results:
                reachable = reachable or port_reachable
                services.extend(port_services)
                warnings.extend(port_warnings)
        if not reachable:
            return AdapterResult(
                tuple(assets),
                (),
                ("web endpoints unreachable",),
                ReconRunState.PARTIAL,
            )
        return AdapterResult(
            tuple(assets), tuple(services), tuple(warnings), ReconRunState.COMPLETED
        )
def _normalize_result(result: AdapterResult, profile: ReconProfile) -> ReconResult:
    if len(result.assets) > profile.max_results or len(result.services) > profile.max_results:
        raise ReconError("result count exceeds the configured limit")
    assets = tuple(dict.fromkeys(_normalize_domain(asset) for asset in result.assets))
    services: list[NormalizedService] = []
    for item in result.services:
        if len(item) == 4:
            asset, protocol, port, product = item
            version = None
        elif len(item) == 5:
            asset, protocol, port, product, version = item
        else:
            raise ReconError("adapter service shape is invalid")
        services.append(NormalizedService(asset, protocol, port, product, version))
    return ReconResult(assets, tuple(services), result.tls_findings)


def _inventory_delta(
    previous: ReconResult | None, current: ReconResult
) -> InventoryDelta:
    if previous is None:
        return InventoryDelta(
            added_assets=current.assets,
            added_services=tuple(
                (service.asset, service.protocol, service.port)
                for service in current.services
            ),
        )
    previous_assets = set(previous.assets)
    current_assets = set(current.assets)
    previous_services = {
        (service.asset, service.protocol, service.port) for service in previous.services
    }
    current_services = {
        (service.asset, service.protocol, service.port) for service in current.services
    }
    return InventoryDelta(
        added_assets=tuple(sorted(current_assets - previous_assets)),
        removed_assets=tuple(sorted(previous_assets - current_assets)),
        added_services=tuple(sorted(current_services - previous_services)),
        removed_services=tuple(sorted(previous_services - current_services)),
    )


def _scan_event(run: ReconRun) -> dict[str, object]:
    return EventEnvelope(
        event_id=str(uuid4()),
        event_type="scan_status_changed",
        schema_version=1,
        entity_type="scan_run",
        entity_id=run.run_id,
        correlation_id=run.run_id,
        producer="recon-worker",
        scope_id=run.scope_id,
        payload={"state": run.state.value, "warningCount": len(run.warnings)},
    ).to_dict()


def _request_hash(
    scope_id: str,
    profile_id: str,
    target: Target,
) -> str:
    value = json.dumps(
        [scope_id, profile_id, target.value],
        separators=(",", ":"),
    )
    return hashlib.sha256(value.encode()).hexdigest()


def _validate_ports(value: str | None) -> str | None:
    if value is None:
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > 128:
        raise ReconError("nmap port list is invalid")
    if any(character not in "0123456789,-" for character in candidate):
        raise ReconError("nmap port list is invalid")
    for part in candidate.split(","):
        if not part:
            raise ReconError("nmap port list is invalid")
        bounds = part.split("-", 1)
        try:
            numbers = [int(item) for item in bounds]
        except ValueError as error:
            raise ReconError("nmap port list is invalid") from error
        if any(not 1 <= number <= 65_535 for number in numbers):
            raise ReconError("nmap port list is invalid")
        if len(numbers) == 2 and numbers[0] > numbers[1]:
            raise ReconError("nmap port list is invalid")
    return candidate


def _normalize_domain(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReconError("domain is required")
    candidate = value.strip().lower().rstrip(".")
    parsed = urlsplit(f"//{candidate}")
    try:
        has_port = parsed.port is not None
    except ValueError as error:
        raise ReconError("domain target is malformed") from error
    if parsed.username or parsed.password or has_port or "/" in candidate:
        raise ReconError("domain target is malformed")
    if "*" in candidate or "." not in candidate:
        raise ReconError("domain target is malformed")
    if any(not label or not label.replace("-", "").isalnum() for label in candidate.split(".")):
        raise ReconError("domain target is malformed")
    return candidate


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ReconError("timestamp must include timezone information")
    return value.astimezone(timezone.utc)


def _tls_context(verify: bool) -> ssl.SSLContext:
    """Build an SSL context that can actually verify certificates.

    Python on Windows ships without a CA bundle, so ``create_default_context``
    fails every handshake with "unable to get local issuer certificate". Prefer
    certifi's bundle when it is installed and fall back to the platform store.
    """

    if not verify:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _connect_tls(
    host: str, port: int, timeout_seconds: int, *, verify: bool = True
) -> Mapping[str, str]:
    context = _tls_context(verify)
    with socket.create_connection((host, port), timeout=timeout_seconds) as connection:
        with context.wrap_socket(connection, server_hostname=host) as secure:
            if verify:
                certificate = secure.getpeercert()
                subject = _certificate_name(certificate.get("subject", ()))
                issuer = _certificate_name(certificate.get("issuer", ()))
                not_after = certificate.get("notAfter")
            else:
                subject, issuer, not_after = _decode_unverified_certificate(
                    secure.getpeercert(binary_form=True)
                )
    if not subject or not issuer or not not_after:
        raise ReconError("TLS certificate metadata is incomplete")
    return {
        "subject": subject,
        "issuer": issuer,
        "expires_at": not_after,
        "status": "valid" if verify else "unverified",
    }


def _decode_unverified_certificate(der: bytes | None) -> tuple[str, str, str]:
    if not der:
        raise ReconError("TLS certificate metadata is incomplete")
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        certificate = x509.load_der_x509_certificate(der)
        common_names = {
            name: ", ".join(
                attribute.value
                for attribute in value
                if attribute.oid == NameOID.COMMON_NAME
            )
            for name, value in (
                ("subject", certificate.subject),
                ("issuer", certificate.issuer),
            )
        }
        not_after = certificate.not_valid_after_utc.strftime(
            "%b %d %H:%M:%S %Y GMT"
        )
    except Exception as error:
        raise ReconError("TLS certificate metadata is incomplete") from error
    if not common_names["subject"] or not common_names["issuer"] or not not_after:
        raise ReconError("TLS certificate metadata is incomplete")
    return common_names["subject"], common_names["issuer"], not_after


def _certificate_name(parts: object) -> str:
    if not isinstance(parts, tuple):
        return ""
    values: list[str] = []
    for group in parts:
        if isinstance(group, tuple):
            for key, value in group:
                if key == "commonName" and isinstance(value, str):
                    values.append(value)
    return ", ".join(values)
