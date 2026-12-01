"""Loopback-only live engine for the ZeroTrace admin UI.

This process composes the real Recon, Intel and Guard components from
``app/`` into a single FastAPI service. It is deliberately conservative:

- It binds to loopback only and authenticates every API call with an API key.
- Recon profiles are limited to adapters that are actually installed.
- The TLS profile performs a single bounded, read-only metadata read on 443
  for a target that an operator explicitly placed in an approved scope.
- Guard inspection uses the real prompt-injection and PII detectors; no
  upstream model is contacted.

Run it with::

    python -m scripts.live_engine

The Flask UI backend holds the API key and talks to this service server-side,
so the browser never receives the key.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.guard import PIIScanner, PromptInjectionDetector  # noqa: E402
from app.integration import IntegratedReadinessState  # noqa: E402
from app.intel import ServiceDescriptor, correlate_service  # noqa: E402
from app.intel_api import (  # noqa: E402
    InMemoryIntelRepository,
    create_intel_app,
)
from app.intel_feeds import (  # noqa: E402
    CISA_KEV_ENDPOINT,
    EPSS_ENDPOINT,
    NVD_ENDPOINT,
    FeedError,
    RetryingFeedTransport,
    UrllibFeedTransport,
)
from app.intel_scheduler import IntelScheduler  # noqa: E402
from app.live_store import LiveStore  # noqa: E402
from app.live_store_pg import PostgresLiveStore  # noqa: E402
from app.observability import (  # noqa: E402
    MetricsRegistry,
    configure_json_logging,
    install_fastapi_observability,
)
from app.recon import (  # noqa: E402
    AdapterResult,
    CtLogSubfinderAdapter,
    InMemoryReconRepository,
    NmapScriptAdapter,
    NormalizedService,
    PROFILES,
    ReconEngine,
    ReconError,
    SubprocessRunner,
    SyntheticAdapter,
    TLSAdapter,
    WebExposureAdapter,
)
from app.recon_api import ReconQueue, create_recon_app  # noqa: E402
from app.recon_authorization import (  # noqa: E402
    AuthorizationRegistry,
    SystemDnsTxtResolver,
)
from app.remediation_api import create_remediation_app  # noqa: E402
from app.remediation_runner import RemediationRunner  # noqa: E402
from app.remediation_store import RemediationStore  # noqa: E402
from app.scan_schedule import ScanScheduleRegistry  # noqa: E402
from app.scanner_config import ScannerConfigStore  # noqa: E402
from app.scanner_config_api import create_scanner_config_app  # noqa: E402
from app.scanner_versions import default_requirements  # noqa: E402
from app.security import (  # noqa: E402
    AuthConfig,
    AuthorizationError,
    Principal,
    ROLE_RANK,
    require_role,
    verify_api_key,
)
from app.settings import env_or_file  # noqa: E402
from app.target_policy import TargetPolicy  # noqa: E402

LOGGER = logging.getLogger("zerotrace.live_engine")
DEFAULT_API_KEY = "sk-zerotrace-local-engine-7f3c9a2b"
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
WEB_PORTS = {80, 443, 8080, 8081, 8443}
VENDOR_BY_PRODUCT = {
    "nginx": ("nginx", "nginx"),
    "apache": ("apache", "http_server"),
    "apache httpd": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "iis": ("microsoft", "internet_information_services"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "openssh": ("openbsd", "openssh"),
    "openbsd": ("openbsd", "openssh"),
    "postgresql": ("postgresql", "postgresql"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "openssl": ("openssl", "openssl"),
}


def _database_path() -> Path:
    configured = os.environ.get("ZEROTRACE_LIVE_DB", "")
    return (
        Path(configured).expanduser()
        if configured
        else ROOT / "data" / "live-engine.sqlite3"
    )


def create_live_store(
    settings: "EngineSettings | None" = None,
) -> LiveStore | PostgresLiveStore:
    """Select PostgreSQL when configured, otherwise keep the SQLite demo path."""

    settings = settings or EngineSettings.from_env()
    if settings.database_url:
        return PostgresLiveStore.from_url(
            settings.database_url,
            min_size=settings.postgres_pool_min_size,
            max_size=settings.postgres_pool_max_size,
        )
    return LiveStore(_database_path())


def _is_exposed(service: NormalizedService) -> bool:
    product = (service.product or "").lower()
    return service.port in WEB_PORTS or any(
        marker in product for marker in ("http", "https", "tls", "ssl")
    )


def _service_descriptor(
    scope_id: str, service: NormalizedService
) -> ServiceDescriptor | None:
    raw_product = (service.product or "").strip().lower()
    if not raw_product:
        return None
    vendor, product = VENDOR_BY_PRODUCT.get(
        raw_product, (raw_product.split()[0], raw_product)
    )
    return ServiceDescriptor(
        service_id=(
            f"{scope_id}:{service.asset}:{service.protocol}:{service.port}"
        ),
        asset_id=service.asset,
        product=product,
        vendor=vendor,
        version=service.version,
        cpe=None,
        exposed=_is_exposed(service),
    )


def _correlate_repository(repository: InMemoryIntelRepository) -> None:
    """Rebuild deterministic findings from persisted services and facts."""

    findings: dict[str, object] = {}
    uncertain: list[object] = []
    facts = sorted(
        (fact for fact in repository.facts.values() if fact.cpe_names),
        key=lambda item: item.cve_id,
    )
    facts_by_product: dict[str, list[object]] = {}
    for fact in facts:
        seen_products: set[str] = set()
        for cpe in fact.cpe_names:
            parts = cpe.split(":")
            if len(parts) >= 5:
                product = parts[4].lower()
                if product not in seen_products:
                    seen_products.add(product)
                    facts_by_product.setdefault(product, []).append(fact)

    for service in sorted(
        repository.services.values(), key=lambda item: item.service_id
    ):
        if service.cpe is None and service.product:
            candidates = (
                facts_by_product.get(service.product.lower(), [])
                + facts_by_product.get("*", [])
                + facts_by_product.get("-", [])
            )
        else:
            candidates = facts
        for fact in candidates:
            outcome = correlate_service(service, fact)
            if outcome.finding is not None:
                findings[
                    f"{service.service_id}:{fact.cve_id}"
                ] = outcome.finding
            elif outcome.uncertain is not None:
                uncertain.append(outcome.uncertain)
    repository.replace_findings(findings, uncertain)


def _sync_scan_services(
    queue: ReconQueue, repository: InMemoryIntelRepository
) -> None:
    for job in queue._jobs.values():
        if job.run is None:
            continue
        result = queue.repository.results.get(job.run.run_id)
        if result is None:
            continue
        for service in result.services:
            descriptor = _service_descriptor(job.scope.scope_id, service)
            if descriptor is not None:
                repository.add_service(descriptor)
    _correlate_repository(repository)


def _readiness_payload(
    queue: ReconQueue,
    repository: InMemoryIntelRepository,
    store: LiveStore,
    *,
    persist: bool = False,
) -> dict[str, object]:
    assets: set[str] = set()
    services: dict[tuple[str, str, int], NormalizedService] = {}
    for job in queue._jobs.values():
        if job.run is None:
            continue
        result = queue.repository.results.get(job.run.run_id)
        if result is None:
            continue
        assets.update(result.assets)
        for service in result.services:
            assets.add(service.asset)
            services[(service.asset, service.protocol, service.port)] = service

    findings = [
        finding
        for finding in repository.findings.values()
        if finding.asset_id in assets
    ]
    nvd_loaded = any(
        fact.source == "nvd" for fact in repository.facts.values()
    )
    intel_complete = nvd_loaded and all(
        not finding.priority.missing for finding in findings
    )
    guard = store.guard_counts()
    state = IntegratedReadinessState()
    state.record_recon(
        assets=assets,
        total_services=len(services),
        exposed_services=sum(
            1 for service in services.values() if _is_exposed(service)
        ),
    )
    state.record_findings(findings if intel_complete else ())
    state.intel_complete = intel_complete
    state.total_requests = guard["total"]
    state.unblocked_attacks = guard["unblocked"]
    result = state.calculate()
    payload: dict[str, object] = {
        "formulaVersion": result.formula_version,
        "score": result.score,
        "band": result.band,
        "coverage": result.coverage,
        "unknownComponents": list(result.unknown_components),
        "components": [
            {
                "name": component.name,
                "value": component.value,
                "numerator": component.numerator,
                "denominator": component.denominator,
                "status": component.status,
            }
            for component in result.components
        ],
        "inputs": {
            "assets": len(assets),
            "services": len(services),
            "exposedServices": sum(
                1 for service in services.values() if _is_exposed(service)
            ),
            "intelFacts": len(repository.facts),
            "findings": len(findings),
            "uncertainMatches": len(repository.uncertain_matches),
            "guardRequests": guard["total"],
            "unblockedAttacks": guard["unblocked"],
            "nvdLoaded": nvd_loaded,
        },
        "readiness": "known" if result.score is not None else "incomplete",
    }
    if persist:
        store.save_readiness(payload)
    return payload



@dataclass(frozen=True)
class EngineSettings:
    host: str = "127.0.0.1"
    port: int = 8765
    api_key: str = DEFAULT_API_KEY
    auth_secret: bytes = b""
    database_url: str = ""
    postgres_pool_min_size: int = 1
    postgres_pool_max_size: int = 5
    tls_port: int = 443
    tls_verify: bool = True
    nmap_ports: str | None = None
    scan_max_queue_depth: int = 50
    scan_target_cooldown_seconds: float = 2.0
    scan_max_concurrent_runs: int = 1
    scan_max_retries: int = 0
    target_allowlist: tuple[str, ...] = ()
    target_denylist: tuple[str, ...] = ()
    nmap_min_version: str = "7.80"
    nmap_expected_version: str | None = None
    subfinder_min_version: str = "2.6.0"
    subfinder_expected_version: str | None = None
    intel_schedule_enabled: bool = True
    intel_initial_delay_seconds: int = 300
    nvd_interval_seconds: int = 6 * 60 * 60
    epss_interval_seconds: int = 12 * 60 * 60
    kev_interval_seconds: int = 24 * 60 * 60

    def __post_init__(self) -> None:
        if self.host not in LOOPBACK_HOSTS:
            raise ValueError("engine must bind to a loopback host")
        if not 1 <= self.port <= 65535:
            raise ValueError("engine port is invalid")
        if len(self.api_key) < 16:
            raise ValueError("engine API key must contain at least 16 characters")
        if len(self.auth_secret) < 32:
            raise ValueError("engine auth secret must contain at least 32 bytes")
        if not 1 <= self.tls_port <= 65535:
            raise ValueError("engine TLS port is invalid")
        if not 1 <= self.intel_initial_delay_seconds <= 3600:
            raise ValueError("intel initial delay is outside the allowed range")
        if self.database_url and not self.database_url.startswith(
            ("postgres://", "postgresql://", "postgresql+psycopg://")
        ):
            raise ValueError("engine database URL must be PostgreSQL")
        if (
            self.postgres_pool_min_size < 1
            or self.postgres_pool_max_size < self.postgres_pool_min_size
        ):
            raise ValueError("engine PostgreSQL pool sizes are invalid")
        if self.scan_max_queue_depth < 1:
            raise ValueError("scan queue depth must be positive")
        if self.scan_target_cooldown_seconds < 0:
            raise ValueError("scan target cooldown must be non-negative")
        if self.scan_max_concurrent_runs < 1:
            raise ValueError("scan concurrency must be positive")
        if self.scan_max_retries < 0:
            raise ValueError("scan retries must be non-negative")
        # Constructing these objects validates the configured domains and
        # scanner version strings before the process starts serving traffic.
        TargetPolicy(self.target_allowlist, self.target_denylist)
        default_requirements(
            nmap_minimum=self.nmap_min_version,
            nmap_expected=self.nmap_expected_version,
            subfinder_minimum=self.subfinder_min_version,
            subfinder_expected=self.subfinder_expected_version,
        )

    @classmethod
    def from_env(cls) -> "EngineSettings":
        environment = os.environ.get("ZEROTRACE_ENV", "development").strip().lower()
        api_key = env_or_file("ZEROTRACE_ENGINE_API_KEY")
        raw_secret = env_or_file("ZEROTRACE_ENGINE_AUTH_SECRET").encode()
        database_url = env_or_file("DATABASE_URL")
        if environment in {"production", "prod"}:
            problems: list[str] = []
            if not api_key:
                problems.append("ZEROTRACE_ENGINE_API_KEY is required")
            elif api_key == DEFAULT_API_KEY:
                problems.append(
                    "ZEROTRACE_ENGINE_API_KEY must not use the local demo default"
                )
            elif len(api_key) < 16:
                problems.append(
                    "ZEROTRACE_ENGINE_API_KEY must contain at least 16 characters"
                )
            if not raw_secret:
                problems.append("ZEROTRACE_ENGINE_AUTH_SECRET is required")
            elif len(raw_secret) < 32:
                problems.append(
                    "ZEROTRACE_ENGINE_AUTH_SECRET must contain at least 32 bytes"
                )
            if not database_url:
                problems.append("DATABASE_URL is required")
            elif not database_url.startswith(
                ("postgres://", "postgresql://", "postgresql+psycopg://")
            ):
                problems.append("DATABASE_URL must point to PostgreSQL")
            if problems:
                raise ValueError(
                    "Unsafe production engine configuration: " + "; ".join(problems)
                )
        else:
            api_key = api_key or DEFAULT_API_KEY
        secret = raw_secret or hashlib.sha256(
            b"zerotrace-local-engine:" + api_key.encode("utf-8")
        ).digest()
        target_policy = TargetPolicy.from_env()
        raw_port = os.environ.get("ZEROTRACE_ENGINE_PORT", "8765")
        try:
            port = int(raw_port)
            tls_port = int(os.environ.get("ZEROTRACE_TLS_PORT", "443"))
            initial_delay = int(os.environ.get("ZEROTRACE_INTEL_INITIAL_DELAY", "300"))
            nvd_interval = int(os.environ.get("ZEROTRACE_NVD_INTERVAL", str(6 * 60 * 60)))
            epss_interval = int(os.environ.get("ZEROTRACE_EPSS_INTERVAL", str(12 * 60 * 60)))
            kev_interval = int(os.environ.get("ZEROTRACE_KEV_INTERVAL", str(24 * 60 * 60)))
            pool_min = int(os.environ.get("ZEROTRACE_POSTGRES_POOL_MIN", "1"))
            pool_max = int(os.environ.get("ZEROTRACE_POSTGRES_POOL_MAX", "5"))
            queue_depth = int(os.environ.get("ZEROTRACE_SCAN_QUEUE_DEPTH", "50"))
            target_cooldown = float(
                os.environ.get("ZEROTRACE_SCAN_TARGET_COOLDOWN_SECONDS", "2")
            )
            scan_concurrency = int(
                os.environ.get("ZEROTRACE_SCAN_MAX_CONCURRENT", "1")
            )
            scan_retries = int(os.environ.get("ZEROTRACE_SCAN_MAX_RETRIES", "0"))
        except ValueError as error:
            raise ValueError("engine numeric settings must be integers") from error
        if database_url.startswith("postgresql+psycopg://"):
            database_url = database_url.replace(
                "postgresql+psycopg://", "postgresql://", 1
            )
        return cls(
            host=os.environ.get("ZEROTRACE_ENGINE_HOST", "127.0.0.1"),
            port=port,
            api_key=api_key,
            auth_secret=secret,
            database_url=database_url,
            postgres_pool_min_size=pool_min,
            postgres_pool_max_size=pool_max,
            tls_port=tls_port,
            tls_verify=os.environ.get("ZEROTRACE_TLS_VERIFY", "true").lower()
            == "true",
            nmap_ports=os.environ.get("ZEROTRACE_NMAP_PORTS", "").strip() or None,
            scan_max_queue_depth=queue_depth,
            scan_target_cooldown_seconds=target_cooldown,
            scan_max_concurrent_runs=scan_concurrency,
            scan_max_retries=scan_retries,
            target_allowlist=target_policy.allowlist,
            target_denylist=target_policy.denylist,
            nmap_min_version=os.environ.get("ZEROTRACE_NMAP_MIN_VERSION", "7.80"),
            nmap_expected_version=(
                os.environ.get("ZEROTRACE_NMAP_EXPECTED_VERSION", "").strip()
                or None
            ),
            subfinder_min_version=os.environ.get(
                "ZEROTRACE_SUBFINDER_MIN_VERSION", "2.6.0"
            ),
            subfinder_expected_version=(
                os.environ.get("ZEROTRACE_SUBFINDER_EXPECTED_VERSION", "").strip()
                or None
            ),
            intel_schedule_enabled=os.environ.get(
                "ZEROTRACE_INTEL_SCHEDULE_ENABLED", "true"
            ).lower() == "true",
            intel_initial_delay_seconds=initial_delay,
            nvd_interval_seconds=nvd_interval,
            epss_interval_seconds=epss_interval,
            kev_interval_seconds=kev_interval,
        )


class GuardInspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=8_000)


def _configured_adapters(
    settings: EngineSettings | None = None,
    scanner_config_store: object | None = None,
) -> dict[str, object]:
    settings = settings or EngineSettings.from_env()
    config_provider = (
        (lambda: scanner_config_store.load())
        if scanner_config_store is not None
        else None
    )
    adapters: dict[str, object] = {
        "synthetic_inventory_v1": SyntheticAdapter(
            AdapterResult(
                assets=("lab.example.test",),
                services=(("lab.example.test", "tcp", 443, "https"),),
                warnings=(),
            )
        ),
        "tls_metadata_v1": TLSAdapter(
            port=settings.tls_port, verify=settings.tls_verify
        ),
    }
    runner = SubprocessRunner()
    nmap = shutil.which("nmap")
    if nmap:
        # Two-stage discovery + focused service/vuln scan, adapted from the
        # operator-provided nmap.py script.
        adapters["service_inventory_v1"] = NmapScriptAdapter(
            nmap, runner, ports=settings.nmap_ports, config_provider=config_provider
        )
    # Subfinder uses the passive certificate-transparency path from the
    # operator-provided subfinder.py script. No active DNS or target HTTP probe
    # is performed, so the subfinder binary is not required for this adapter.
    adapters["passive_subdomain_v1"] = CtLogSubfinderAdapter(
        config_provider=config_provider
    )
    adapters["web_exposure_v1"] = WebExposureAdapter()
    return adapters


def _tool_version(executable: str | None) -> str | None:
    if not executable:
        return None
    try:
        completed = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            check=False,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = (completed.stdout or completed.stderr or "").strip()
    if not output:
        return None
    return output.splitlines()[0][:200]


def _scanner_inventory(
    settings: EngineSettings | None = None,
) -> dict[str, dict[str, object]]:
    settings = settings or EngineSettings.from_env()
    requirements = default_requirements(
        nmap_minimum=settings.nmap_min_version,
        nmap_expected=settings.nmap_expected_version,
        subfinder_minimum=settings.subfinder_min_version,
        subfinder_expected=settings.subfinder_expected_version,
    )
    inventory: dict[str, dict[str, object]] = {}
    for name, requirement in requirements.items():
        executable = shutil.which(name)
        output = _tool_version(executable)
        details = requirement.evaluate(
            available=bool(executable), version_output=output
        )
        details["path"] = executable
        inventory[name] = details
    return inventory


def _dns_resolver(host: str) -> tuple[str, ...]:
    return tuple(socket.gethostbyname_ex(host)[2])


def create_live_engine(
    settings: EngineSettings,
    *,
    store: LiveStore | None = None,
    feed_transport: object | None = None,
) -> FastAPI:
    repository = InMemoryReconRepository()
    remediation_path = os.environ.get("ZEROTRACE_REMEDIATION_DB", "").strip()
    remediation_store = RemediationStore(
        Path(remediation_path).expanduser()
        if remediation_path
        else ROOT / "data" / "remediation.sqlite3"
    )
    scanner_config_path = os.environ.get("ZEROTRACE_SCANNER_CONFIG", "").strip()
    scanner_config_store = ScannerConfigStore(
        Path(scanner_config_path).expanduser()
        if scanner_config_path
        else ROOT / "instance" / "scanner-config.json"
    )
    adapters = _configured_adapters(settings, scanner_config_store)
    scanner_inventory = _scanner_inventory(settings)
    engine = ReconEngine(
        repository,
        adapters,
        dns_resolver=_dns_resolver,
        max_concurrent_runs=settings.scan_max_concurrent_runs,
        max_retries=settings.scan_max_retries,
    )
    store = store or create_live_store(settings)

    intel_repository = InMemoryIntelRepository()
    transport = feed_transport or RetryingFeedTransport(UrllibFeedTransport())

    def persist_intel() -> None:
        store.save_intel_state(
            facts=intel_repository.facts.values(),
            epss_records=intel_repository.epss_records,
            kev_records=intel_repository.kev_records,
            ingestions=intel_repository.ingestions,
            idempotency=intel_repository.idempotency,
            findings=intel_repository.findings.values(),
            uncertain_matches=intel_repository.uncertain_matches,
            nvd_checkpoint=intel_repository.nvd_checkpoint,
        )

    def persist_findings() -> None:
        if hasattr(store, "save_intel_findings"):
            store.save_intel_findings(
                findings=intel_repository.findings.values(),
                uncertain_matches=intel_repository.uncertain_matches,
            )
        else:
            persist_intel()

    intel_repository.on_change = persist_intel
    intel_loading = threading.Event()

    def _hydrate_intel() -> None:
        persisted = store.load_intel_state()
        intel_repository.hydrate(
            facts=persisted["facts"],  # type: ignore[arg-type]
            epss_records=persisted["epss"],  # type: ignore[arg-type]
            kev_records=persisted["kev"],  # type: ignore[arg-type]
            ingestions=persisted["ingestions"],  # type: ignore[arg-type]
            idempotency=persisted["idempotency"],  # type: ignore[arg-type]
            findings=persisted.get("findings", ()),  # type: ignore[arg-type]
            uncertain_matches=persisted.get("uncertain_matches", ()),  # type: ignore[arg-type]
            nvd_checkpoint=persisted.get("nvd_checkpoint"),  # type: ignore[arg-type]
        )

    async_hydrate = False
    store_path = getattr(store, "path", None)
    if store_path is not None:
        try:
            # Large local demo DBs (e.g. 110k+ NVD facts) take >30s to deserialize;
            # hydrate them in the background so the HTTP server binds immediately.
            async_hydrate = Path(store_path).stat().st_size > 10 * 1024 * 1024
        except OSError:
            async_hydrate = False

    if not async_hydrate:
        _hydrate_intel()
        intel_loading.set()

    intel_scheduler = IntelScheduler(
        intel_repository,
        transport,
        intervals={
            "nvd": settings.nvd_interval_seconds,
            "epss": settings.epss_interval_seconds,
            "kev": settings.kev_interval_seconds,
        },
        store=store,
        enabled=settings.intel_schedule_enabled,
        initial_delay_seconds=settings.intel_initial_delay_seconds,
    )

    metrics = MetricsRegistry()

    def scan_completed(job: object) -> None:
        state = str(getattr(job, "state", "unknown"))
        profile_id = str(getattr(job, "profile_id", "unknown"))
        metrics.inc(
            "zerotrace_scans_completed_total",
            labels={"profile": profile_id, "state": state},
        )
        _sync_scan_services(queue, intel_repository)
        persist_findings()

    queue = ReconQueue(
        engine,
        repository,
        authorization_registry=AuthorizationRegistry(
            SystemDnsTxtResolver(),
            challenge_lifetime=timedelta(minutes=60),
        ),
        persistence=store,
        on_scan_complete=scan_completed,
        max_queue_depth=settings.scan_max_queue_depth,
        target_cooldown_seconds=settings.scan_target_cooldown_seconds,
        target_policy=TargetPolicy(
            settings.target_allowlist, settings.target_denylist
        ),
    )
    schedule_registry = ScanScheduleRegistry(
        queue,
        persistence=store,
        target_policy=TargetPolicy(
            settings.target_allowlist, settings.target_denylist
        ),
    )
    previous_findings = dict(intel_repository.findings)
    previous_uncertain = list(intel_repository.uncertain_matches)
    if not async_hydrate:
        _sync_scan_services(queue, intel_repository)
        if (
            intel_repository.findings != previous_findings
            or intel_repository.uncertain_matches != previous_uncertain
        ):
            persist_findings()

    def _background_hydrate() -> None:
        try:
            _hydrate_intel()
            before_findings = dict(intel_repository.findings)
            before_uncertain = list(intel_repository.uncertain_matches)
            _sync_scan_services(queue, intel_repository)
            if (
                intel_repository.findings != before_findings
                or intel_repository.uncertain_matches != before_uncertain
            ):
                persist_findings()
        except Exception:  # pragma: no cover - keep engine alive
            LOGGER.exception("background intel hydration failed")
        finally:
            intel_loading.set()

    auth_config = AuthConfig(settings.auth_secret, settings.auth_secret)
    expected_digest = auth_config.api_key_digest(settings.api_key)

    def principal_provider(request: Request) -> Principal | None:
        provided = request.headers.get("X-API-Key", "")
        if not verify_api_key(provided, expected_digest, auth_config):
            return None
        subject = request.headers.get("X-ZeroTrace-Subject", "").strip()
        role = request.headers.get("X-ZeroTrace-Role", "").strip()
        if (
            subject
            and len(subject) <= 255
            and subject.isprintable()
            and not any(character.isspace() for character in subject)
            and role in ROLE_RANK
        ):
            return Principal(subject, role)
        return Principal("local-operator", "operator")

    def actor(request: Request, role: str) -> Principal:
        return require_role(principal_provider(request), role)

    stop_worker = threading.Event()

    def scan_worker() -> None:
        while not stop_worker.is_set():
            try:
                queue.run_pending()
            except Exception:  # pragma: no cover - defensive worker isolation
                LOGGER.exception("recon worker iteration failed")
            stop_worker.wait(0.5)

    def schedule_worker() -> None:
        while not stop_worker.is_set():
            try:
                results = schedule_registry.run_due()
                for result in results:
                    metrics.inc(
                        "zerotrace_scheduled_scans_total",
                        labels={"state": str(result.get("state", "unknown"))},
                    )
                feeds = intel_scheduler.status().get("feeds", {})
                if isinstance(feeds, dict):
                    now = datetime.now(timezone.utc)
                    for source, feed in feeds.items():
                        if not isinstance(feed, dict):
                            continue
                        completed = feed.get("lastCompleted")
                        if not isinstance(completed, str):
                            continue
                        try:
                            age = (
                                now - datetime.fromisoformat(completed)
                            ).total_seconds()
                        except ValueError:
                            continue
                        metrics.set_gauge(
                            "zerotrace_intel_feed_age_seconds",
                            max(0.0, age),
                            labels={"feed": source},
                        )
            except Exception:  # pragma: no cover - keep scheduler alive
                LOGGER.exception("scan schedule iteration failed")
            stop_worker.wait(5.0)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        if async_hydrate and not intel_loading.is_set():
            threading.Thread(
                target=_background_hydrate,
                name="zerotrace-intel-hydrate",
                daemon=True,
            ).start()
        thread = threading.Thread(
            target=scan_worker, name="zerotrace-recon-worker", daemon=True
        )
        thread.start()
        schedule_thread = threading.Thread(
            target=schedule_worker,
            name="zerotrace-schedule-worker",
            daemon=True,
        )
        schedule_thread.start()
        intel_scheduler.start()
        try:
            yield
        finally:
            intel_scheduler.stop()
            stop_worker.set()
            thread.join(timeout=5)
            schedule_thread.join(timeout=5)
            close = getattr(store, "close", None)
            if callable(close):
                close()

    app = FastAPI(title="ZeroTrace live engine", lifespan=lifespan)
    install_fastapi_observability(app, service="engine", registry=metrics)

    recon_app = create_recon_app(
        queue,
        principal_provider,
        schedule_registry=schedule_registry,
    )
    intel_app = create_intel_app(intel_repository, principal_provider, transport)
    remediation_app = create_remediation_app(
        remediation_store,
        principal_provider,
        RemediationRunner(),
    )
    scanner_config_app = create_scanner_config_app(
        scanner_config_store, principal_provider
    )
    app.router.routes.extend(recon_app.routes)
    app.router.routes.extend(intel_app.routes)
    app.router.routes.extend(remediation_app.routes)
    app.router.routes.extend(scanner_config_app.routes)

    @app.exception_handler(AuthorizationError)
    async def authorization_error(
        request: Request, error: AuthorizationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=error.status_code,
            content={
                "error": {
                    "code": "authorization_error",
                    "message": str(error),
                }
            },
        )

    @app.exception_handler(ReconError)
    async def recon_error(request: Request, error: ReconError) -> JSONResponse:
        status = 409 if "idempotency" in str(error) else 400
        return JSONResponse(
            status_code=status,
            content={"error": {"code": "recon_error", "message": str(error)}},
        )

    @app.exception_handler(FeedError)
    async def feed_error(request: Request, error: FeedError) -> JSONResponse:
        status = 409 if "idempotency" in str(error) else 400
        return JSONResponse(
            status_code=status,
            content={"error": {"code": "intel_error", "message": str(error)}},
        )

    @app.exception_handler(Exception)
    async def unhandled_error(request: Request, error: Exception) -> JSONResponse:
        LOGGER.exception("unhandled engine error", exc_info=error)
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "internal_error",
                    "message": "The live engine could not complete the request.",
                }
            },
        )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "healthy"}

    @app.get("/ready")
    async def ready() -> dict[str, object]:
        storage_ok = store.ping() and remediation_store.ping()
        scanners_ok = all(
            bool(details["compatible"])
            for details in scanner_inventory.values()
        )
        return {
            "status": "ready" if storage_ok and scanners_ok else "degraded",
            "checks": {
                "recon": "ok" if scanners_ok else "degraded",
                "intel": "ok" if intel_loading.is_set() else "loading",
                "guard": "ok",
                "storage": "ok" if storage_ok else "degraded",
                "scanners": {
                    name: str(details["status"])
                    for name, details in scanner_inventory.items()
                },
                "worker": "stopped" if stop_worker.is_set() else "running",
                "scheduleWorker": (
                    "stopped" if stop_worker.is_set() else "running"
                ),
                "intelScheduler": (
                    "disabled"
                    if not settings.intel_schedule_enabled
                    else (
                        "running"
                        if intel_scheduler.status().get("running")
                        else "stopped"
                    )
                ),
            },
        }

    @app.get("/api/v1/engine/status")
    async def engine_status(request: Request) -> dict[str, object]:
        current = actor(request, "viewer")
        scopes = [
            scope
            for scope in queue._scopes.values()
            if scope.owner_id == current.subject
        ]
        jobs = [
            job
            for job in queue._jobs.values()
            if job.scope.owner_id == current.subject
        ]
        guard = store.guard_counts()
        readiness = _readiness_payload(queue, intel_repository, store)
        available_profiles = {
            profile_id: profile
            for profile_id, profile in PROFILES.items()
            if profile_id in adapters or profile.adapter_name in adapters
        }
        return {
            "service": "zerotrace-live-engine",
            "mode": "live",
            "time": datetime.now(timezone.utc).isoformat(),
            "storage": getattr(store, "backend", "sqlite"),
            "scanLimits": {
                "queueDepth": settings.scan_max_queue_depth,
                "targetCooldownSeconds": settings.scan_target_cooldown_seconds,
                "maxConcurrentRuns": settings.scan_max_concurrent_runs,
                "maxRetries": settings.scan_max_retries,
            },
            "adapters": sorted(
                {profile.adapter_name for profile in available_profiles.values()}
            ),
            "scanners": scanner_inventory,
            "scannerCompatibility": (
                "ok"
                if all(
                    bool(details["compatible"])
                    for details in scanner_inventory.values()
                )
                else "degraded"
            ),
            "targetPolicy": TargetPolicy(
                settings.target_allowlist, settings.target_denylist
            ).summary(),
            "profiles": sorted(available_profiles),
            "scopes": len(scopes),
            "scans": len(jobs),
            "scheduledScans": {
                "total": len(schedule_registry.list(current.subject)),
                "enabled": sum(
                    1
                    for schedule in schedule_registry.list(current.subject)
                    if schedule.enabled
                ),
            },
            "intel": {
                "facts": len(intel_repository.facts),
                "findings": len(intel_repository.findings),
                "uncertainMatches": len(intel_repository.uncertain_matches),
                "kevRecords": len(intel_repository.kev_records),
                "epssRecords": len(intel_repository.epss_records),
                "nvdCheckpoint": intel_repository.nvd_checkpoint,
                "feeds": {
                    "nvd": NVD_ENDPOINT,
                    "epss": EPSS_ENDPOINT,
                    "kev": CISA_KEV_ENDPOINT,
                },
                "schedule": intel_scheduler.status(),
            },
            "guard": {
                "mode": "inspect-only",
                "detector": "regex-heuristic-v1",
                "piiScanner": True,
                "upstreamConfigured": False,
                "inspectionRequests": guard["total"],
                "unblockedRequests": guard["unblocked"],
            },
            "readiness": {
                "score": readiness["score"],
                "band": readiness["band"],
                "coverage": readiness["coverage"],
                "status": readiness["readiness"],
            },
        }

    @app.get("/api/v1/engine/readiness")
    async def engine_readiness(request: Request) -> dict[str, object]:
        actor(request, "viewer")
        return _readiness_payload(
            queue, intel_repository, store, persist=True
        )

    @app.get("/api/v1/recon/scans")
    async def list_scans(request: Request) -> dict[str, object]:
        current = actor(request, "viewer")
        items = [
            {
                "scanId": job.scan_id,
                "scopeId": job.scope.scope_id,
                "target": job.target.value,
                "profileId": job.profile_id,
                "state": str(job.state),
                "createdAt": job.created_at,
                "updatedAt": job.updated_at,
            }
            for job in queue._jobs.values()
            if job.scope.owner_id == current.subject
        ]
        return {"items": items}

    @app.get("/api/v1/intel/schedule")
    async def intel_schedule(request: Request) -> dict[str, object]:
        actor(request, "viewer")
        return intel_scheduler.status()

    @app.post("/api/v1/intel/schedule/run")
    async def run_intel_schedule(request: Request) -> dict[str, object]:
        actor(request, "operator")
        source = request.query_params.get("source")
        if source is not None and source not in {"nvd", "epss", "kev"}:
            raise FeedError("scheduled feed source is not allowlisted")
        selected = [source] if source else None
        return {"results": await asyncio.to_thread(intel_scheduler.run_once, selected)}

    @app.post("/api/v1/guard/inspect")
    async def guard_inspect(
        request: Request, payload: GuardInspectRequest
    ) -> dict[str, object]:
        actor(request, "viewer")
        prompt = PromptInjectionDetector().scan(payload.text)
        pii = PIIScanner().scan(payload.text)
        store.record_guard_event(
            blocked=prompt.blocked,
            reason=prompt.reason,
            pii_blocked=pii.blocked,
        )
        metrics.inc(
            "zerotrace_guard_inspections_total",
            labels={
                "blocked": str(prompt.blocked).lower(),
                "reason": prompt.reason or "none",
            },
        )
        return {
            "blocked": prompt.blocked,
            "reason": prompt.reason,
            "details": prompt.details,
            "pii": {
                "blocked": pii.blocked,
                "reason": pii.reason,
            },
            "mode": "inspect-only",
        }

    return app


def main() -> None:
    configure_json_logging(
        os.environ.get("ZEROTRACE_LOG_LEVEL", "INFO"),
        json_format=os.environ.get("ZEROTRACE_LOG_FORMAT", "text").lower()
        == "json",
    )
    settings = EngineSettings.from_env()
    LOGGER.info("starting live engine on %s:%s", settings.host, settings.port)
    uvicorn.run(
        create_live_engine(settings),
        host=settings.host,
        port=settings.port,
        log_level=os.environ.get("ZEROTRACE_LOG_LEVEL", "info").lower(),
    )


if __name__ == "__main__":
    main()
