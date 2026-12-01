"""Fail-closed production configuration for the live engine."""

from __future__ import annotations

import pytest

from scripts.live_engine import DEFAULT_API_KEY, EngineSettings


def _clear(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "ZEROTRACE_ENV",
        "ZEROTRACE_ENGINE_API_KEY",
        "ZEROTRACE_ENGINE_AUTH_SECRET",
        "DATABASE_URL",
        "ZEROTRACE_ENGINE_PORT",
        "ZEROTRACE_TARGET_ALLOWLIST",
        "ZEROTRACE_TARGET_DENYLIST",
        "ZEROTRACE_NMAP_MIN_VERSION",
        "ZEROTRACE_NMAP_EXPECTED_VERSION",
        "ZEROTRACE_SUBFINDER_MIN_VERSION",
        "ZEROTRACE_SUBFINDER_EXPECTED_VERSION",
        "ZEROTRACE_INTEL_SCHEDULE_ENABLED",
        "ZEROTRACE_INTEL_INITIAL_DELAY_SECONDS",
        "ZEROTRACE_SCAN_MAX_QUEUE_DEPTH",
        "ZEROTRACE_SCAN_TARGET_COOLDOWN_SECONDS",
        "ZEROTRACE_SCAN_MAX_CONCURRENT_RUNS",
        "ZEROTRACE_SCAN_MAX_RETRIES",
        "ZEROTRACE_POSTGRES_POOL_MIN_SIZE",
        "ZEROTRACE_POSTGRES_POOL_MAX_SIZE",
        "ZEROTRACE_TLS_PORT",
    ):
        monkeypatch.delenv(name, raising=False)


def test_production_engine_rejects_missing_secrets_and_database(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear(monkeypatch)
    monkeypatch.setenv("ZEROTRACE_ENV", "production")

    with pytest.raises(ValueError) as error:
        EngineSettings.from_env()

    message = str(error.value)
    assert "ZEROTRACE_ENGINE_API_KEY" in message
    assert "ZEROTRACE_ENGINE_AUTH_SECRET" in message
    assert "DATABASE_URL" in message


def test_production_engine_rejects_demo_default_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear(monkeypatch)
    monkeypatch.setenv("ZEROTRACE_ENV", "production")
    monkeypatch.setenv("ZEROTRACE_ENGINE_API_KEY", DEFAULT_API_KEY)
    monkeypatch.setenv("ZEROTRACE_ENGINE_AUTH_SECRET", "s" * 32)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db.example/zt")

    with pytest.raises(ValueError, match="local demo default"):
        EngineSettings.from_env()


def test_production_engine_accepts_postgres_and_explicit_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear(monkeypatch)
    monkeypatch.setenv("ZEROTRACE_ENV", "production")
    monkeypatch.setenv("ZEROTRACE_ENGINE_API_KEY", "k" * 32)
    monkeypatch.setenv("ZEROTRACE_ENGINE_AUTH_SECRET", "s" * 32)
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql+psycopg://user:pass@db.example/zt"
    )

    settings = EngineSettings.from_env()

    assert settings.api_key == "k" * 32
    assert settings.auth_secret == b"s" * 32
    assert settings.database_url == "postgresql://user:pass@db.example/zt"


def test_development_engine_keeps_local_demo_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear(monkeypatch)

    settings = EngineSettings.from_env()

    assert settings.api_key == DEFAULT_API_KEY
    assert len(settings.auth_secret) >= 32
    assert settings.database_url == ""


def test_scope_request_accepts_five_default_profiles() -> None:
    from app.recon_api import ScopeRequest

    req = ScopeRequest(
        scopeId="scope-5",
        targets=("lab.example.test",),
        environment="synthetic",
        profiles=(
            "service_inventory_v1",
            "passive_subdomain_v1",
            "tls_metadata_v1",
            "synthetic_inventory_v1",
            "web_exposure_v1",
        ),
    )
    assert len(req.profiles) == 5


def test_scanner_config_store_round_trips_script_and_validates_args(tmp_path) -> None:
    from app.scanner_config import ScannerConfigStore
    from app.scanner_config_api import validate_scanner_args

    store = ScannerConfigStore(tmp_path / "scanner-config.json")
    store.save(
        {
            "nmap": {
                "enabled": True,
                "args": "-sV --version-light",
                "script": "print('hello')",
            }
        }
    )
    loaded = store.load()
    assert loaded["nmap"]["enabled"] is True
    assert loaded["nmap"]["args"] == "-sV --version-light"
    assert loaded["nmap"]["script"] == "print('hello')"

    with pytest.raises(ValueError):
        validate_scanner_args("nmap", "-sV -oN /tmp/evil.txt")
    with pytest.raises(ValueError):
        validate_scanner_args("nmap", "-sV; whoami")


def test_live_store_save_intel_findings_preserves_facts(tmp_path) -> None:
    from datetime import date, datetime, timezone
    from app.intel import PriorityResult, ServiceFinding, VulnerabilityFact
    from app.intel_feeds import EpssRecord, KevRecord
    from app.live_store import LiveStore

    store = LiveStore(tmp_path / "live.sqlite3")
    fact = VulnerabilityFact(
        cve_id="CVE-2025-0001",
        source="nvd",
        source_record_id="CVE-2025-0001",
        source_revision="nvd-1",
        summary="Fact",
        cpe_names=("cpe:2.3:a:nginx:nginx:1.25.0:*:*:*:*:*:*:*",),
        cvss_score=9.8,
        epss_score=0.5,
        kev=True,
        published_at=datetime(2025, 1, 1, tzinfo=timezone.utc),
        modified_at=datetime(2025, 1, 2, tzinfo=timezone.utc),
        retrieved_at=datetime(2025, 1, 3, tzinfo=timezone.utc),
        schema_version=1,
        payload_digest="a" * 64,
        epss_score_date=date(2025, 1, 3),
        kev_due_date=date(2025, 2, 1),
    )
    store.save_intel_state(
        facts=(fact,),
        epss_records=(EpssRecord("CVE-2025-0001", 0.5, date(2025, 1, 3)),),
        kev_records=(KevRecord("CVE-2025-0001", date(2025, 1, 1), date(2025, 2, 1), False),),
        ingestions={},
        idempotency={},
    )
    finding = ServiceFinding(
        service_id="scope:lab.example.test:tcp:443",
        asset_id="lab.example.test",
        cve_id="CVE-2025-0001",
        match_method="cpe",
        confidence=1.0,
        evidence=("cpe",),
        freshness="fresh",
        priority=PriorityResult(
            formula_version="v1",
            score=90.0,
            inputs={"cvss": 0.98, "epss": 0.5, "kev": 1.0},
            missing=(),
            confidence=1.0,
        ),
    )
    store.save_intel_findings((finding,), ())
    loaded = store.load_intel_state()
    assert len(loaded["facts"]) == 1
    assert len(loaded["findings"]) == 1
    assert loaded["findings"][0].cve_id == "CVE-2025-0001"


def test_readiness_payload_handles_incomplete_intel_with_persisted_findings(tmp_path) -> None:
    from app.intel import PriorityResult, ServiceFinding
    from app.intel_api import InMemoryIntelRepository
    from app.live_store import LiveStore
    from app.recon import InMemoryReconRepository, ReconEngine
    from app.recon_api import ReconQueue
    from scripts.live_engine import _readiness_payload

    recon_repo = InMemoryReconRepository()
    queue = ReconQueue(ReconEngine(recon_repo, {}), recon_repo)
    intel_repo = InMemoryIntelRepository()
    intel_repo.findings["s:CVE-1"] = ServiceFinding(
        service_id="s",
        asset_id="orphan.example.test",
        cve_id="CVE-1",
        match_method="cpe",
        confidence=1.0,
        evidence=("cpe",),
        freshness="fresh",
        priority=PriorityResult(
            formula_version="v1",
            score=80.0,
            inputs={"cvss": 0.8, "epss": 0.2, "kev": 0.0},
            missing=(),
            confidence=1.0,
        ),
    )
    store = LiveStore(tmp_path / "live.sqlite3")
    payload = _readiness_payload(queue, intel_repo, store)
    assert payload["readiness"] == "incomplete"
    assert "VUI" in payload["unknownComponents"]
