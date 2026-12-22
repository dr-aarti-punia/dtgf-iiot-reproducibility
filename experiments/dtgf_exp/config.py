"""Settings, read from environment variables.

Defaults are the host names inside the docker network dtgf-network.
"""
import os
from dataclasses import dataclass, field


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass
class ExpConfig:
    database_url: str = _env(
        "EXP_DATABASE_URL",
        "postgresql://dtgf_user:CHANGE_ME@postgresql:5432/dtgf_db",
    )
    kafka_brokers: str = _env("EXP_KAFKA_BROKERS", "kafka:9092")
    kafka_topic: str = _env("EXP_KAFKA_TOPIC", "trust-evidence-events")
    trust_url: str = _env("EXP_TRUST_URL", "http://trust-service:8001")
    governance_url: str = _env("EXP_GOVERNANCE_URL", "http://governance-engine:8003")
    gateway_url: str = _env("EXP_GATEWAY_URL", "http://api-gateway:80")
    ledger_url: str = _env("EXP_LEDGER_URL", "http://blockchain-connector:8005")
    redis_url: str = _env("EXP_REDIS_URL", "redis://:CHANGE_ME@redis:6379/0")
    jwt_secret: str = _env("EXP_JWT_SECRET", "")  # = PEP_HS256_SECRET of governance-engine

    # mock | fabric | off (off = ignore anchoring)
    ledger_mode: str = _env("LEDGER_MODE", "mock").lower()
    # gateway = through nginx, direct = governance-engine
    pep_route: str = _env("EXP_PEP_ROUTE", "gateway")

    results_dir: str = _env("EXP_RESULTS_DIR", "/results")
    seed: int = int(_env("EXP_SEED", "20261220"))
    repetitions: int = int(_env("EXP_REPETITIONS", "10"))
    trial_timeout_s: float = float(_env("EXP_TRIAL_TIMEOUT_S", "30"))
    ledger_timeout_s: float = float(_env("EXP_LEDGER_TIMEOUT_S", "60"))
    poll_interval_s: float = float(_env("EXP_POLL_INTERVAL_S", "0.02"))
    warmup_evaluations: int = int(_env("EXP_WARMUP_EVALUATIONS", "5"))
    enrolled_hours_ago: float = float(_env("EXP_ENROLLED_HOURS_AGO", "73"))

    # docker container names (fault injection)
    containers: dict = field(default_factory=lambda: {
        "kafka": _env("EXP_C_KAFKA", "dtgf-kafka"),
        "keycloak": _env("EXP_C_KEYCLOAK", "dtgf-keycloak"),
        "redis": _env("EXP_C_REDIS", "dtgf-redis"),
        "governance": _env("EXP_C_GOVERNANCE", "dtgf-governance-engine"),
        "trust": _env("EXP_C_TRUST", "dtgf-trust-service"),
        "ledger": _env("EXP_C_LEDGER", "dtgf-blockchain-connector"),
        "postgresql": _env("EXP_C_POSTGRES", "dtgf-postgresql"),
        "gateway": _env("EXP_C_GATEWAY", "dtgf-api-gateway"),
    })
    # Fabric containers to stop in the ledger fault, comma separated
    fabric_containers: str = _env("EXP_FABRIC_CONTAINERS", "")

    # prefix of test entity names
    entity_prefix: str = _env("EXP_ENTITY_PREFIX", "EXP-")


CFG = ExpConfig()

LEVELS = [
    "FULL_ACCESS",
    "LIMITED_ACCESS",
    "READ_ONLY",
    "ENHANCED_MONITORING",
    "TEMPORARY_REVOCATION",
    "IMMEDIATE_REVOCATION",
]


def rank(level: str) -> int:
    """0 = least restrictive (FULL_ACCESS) ... 5 = IMMEDIATE_REVOCATION."""
    return LEVELS.index(level)
