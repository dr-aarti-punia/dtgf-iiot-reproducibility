"""Run manifest (R2.13 / R1.11 reproducibility): hardware, container limits,
service health, ledger mode, parameters, code fingerprints, fixture settings."""
from __future__ import annotations

import hashlib
import os
import platform
from pathlib import Path

from .config import CFG
from .infra import Infra, utcnow

CODE_FILES = [
    "services/trust-service/app/config.py",
    "services/trust-service/app/modules/trust_aggregator.py",
    "services/trust-service/app/modules/behavioral_trust.py",
    "services/trust-service/app/modules/contextual_trust.py",
    "services/trust-service/app/modules/historical_trust.py",
    "services/trust-service/app/modules/identity_trust.py",
    "services/trust-service/app/modules/gates.py",
    "services/trust-service/app/services/kafka_consumer.py",
    "services/trust-service/app/services/outbox_relay.py",
    "services/governance-engine/src/governance.service.ts",
    "services/governance-engine/src/lifecycle.ts",
    "services/governance-engine/src/pep.service.ts",
    "services/governance-engine/src/token-verifier.ts",
    "services/governance-engine/src/resilience.service.ts",
    "database/migrations/003_contextual_penalty.sql",
    "services/blockchain-connector/src/blockchain.service.ts",
    "services/api-gateway/nginx.conf",
]
REVISION_ENV = [
    "GATES_ENABLED", "ONBOARDING_GATE_ENABLED", "HIST_TIME_AWARE", "EMA_LAMBDA", "DECAY_LAMBDA_PER_DAY",
    "EVIDENCE_WINDOW_DAYS", "ONBOARD_MIN_EVALUATIONS", "ONBOARD_MIN_HOURS", "CERT_GRACE_DAYS",
    "TEMP_REVOKE_COOLDOWN_MINUTES", "RECOVERY_CONSECUTIVE", "BLOCKED_REEVAL_SECONDS", "MOCK_LEDGER",
]


def code_fingerprints(root: Path) -> dict:
    out = {}
    for rel in CODE_FILES:
        p = root / rel
        out[rel] = hashlib.md5(p.read_bytes()).hexdigest() if p.exists() else None
    return out


class LedgerModeError(RuntimeError):
    pass


async def ledger_state(infra: Infra) -> dict:
    st, body = await infra.get_json(f"{CFG.ledger_url}/health")
    gw = None
    if isinstance(body, dict):
        gw = (body.get("details") or body).get("fabric_gateway") if isinstance(body.get("details") or body, dict) else None
        if gw is None:
            for v in body.values():
                if isinstance(v, dict) and "fabric_gateway" in v:
                    gw = v["fabric_gateway"]
    return {"http": st, "fabric_gateway": gw, "raw": body if isinstance(body, dict) else str(body)[:300]}


def check_ledger_mode(state: dict):
    mode = CFG.ledger_mode
    gw = state.get("fabric_gateway")
    if mode in ("mock", "fabric") and state.get("http") != 200:
        raise LedgerModeError(
            f"blockchain-connector not reachable at {CFG.ledger_url} (HTTP {state.get('http')}): every decision "
            "would be marked COMMITTED_MOCK. Start the connector or run with LEDGER_MODE=off.")
    if mode == "fabric" and gw != "connected":
        raise LedgerModeError(
            f"LEDGER_MODE=fabric but blockchain-connector reports fabric_gateway={gw!r} "
            "(in-memory fallback or not reachable). Fix the Fabric connection or run with LEDGER_MODE=mock.")
    if mode == "mock" and gw == "connected":
        return "note: connector is connected to Fabric although LEDGER_MODE=mock"
    return None


async def build(infra: Infra, root: Path, docker=None, extra: dict | None = None) -> dict:
    m = {
        "created_at": utcnow().isoformat(),
        "runner": {"python": platform.python_version(), "platform": platform.platform()},
        "config": {k: v for k, v in CFG.__dict__.items() if k not in ("jwt_secret", "database_url", "redis_url")},
        "fixture": {
            "fresh_entity_per_trial": True,
            "enrolled_hours_ago": CFG.enrolled_hours_ago,
            "warmup_real_evaluations": CFG.warmup_evaluations + 1,
            "note": "Entity enrolment date is set in the past so the 72 h onboarding window is satisfied; "
                    "the qualifying evaluations themselves are real evaluations of the running trust service.",
        },
        "code_md5": code_fingerprints(root),
        "runner_env_revision_params": {k: os.environ.get(k) for k in REVISION_ENV if os.environ.get(k) is not None},
    }
    pol = await infra.q1("SELECT policy_id, policy_name, policy_version, weight_identity, weight_behavioral, "
                         "weight_contextual, weight_historical, threshold_full_access, threshold_limited, "
                         "threshold_read_only, threshold_monitoring, threshold_temp_revoke FROM policies "
                         "WHERE is_active = TRUE LIMIT 1")
    m["active_policy"] = {k: (str(v) if k == "policy_id" else (float(v) if hasattr(v, "as_integer_ratio") or
                                                               type(v).__name__ == "Decimal" else v))
                          for k, v in (pol.items() if pol else [])}
    st, th = await infra.get_json(f"{CFG.trust_url}/health")
    m["trust_service_health"] = th
    st, gh = await infra.get_json(f"{CFG.governance_url}/health")
    m["governance_health"] = gh
    m["ledger"] = await ledger_state(infra)
    m["ledger"]["mode_requested"] = CFG.ledger_mode
    pg = await infra.q1("SELECT version() v")
    m["postgresql"] = pg["v"]
    if docker is not None:
        try:
            m["docker_host"] = docker.info()
            m["containers"] = {k: docker.limits(n) for k, n in CFG.containers.items()}
        except Exception as e:
            m["docker_host"] = {"error": str(e)}
    else:
        m["docker_host"] = "docker socket not mounted: fill hardware by hand (see README)"
    if extra:
        m.update(extra)
    return m
