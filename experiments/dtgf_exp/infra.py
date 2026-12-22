"""Connections to the running system: PostgreSQL, Kafka, HTTP services, Docker."""
from __future__ import annotations

import asyncio
import warnings
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

import asyncpg
import httpx
import jwt as pyjwt
from aiokafka import AIOKafkaProducer

from .config import CFG

warnings.filterwarnings("ignore", message="The HMAC key")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Infra:
    def __init__(self, cfg=CFG):
        self.cfg = cfg
        self.pool: Optional[asyncpg.Pool] = None
        self.producer: Optional[AIOKafkaProducer] = None
        self.http: Optional[httpx.AsyncClient] = None

    async def start(self, kafka: bool = True):
        self.pool = await asyncpg.create_pool(self.cfg.database_url, min_size=2, max_size=20)
        self.http = httpx.AsyncClient(timeout=10.0, limits=httpx.Limits(max_connections=400))
        if kafka:
            await self.start_kafka()

    async def start_kafka(self):
        if self.producer is not None:
            return
        self.producer = AIOKafkaProducer(
            bootstrap_servers=self.cfg.kafka_brokers,
            value_serializer=lambda v: json.dumps(v, default=str).encode("utf-8"),
            acks="all",
            request_timeout_ms=15000,
        )
        await self.producer.start()

    async def stop(self):
        if self.producer:
            try:
                await asyncio.wait_for(self.producer.stop(), 10)
            except Exception:
                pass
        if self.http:
            await self.http.aclose()
        if self.pool:
            await self.pool.close()

    # database
    async def q(self, sql, *a):
        async with self.pool.acquire() as c:
            return await c.fetch(sql, *a)

    async def q1(self, sql, *a):
        async with self.pool.acquire() as c:
            return await c.fetchrow(sql, *a)

    async def x(self, sql, *a):
        async with self.pool.acquire() as c:
            return await c.execute(sql, *a)

    async def db_now(self) -> datetime:
        return (await self.q1("SELECT clock_timestamp() AS t"))["t"]

    # kafka
    async def publish(self, entity_id, event: dict, cert: Optional[str] = None) -> dict:
        """Publish one evidence event in the schema the trust-service consumer reads.
        Returns the payload with the runner's send timestamps."""
        data = json.loads(json.dumps(event.get("event_data", {})).replace("{CERT}", cert or ""))
        data.setdefault("timestamp_occurred", utcnow().isoformat())
        payload = {
            "schema_version": "1.0",
            "event_id": str(uuid.uuid4()),
            "entity_id": str(entity_id),
            "event_type": event["event_type"],
            "event_source": event.get("event_source", "IAM"),
            "trust_dimension": event.get("trust_dimension", "BEHAVIORAL"),
            "trust_impact": float(event.get("trust_impact", 0.0)),
            "event_data": data,
            "producer_service": "dtgf-experiments",
        }
        t_send = utcnow()
        m0 = time.perf_counter()
        await self.producer.send_and_wait(self.cfg.kafka_topic, payload, key=str(entity_id).encode())
        payload["_t_publish"] = t_send
        payload["_t_acked"] = utcnow()
        payload["_publish_ack_ms"] = (time.perf_counter() - m0) * 1000
        return payload

    # tokens and PEP
    def mint_token(self, entity_id, iat: Optional[float] = None) -> tuple[str, str]:
        jti = str(uuid.uuid4())
        now = int(iat if iat is not None else time.time())
        tok = pyjwt.encode({"sub": str(entity_id), "jti": jti, "iat": now, "exp": now + 3600,
                            "scopes": ["experiment"]}, self.cfg.jwt_secret, algorithm="HS256")
        return tok, jti

    def pep_url(self) -> str:
        if self.cfg.pep_route == "direct":
            return f"{self.cfg.governance_url}/governance/auth/verify"
        return f"{self.cfg.gateway_url}/v1/governance/auth/verify"

    async def pep(self, token: str, method: str, path: str) -> tuple[int, float]:
        """One PEP decision. Returns (http status, latency ms). Status -1 = no answer."""
        m0 = time.perf_counter()
        try:
            r = await self.http.get(self.pep_url(), headers={
                "Authorization": f"Bearer {token}",
                "X-Original-Method": method,
                "X-Original-URI": path,
            }, timeout=5.0)
            return r.status_code, (time.perf_counter() - m0) * 1000
        except Exception:
            return -1, (time.perf_counter() - m0) * 1000

    # services
    async def get_json(self, url: str, timeout: float = 5.0):
        try:
            r = await self.http.get(url, timeout=timeout)
            return r.status_code, (r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text)
        except Exception as e:
            return -1, str(e)

    async def recalc(self, entity_id) -> tuple[int, float, Optional[dict]]:
        m0 = time.perf_counter()
        try:
            r = await self.http.post(f"{self.cfg.trust_url}/trust/recalculate",
                                     params={"entity_id": str(entity_id)}, timeout=15.0)
            body = r.json() if r.status_code == 200 else None
            return r.status_code, (time.perf_counter() - m0) * 1000, body
        except Exception:
            return -1, (time.perf_counter() - m0) * 1000, None


# probe requests, see pep.service.ts
PROBES = {
    "read": ("GET", "/v1/trust/score/x"),
    "write": ("POST", "/v1/telemetry/upload"),
    "critical": ("POST", "/v1/policies/x/activate"),
}


def expected_pep(level: Optional[str]) -> dict:
    """Allowed (True) / refused (False) for each probe, given the enforced level."""
    if level is None or level in ("TEMPORARY_REVOCATION", "IMMEDIATE_REVOCATION"):
        return {"read": False, "write": False, "critical": False}
    if level in ("ENHANCED_MONITORING", "READ_ONLY"):
        return {"read": True, "write": False, "critical": False}
    if level == "LIMITED_ACCESS":
        return {"read": True, "write": True, "critical": False}
    return {"read": True, "write": True, "critical": True}


def allowed(status: int) -> Optional[bool]:
    if status == 200:
        return True
    if status in (401, 403):
        return False
    return None  # 5xx or no answer


class DockerCtl:
    """Stop/start containers for fault injection (needs /var/run/docker.sock)."""

    def __init__(self):
        import docker  # only needed for faults
        self.client = docker.from_env()

    def stop(self, name: str):
        self.client.containers.get(name).stop(timeout=5)

    def start(self, name: str):
        self.client.containers.get(name).start()

    def pause(self, name: str):
        self.client.containers.get(name).pause()

    def unpause(self, name: str):
        self.client.containers.get(name).unpause()

    def status(self, name: str) -> str:
        try:
            return self.client.containers.get(name).status
        except Exception as e:
            return f"missing ({e.__class__.__name__})"

    def info(self) -> dict:
        i = self.client.info()
        return {"ncpu": i.get("NCPU"), "mem_total_bytes": i.get("MemTotal"), "os": i.get("OperatingSystem"),
                "kernel": i.get("KernelVersion"), "server_version": i.get("ServerVersion"),
                "architecture": i.get("Architecture")}

    def limits(self, name: str) -> dict:
        try:
            c = self.client.containers.get(name)
            hc = c.attrs.get("HostConfig", {})
            return {"image": c.attrs.get("Config", {}).get("Image"), "status": c.status,
                    "nano_cpus": hc.get("NanoCpus"), "cpu_quota": hc.get("CpuQuota"),
                    "memory_limit_bytes": hc.get("Memory"), "restart": hc.get("RestartPolicy", {}).get("Name")}
        except Exception as e:
            return {"error": str(e)}

    def stats_once(self, name: str) -> dict:
        try:
            s = self.client.containers.get(name).stats(stream=False)
            cpu = s["cpu_stats"]; pre = s["precpu_stats"]
            dc = cpu["cpu_usage"]["total_usage"] - pre["cpu_usage"]["total_usage"]
            ds = cpu.get("system_cpu_usage", 0) - pre.get("system_cpu_usage", 0)
            ncpu = cpu.get("online_cpus") or len(cpu["cpu_usage"].get("percpu_usage") or [1])
            return {"cpu_pct": (dc / ds * ncpu * 100.0) if ds > 0 else None,
                    "mem_bytes": s.get("memory_stats", {}).get("usage")}
        except Exception as e:
            return {"error": str(e)}
