"""Checks to run before any experiment."""
from __future__ import annotations

import asyncio
from pathlib import Path

from aiokafka.admin import AIOKafkaAdminClient, NewTopic

from .config import CFG
from .manifest import check_ledger_mode, ledger_state


async def ensure_topic(partitions: int = 3) -> str:
    admin = AIOKafkaAdminClient(bootstrap_servers=CFG.kafka_brokers)
    await admin.start()
    try:
        topics = await admin.list_topics()
        if CFG.kafka_topic in topics:
            return "exists"
        await admin.create_topics([NewTopic(CFG.kafka_topic, num_partitions=partitions, replication_factor=1)])
        return "created"
    finally:
        await admin.close()


async def bootstrap_base(infra, root: Path, log=print) -> bool:
    """Apply migration 001 and the seeds on an empty database (initdb skips subfolders)."""
    has = await infra.q1("SELECT to_regclass('public.organizations') IS NOT NULL AS ok")
    if has["ok"]:
        return False
    files = [root / "database" / "migrations" / "001_initial_schema.sql"] + \
        sorted((root / "database" / "seeds").glob("*.sql"))
    async with infra.pool.acquire() as c:
        for f in files:
            await c.execute(f.read_text(encoding="utf-8"))
            log(f"  applied {f.relative_to(root)}")
    return True


async def run(infra, root: Path, apply_migrations: bool = False, log=print) -> dict:
    res = {"ok": True, "checks": []}

    def chk(name, ok, detail=""):
        res["checks"].append({"check": name, "ok": bool(ok), "detail": detail})
        res["ok"] &= bool(ok)
        log(f"  [{'OK' if ok else 'FAIL'}] {name} {detail}")

    # database + migration 002
    has = await infra.q1("SELECT to_regclass('public.trust_outbox') IS NOT NULL AS ok")
    if not has["ok"] and apply_migrations:
        sql = (root / "database" / "migrations" / "002_revision_gates_outbox_lifecycle.sql").read_text(encoding="utf-8")
        async with infra.pool.acquire() as c:
            await c.execute(sql)
        has = await infra.q1("SELECT to_regclass('public.trust_outbox') IS NOT NULL AS ok")
        log("  migration 002 applied")
    chk("migration 002 (outbox, lifecycle tables)", has["ok"],
        "" if has["ok"] else "run: python run.py preflight --apply-migrations")
    pol = await infra.q1("SELECT COUNT(*) n FROM policies WHERE is_active=TRUE")
    chk("exactly one active policy", pol["n"] == 1, f"active policies = {pol['n']}")

    # kafka topic
    try:
        st = await ensure_topic()
        chk("kafka topic " + CFG.kafka_topic, True, st)
    except Exception as e:
        chk("kafka topic " + CFG.kafka_topic, False, str(e)[:200])

    # services
    st, th = await infra.get_json(f"{CFG.trust_url}/health")
    chk("trust-service /health", st == 200, "" if st == 200 else str(th)[:200])
    kstate = th.get("dependencies", {}).get("kafka") if isinstance(th, dict) else None
    chk("trust-service Kafka consumer consuming", kstate == "consuming", f"state={kstate}")
    st, gh = await infra.get_json(f"{CFG.governance_url}/health")
    chk("governance-engine /health", st == 200, "" if st == 200 else str(gh)[:200])

    # 403 = unknown entity (expected), 401 = EXP_JWT_SECRET does not match the PEP
    tok, _ = infra.mint_token("00000000-0000-0000-0000-000000000000")
    s, _ = await infra.pep(tok, "GET", "/v1/trust/score/x")
    chk(f"PEP reachable via {CFG.pep_route} and refuses unknown entity", s == 403, f"HTTP {s}")

    # ledger
    if CFG.ledger_mode != "off":
        lst = await ledger_state(infra)
        try:
            note = check_ledger_mode(lst)
            chk(f"ledger mode {CFG.ledger_mode}", True, f"connector fabric_gateway={lst['fabric_gateway']} {note or ''}")
        except Exception as e:
            chk(f"ledger mode {CFG.ledger_mode}", False, str(e))

    # one event through Kafka
    try:
        await infra.start_kafka()
        row = await infra.q1("SELECT entity_id FROM entities WHERE entity_name LIKE $1 AND is_active LIMIT 1",
                             CFG.entity_prefix + "approver-%")
        if row:
            p = await infra.publish(row["entity_id"], {"event_type": "PREFLIGHT_PING", "trust_dimension": "IDENTITY",
                                                       "event_source": "MANUAL", "trust_impact": 0})
            got = None
            for _ in range(150):
                got = await infra.q1("SELECT recorded_at FROM trust_events WHERE event_id=$1::uuid", p["event_id"])
                if got:
                    break
                await asyncio.sleep(0.1)
            chk("Kafka -> trust_events smoke test", got is not None,
                f"{(got['recorded_at'] - p['_t_publish']).total_seconds() * 1000:.0f} ms" if got else "not ingested in 15 s")
    except Exception as e:
        chk("Kafka -> trust_events smoke test", False, str(e)[:200])
    return res
