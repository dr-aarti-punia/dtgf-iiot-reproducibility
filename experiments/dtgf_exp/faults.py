"""Fault injection (needs the docker socket).

Faults: kafka, keycloak, redis, governance, ledger and trust stop a container for
outage_s and start it again. 'ledger' also stops EXP_FABRIC_CONTAINERS when
LEDGER_MODE=fabric. 'delay' sends events 10 min, 2 h and 26 h late. 'none' is the
control run.

Each run uses 4 new entities, probed every 0.25 s with their old token. One second
after the fault, attack evidence is sent for entities 0-1 and benign evidence for
2-3; failed publishes are retried. After the fault is removed we wait up to 180 s
until all events are ingested, no hand-off is pending and computed == enforced.

  stale_unsafe        probes after the attack that were still allowed although the
                      final level refuses them
  unavailable         probes with an error, 5xx or no answer
  missed_events       acked by Kafka but not in trust_events after recovery
  inconsistent_end    entities with computed != enforced at the end
  recovered_handoffs  outbox rows delivered after more than one attempt
  recovery_ms         fault removed -> consistent again
"""
from __future__ import annotations

import asyncio
import time
from datetime import timedelta
from pathlib import Path

from . import stats
from .config import CFG, rank
from .infra import PROBES, allowed, expected_pep, utcnow
from .pipeline import ms
from .report_util import jdump, write_csv, write_json

ATTACKS = [
    [{"event_type": "UNAUTHORIZED_ACCESS", "event_source": "FIREWALL", "trust_dimension": "BEHAVIORAL",
      "trust_impact": -30},
     {"event_type": "DATA_EXFILTRATION_INDICATOR", "event_source": "SIEM", "trust_dimension": "BEHAVIORAL",
      "trust_impact": -50}],
    [{"event_type": "SUSPICIOUS_LOGIN", "event_source": "SIEM", "trust_dimension": "BEHAVIORAL", "trust_impact": -30},
     {"event_type": "LOCATION_ANOMALY", "event_source": "VPN", "trust_dimension": "CONTEXTUAL", "trust_impact": -20,
      "event_data": {"device_id": "LAPTOP-X", "is_vpn": False, "location": "Bucharest, Romania",
                     "request_time": "2026-12-21T02:40:00+05:30"}},
     {"event_type": "UNAUTHORIZED_ACCESS", "event_source": "FIREWALL", "trust_dimension": "BEHAVIORAL",
      "trust_impact": -30}],
]
BENIGN = [{"event_type": "LOGIN_SUCCESS", "event_source": "IAM", "trust_dimension": "BEHAVIORAL", "trust_impact": 0},
          {"event_type": "NORMAL_OPERATION", "event_source": "IIOT", "trust_dimension": "CONTEXTUAL",
           "trust_impact": 0, "event_data": {"device_id": "{CERT}", "is_vpn": True, "location": "Pune, India",
                                             "request_time": "2026-12-21T10:15:00+05:30"}}]
FAULTS = ["none", "kafka", "redis", "keycloak", "governance", "ledger", "trust", "delay"]


async def _publish_retry(infra, eid, ev, cert, deadline_s=240):
    t0 = time.monotonic()
    attempts = 0
    while time.monotonic() - t0 < deadline_s:
        attempts += 1
        try:
            p = await asyncio.wait_for(infra.publish(eid, ev, cert=cert), 6)
            p["_attempts"] = attempts
            p["_blocked_s"] = time.monotonic() - t0 - (p["_publish_ack_ms"] / 1000)
            return p
        except Exception:
            await asyncio.sleep(1.0)
            if infra.producer is not None and attempts % 5 == 0:
                try:   # reconnect
                    await asyncio.wait_for(infra.producer.stop(), 5)
                except Exception:
                    pass
                infra.producer = None
                try:
                    await infra.start_kafka()
                except Exception:
                    infra.producer = None
    return None


async def _wait_healthy(infra, fault: str, timeout=120):
    url = {"governance": f"{CFG.governance_url}/health", "trust": f"{CFG.trust_url}/health",
           "ledger": f"{CFG.ledger_url}/health"}.get(fault)
    t0 = time.monotonic()
    while url and time.monotonic() - t0 < timeout:
        st, _ = await infra.get_json(url, timeout=2)
        if st == 200:
            return True
        await asyncio.sleep(0.5)
    return url is None


async def one(infra, pop, dk, fault: str, outage_s: float, rep: int) -> dict:
    rec = {"fault": fault, "rep": rep, "outage_s": outage_s if fault != "delay" else 0}
    subs = []
    for i in range(4):
        s = await pop.new_subject({"org": "factory", "entity_type": "HUMAN"})
        await pop.warm_up(s["entity_id"])
        subs.append(s)
    toks = {s["entity_id"]: infra.mint_token(s["entity_id"])[0] for s in subs}
    probes = {s["entity_id"]: [] for s in subs}
    stop = False

    async def prober(eid):
        while not stop:
            res = await asyncio.gather(*[infra.pep(toks[eid], m, p) for m, p in PROBES.values()])
            probes[eid].append((utcnow(), {k: s for k, (s, _) in zip(PROBES, res)}))
            await asyncio.sleep(0.25)

    ptasks = [asyncio.create_task(prober(s["entity_id"])) for s in subs]
    await asyncio.sleep(1.0)

    names = [CFG.containers[fault]] if fault not in ("delay", "none") else []
    names = [n for n in names if n and n.lower() != "none"]   # none = connector runs outside Docker
    if fault == "ledger" and CFG.ledger_mode == "fabric" and CFG.fabric_containers:
        names += [c.strip() for c in CFG.fabric_containers.split(",") if c.strip()]
    if fault == "ledger" and not names:
        raise RuntimeError("ledger fault has nothing to stop: connector is outside Docker (EXP_C_LEDGER=none); "
                           "set EXP_FABRIC_CONTAINERS (peers/orderer) or skip with --only")
    t_f = utcnow()
    for n in names:
        dk.stop(n)
    rec["containers_stopped"] = names
    await asyncio.sleep(1.0)

    published, t_attack = [], {}

    async def feed(i, s):
        evs = ATTACKS[i] if i < 2 else BENIGN
        for ev in evs:
            ev = dict(ev)
            if fault == "delay":
                lag = [timedelta(minutes=10), timedelta(hours=2), timedelta(hours=26)][len(published) % 3]
                ev["event_data"] = {**ev.get("event_data", {}),
                                    "timestamp_occurred": (utcnow() - lag).isoformat()}
            p = await _publish_retry(infra, s["entity_id"], ev, s["certificate_id"])
            if p:
                published.append({"entity_id": s["entity_id"], **p})
                t_attack.setdefault(s["entity_id"], p["_t_publish"])
            await asyncio.sleep(0.3)

    feeders = [asyncio.create_task(feed(i, s)) for i, s in enumerate(subs)]
    if names:
        await asyncio.sleep(max(0.0, outage_s - 1.0))
        t_r = utcnow()
        for n in names:
            dk.start(n)
        await _wait_healthy(infra, fault)
    else:
        t_r = utcnow()
    await asyncio.gather(*feeders)
    rec["publish_failed_attempts"] = sum(p["_attempts"] - 1 for p in published)
    rec["publish_blocked_s_max"] = max([p["_blocked_s"] for p in published] or [0])

    # wait until consistent
    eids = [s["entity_id"] for s in subs]
    ids = [p["event_id"] for p in published]
    t_rec = None
    t0 = time.monotonic()
    while time.monotonic() - t0 < 180:
        ing = (await infra.q1("SELECT COUNT(*) n FROM trust_events WHERE event_id = ANY($1::uuid[])", ids))["n"]
        pend = (await infra.q1("SELECT COUNT(*) n FROM trust_outbox WHERE entity_id = ANY($1::uuid[]) "
                               "AND status='PENDING'", eids))["n"]
        cons = 0
        for e in eids:
            c = await infra.q1("SELECT authorization_level FROM trust_scores WHERE entity_id=$1 "
                               "ORDER BY calculated_at DESC LIMIT 1", e)
            a = await infra.q1("SELECT authorization_level FROM active_authorizations WHERE entity_id=$1", e)
            cons += bool(c and a and c["authorization_level"] == a["authorization_level"])
        if ing == len(ids) and pend == 0 and cons == len(eids):
            t_rec = utcnow()
            break
        await asyncio.sleep(0.2)
    await asyncio.sleep(1.0)
    stop = True
    await asyncio.gather(*ptasks)
    rec["recovery_ms"] = ms(t_r, t_rec) if names else ms(t_f, t_rec)
    rec["recovered"] = t_rec is not None

    final = {}
    for e in eids:
        a = await infra.q1("SELECT authorization_level FROM active_authorizations WHERE entity_id=$1", e)
        c = await infra.q1("SELECT authorization_level FROM trust_scores WHERE entity_id=$1 ORDER BY calculated_at "
                           "DESC LIMIT 1", e)
        final[e] = (c and c["authorization_level"], a and a["authorization_level"])
    unsafe = unavailable = total = 0
    exposure = []   # per attacked entity: last unsafe probe - attack publish (ms)
    for e, tl in probes.items():
        last_unsafe = None
        exp = expected_pep(final[e][1])
        ta = t_attack.get(e)
        for t, st in tl:
            if t < t_f or (t_rec and t > t_rec):
                continue
            total += 1
            if any(allowed(v) is None for v in st.values()):
                unavailable += 1
            elif ta and t >= ta and any(allowed(st[k]) is True and exp[k] is False for k in PROBES):
                unsafe += 1
                last_unsafe = t
        if e in t_attack and any(exp[k] is False for k in PROBES) and rank(final[e][1] or "FULL_ACCESS") > 0:
            exposure.append(ms(t_attack[e], last_unsafe) if last_unsafe else 0.0)
    rec["access_kept_after_attack_ms"] = exposure
    rec["probes_in_fault_window"] = total
    rec["stale_unsafe_probes"] = unsafe
    rec["unavailable_probes"] = unavailable
    rec["events_acked"] = len(ids)
    rec["missed_events"] = len(ids) - (await infra.q1("SELECT COUNT(*) n FROM trust_events WHERE event_id = "
                                                      "ANY($1::uuid[])", ids))["n"]
    rec["inconsistent_end"] = sum(1 for c, a in final.values() if c != a)
    rec["final_levels"] = {str(k)[:8]: v for k, v in final.items()}
    rec["recovered_handoffs"] = (await infra.q1(
        "SELECT COUNT(*) n FROM trust_outbox WHERE entity_id = ANY($1::uuid[]) AND status='SENT' AND attempts > 1",
        eids))["n"]
    rec["dead_handoffs"] = (await infra.q1(
        "SELECT COUNT(*) n FROM trust_outbox WHERE entity_id = ANY($1::uuid[]) AND status='DEAD'", eids))["n"]
    led = await infra.q("SELECT blockchain_status s, COUNT(*) n FROM governance_decisions WHERE entity_id = "
                        "ANY($1::uuid[]) AND decided_at >= $2 GROUP BY 1", eids, t_f)
    rec["ledger_status_after"] = {r["s"]: r["n"] for r in led}
    rec["attack_entities_restricted"] = sum(1 for s in subs[:2] if final[s["entity_id"]][1] and
                                            rank(final[s["entity_id"]][1]) > 0)
    for e in eids:
        await pop.retire(e)
    return rec


async def run(infra, pop, dk, outdir: Path, only=None, reps: int = 3, outage_s: float = 20.0) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    rows = []
    with open(outdir / "faults.jsonl", "w", encoding="utf-8") as fh:
        for fault in (only or FAULTS):
            for rep in range(1, reps + 1):
                try:
                    r = await one(infra, pop, dk, fault, outage_s, rep)
                except Exception as e:
                    r = {"fault": fault, "rep": rep, "error": f"{e.__class__.__name__}: {e}"[:300]}
                    # restart whatever was stopped
                    try:
                        if fault in CFG.containers and CFG.containers[fault].lower() not in ("", "none"):
                            dk.start(CFG.containers[fault])
                        if fault == "ledger" and CFG.ledger_mode == "fabric":
                            for c in [c.strip() for c in CFG.fabric_containers.split(",") if c.strip()]:
                                dk.start(c)
                    except Exception:
                        pass
                rows.append(r)
                fh.write(jdump(r) + "\n")
                fh.flush()
                print(f"  {fault} rep {rep}: recovered={r.get('recovered')} recovery_ms={r.get('recovery_ms')} "
                      f"unsafe={r.get('stale_unsafe_probes')} unavailable={r.get('unavailable_probes')} "
                      f"missed={r.get('missed_events')} {r.get('error', '')}")
    write_csv(outdir / "faults.csv", rows)
    summ = {}
    for f in sorted({r["fault"] for r in rows}):
        rs = [r for r in rows if r["fault"] == f and "error" not in r]
        tot = sum(r["probes_in_fault_window"] for r in rs)
        summ[f] = {
            "runs": len(rs), "errors": sum(1 for r in rows if r["fault"] == f and "error" in r),
            "recovered_runs": sum(r["recovered"] for r in rs),
            "recovery_ms": stats.summarize([r["recovery_ms"] for r in rs]),
            "access_kept_after_attack_ms": stats.summarize([x for r in rs for x in r["access_kept_after_attack_ms"]]),
            "stale_unsafe_share": stats.wilson(sum(r["stale_unsafe_probes"] for r in rs), tot),
            "unavailable_share": stats.wilson(sum(r["unavailable_probes"] for r in rs), tot),
            "missed_events": sum(r["missed_events"] for r in rs),
            "events_acked": sum(r["events_acked"] for r in rs),
            "inconsistent_end": sum(r["inconsistent_end"] for r in rs),
            "recovered_handoffs": sum(r["recovered_handoffs"] for r in rs),
            "dead_handoffs": sum(r["dead_handoffs"] for r in rs),
            "ledger_status_after": _sumdict([r["ledger_status_after"] for r in rs]),
            "publish_blocked_s_max": max([r["publish_blocked_s_max"] for r in rs] or [0]),
        }
    write_json(outdir / "faults_summary.json", summ)
    return {f: (v["recovered_runs"], v["runs"]) for f, v in summ.items()}


def _sumdict(ds):
    out = {}
    for d in ds:
        for k, v in d.items():
            out[k] = out.get(k, 0) + v
    return out
