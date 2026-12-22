"""Load test with a latency breakdown per stage.

Each of N workers has its own entity and loops: publish, wait for the evaluation,
sleep 100 ms. Every 2nd event toggles MFA, so the level alternates between
FULL_ACCESS and LIMITED_ACCESS and causes a decision. The warm-up is discarded.

  S1 ingest    publish -> trust_events.recorded_at
  S2 evaluate  recorded_at -> trust_outbox.created_at
  S3 decide    outbox.created_at -> governance_processed_events.processed_at
  S4 enforce   publish -> first PEP answer with the new level (worker 0 only)
  S5 anchor    decision -> blockchain_status leaves PENDING (polled every 100 ms)

At the same concurrency, _micro() times trust recalculation, PEP decisions and
ledger submits on their own.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from pathlib import Path

from . import stats
from .config import CFG
from .infra import utcnow
from .pipeline import Prober, ms
from .report_util import write_csv, write_json

TOGGLE = {"event_type": "IDENTITY_ATTRIBUTE_CHANGE", "trust_dimension": "IDENTITY", "event_source": "IAM",
          "trust_impact": 0}
NORMAL = {"event_type": "NORMAL_OPERATION", "trust_dimension": "CONTEXTUAL", "event_source": "IIOT",
          "trust_impact": 0, "event_data": {"device_id": "{CERT}", "is_vpn": True, "location": "Pune, India",
                                            "request_time": "2026-12-21T10:15:00+05:30"}}


async def _worker(infra, pop, subj, stop_at, sent, probe: Prober | None):
    eid = subj["entity_id"]
    mfa = True
    k = 0
    while time.monotonic() < stop_at:
        k += 1
        if k % 2 == 0:
            mfa = not mfa
            await infra.x("UPDATE entities SET mfa_enabled=$2 WHERE entity_id=$1", eid, mfa)
            ev = TOGGLE
        else:
            ev = NORMAL
        p = await infra.publish(eid, ev, cert=subj["certificate_id"])
        sent.append({"event_id": p["event_id"], "t_publish": p["_t_publish"], "entity_id": eid,
                     "toggle": ev is TOGGLE, "probed": probe is not None})
        t0 = time.monotonic()
        while time.monotonic() - t0 < 30:
            r = await infra.q1("SELECT 1 FROM trust_scores WHERE trigger_event_id=$1::uuid", p["event_id"])
            if r:
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.1)


async def _collect(infra, sent: list[dict]) -> list[dict]:
    ids = [s["event_id"] for s in sent]
    rows = await infra.q(
        """SELECT e.event_id, e.recorded_at, s.calculated_at, o.created_at AS outbox_at, o.sent_at,
                  g.processed_at, g.decision_id, g.outcome
           FROM trust_events e
           LEFT JOIN trust_scores s ON s.trigger_event_id = e.event_id
           LEFT JOIN trust_outbox o ON o.score_id = s.score_id
           LEFT JOIN governance_processed_events g ON g.idempotency_key = o.outbox_id
           WHERE e.event_id = ANY($1::uuid[])""", ids)
    by = {str(r["event_id"]): r for r in rows}
    out = []
    for s in sent:
        r = by.get(s["event_id"])
        d = {"event_id": s["event_id"], "toggle": s["toggle"], "t_publish": s["t_publish"]}
        if r:
            d.update({"S1_ingest_ms": ms(s["t_publish"], r["recorded_at"]),
                      "S2a_queue_to_eval_start_ms": ms(r["recorded_at"], r["calculated_at"]),
                      "S2_evaluate_commit_ms": ms(r["recorded_at"], r["outbox_at"]) if r["outbox_at"] else None,
                      "S3_handoff_decide_ms": ms(r["outbox_at"], r["processed_at"]),
                      "decision_id": r["decision_id"], "outcome": r["outcome"],
                      "processed_at": r["processed_at"], "calculated_at": r["calculated_at"],
                      "event_to_decision_ms": ms(s["t_publish"], r["processed_at"])})
        out.append(d)
    return out


class _LedgerPoll:
    def __init__(self, infra, eids):
        self.infra, self.eids, self.seen, self.stop = infra, eids, {}, False

    async def run(self):
        while not self.stop:
            rows = await self.infra.q("SELECT decision_id, decided_at, blockchain_status FROM governance_decisions "
                                      "WHERE entity_id = ANY($1::uuid[]) AND blockchain_status <> 'PENDING'",
                                      self.eids)
            now = utcnow()
            for r in rows:
                self.seen.setdefault(r["decision_id"], (r["blockchain_status"], now, r["decided_at"]))
            await asyncio.sleep(0.1)


async def _micro(infra, n: int, eids: list) -> dict:
    """Parallel micro-benchmarks at concurrency n."""
    out = {}
    res = await asyncio.gather(*[infra.recalc(eids[i % len(eids)]) for i in range(n)])
    out["fresh_trust_computation_ms"] = [m for s, m, _ in res if s == 200]
    out["fresh_trust_computation_errors"] = sum(1 for s, _, _ in res if s != 200)
    tok = infra.mint_token(eids[0])[0]
    res = await asyncio.gather(*[infra.pep(tok, "GET", "/v1/trust/score/x") for _ in range(n)])
    out["pep_decision_ms"] = [m for s, m in res if s in (200, 401, 403)]
    out["pep_errors"] = sum(1 for s, _ in res if s not in (200, 401, 403))
    if CFG.ledger_mode != "off":
        async def submit():
            body = {"decisionId": str(uuid.uuid4()), "entityId": str(eids[0]), "previousAuthLevel": "FULL_ACCESS",
                    "newAuthLevel": "LIMITED_ACCESS", "trustScore": 70.0, "reason": "load-test micro-benchmark",
                    "timestamp": utcnow().isoformat()}
            m0 = time.perf_counter()
            try:
                r = await infra.http.post(f"{CFG.ledger_url}/blockchain/record", json=body, timeout=70)
                return r.status_code, (time.perf_counter() - m0) * 1000
            except Exception:
                return -1, (time.perf_counter() - m0) * 1000
        res = await asyncio.gather(*[submit() for _ in range(n)])
        out["ledger_submit_commit_ms"] = [m for s, m in res if s in (200, 201)]
        out["ledger_errors"] = sum(1 for s, _ in res if s not in (200, 201))
    return out


async def run(infra, pop, outdir: Path, levels: list[int], reps: int = 3, docker=None, duration_s: float = 30.0,
              warmup_s: float = 5.0) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    stage_rows, thr_rows, micro_rows, res_rows = [], [], [], []
    for n in levels:
        for rep in range(1, reps + 1):
            subs = []
            for _ in range(n):
                s = await pop.new_subject({"org": "factory", "entity_type": "HUMAN"})
                await pop.warm_up(s["entity_id"])
                subs.append(s)
            eids = [s["entity_id"] for s in subs]
            tok = infra.mint_token(eids[0])[0]
            probe = Prober(infra, tok, 0.05)
            led = _LedgerPoll(infra, eids)
            led_task = asyncio.create_task(led.run())
            probe.start()
            sent: list[dict] = []
            t_start = time.monotonic()
            stop_at = t_start + warmup_s + duration_s
            w_from = utcnow()
            await asyncio.gather(*[_worker(infra, pop, s, stop_at, sent, probe if i == 0 else None)
                                   for i, s in enumerate(subs)])
            w_to = utcnow()
            # one sample per container
            if docker is not None:
                for key in ("trust", "governance", "postgresql", "kafka", "ledger"):
                    st = docker.stats_once(CFG.containers[key])
                    res_rows.append({"level": n, "rep": rep, "container": key, **st})
            await asyncio.sleep(2.0)       # let the last hand-offs finish
            await probe.stop()
            evs = await _collect(infra, sent)
            # discard warm-up
            t_meas = w_from.timestamp() + warmup_s
            meas = [e for e in evs if e["t_publish"].timestamp() >= t_meas]
            # S4 from the probe timeline of worker 0
            s4 = []
            tl = probe.timeline
            for e in [x for x in sent if x["probed"] and x["toggle"] and x["t_publish"].timestamp() >= t_meas]:
                before = next((o for t, o, _ in reversed(tl) if t <= e["t_publish"]), None)
                if before is None:
                    continue
                after = next((t for t, o, _ in tl if t > e["t_publish"] and o.get("critical") != before.get("critical")),
                             None)
                s4.append(ms(e["t_publish"], after))
            # ledger
            await asyncio.sleep(1.0)
            led.stop = True
            await led_task
            s5 = [ms(dec_at, seen_at) for st_, seen_at, dec_at in led.seen.values()
                  if st_ == "COMMITTED" and dec_at.timestamp() >= t_meas]
            for e in meas:
                stage_rows.append({"level": n, "rep": rep, **{k: e.get(k) for k in (
                    "S1_ingest_ms", "S2a_queue_to_eval_start_ms", "S2_evaluate_commit_ms", "S3_handoff_decide_ms",
                    "event_to_decision_ms", "toggle", "outcome")}})
            for v in s4:
                stage_rows.append({"level": n, "rep": rep, "S4_event_to_pep_ms": v})
            for v in s5:
                stage_rows.append({"level": n, "rep": rep, "S5_decision_to_anchor_ms": v})
            evaluated = sum(1 for e in meas if e.get("calculated_at"))
            decisions = sum(1 for e in meas if e.get("decision_id"))
            lost = sum(1 for e in meas if e.get("S1_ingest_ms") is None)
            statuses = {}
            for st_, _, _ in led.seen.values():
                statuses[st_] = statuses.get(st_, 0) + 1
            thr_rows.append({"level": n, "rep": rep, "window_s": duration_s, "events_published": len(meas),
                             "events_evaluated": evaluated, "events_not_ingested": lost,
                             "evaluated_per_s": evaluated / duration_s, "decisions": decisions,
                             "decisions_per_s": decisions / duration_s, "ledger_status": statuses})
            mic = await _micro(infra, n, eids)
            for k, v in mic.items():
                if isinstance(v, list):
                    for x in v:
                        micro_rows.append({"level": n, "rep": rep, "metric": k, "ms": x})
                else:
                    micro_rows.append({"level": n, "rep": rep, "metric": k, "errors": v})
            for e in eids:
                await pop.retire(e)
            print(f"  level {n} rep {rep}: evaluated/s={evaluated / duration_s:.2f} decisions/s={decisions / duration_s:.2f} "
                  f"S1 p95={stats.percentile([e.get('S1_ingest_ms') for e in meas if e.get('S1_ingest_ms')], 95)} "
                  f"not_ingested={lost}")
    write_csv(outdir / "stages.csv", stage_rows)
    write_csv(outdir / "throughput.csv", thr_rows)
    write_csv(outdir / "micro.csv", micro_rows)
    if res_rows:
        write_csv(outdir / "resources.csv", res_rows)
    summ = {}
    stage_keys = ["S1_ingest_ms", "S2a_queue_to_eval_start_ms", "S2_evaluate_commit_ms", "S3_handoff_decide_ms",
                  "S4_event_to_pep_ms", "S5_decision_to_anchor_ms", "event_to_decision_ms"]
    for n in levels:
        rows = [r for r in stage_rows if r["level"] == n]
        thr = [r for r in thr_rows if r["level"] == n]
        mic = [r for r in micro_rows if r["level"] == n and "ms" in r]
        summ[n] = {
            "stages": {k: stats.summarize([r.get(k) for r in rows if r.get(k) is not None]) for k in stage_keys},
            "evaluated_per_s": stats.mean_ci([r["evaluated_per_s"] for r in thr]),
            "decisions_per_s": stats.mean_ci([r["decisions_per_s"] for r in thr]),
            "not_ingested": sum(r["events_not_ingested"] for r in thr),
            "micro": {m: stats.summarize([r["ms"] for r in mic if r["metric"] == m])
                      for m in sorted({r["metric"] for r in mic})},
        }
    write_json(outdir / "load_summary.json", {"levels": summ, "duration_s": duration_s, "warmup_s": warmup_s,
                                              "reps": reps, "ledger_mode": CFG.ledger_mode,
                                              "pep_route": CFG.pep_route})
    return {n: (round(v["evaluated_per_s"]["mean"] or 0, 2), v["stages"]["event_to_decision_ms"]["p95"])
            for n, v in summ.items()}
