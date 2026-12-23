"""
One closed-loop trial: publish a scenario's evidence to Kafka and follow it
through every stage of the loop, using only what the running system writes:

  publish (runner clock) -> trust_events.recorded_at (ingest)
  -> trust_scores.calculated_at (evaluation, trigger_event_id = event)
  -> trust_outbox.created_at / sent_at (hand-off)
  -> governance_processed_events.processed_at, governance_decisions.decided_at
  -> PEP refuses / allows (runner probes the real PEP continuously)
  -> governance_decisions.blockchain_status leaves PENDING (ledger anchoring)

Nothing is estimated: a stage that is not observed within the timeout is
recorded as missing (None) and counted as such.
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import oracle
from .config import CFG, rank
from .infra import PROBES, Infra, allowed, expected_pep, utcnow


def ms(a: Optional[datetime], b: Optional[datetime]) -> Optional[float]:
    if a is None or b is None:
        return None
    return (b - a).total_seconds() * 1000.0


class Prober:
    """Continuously asks the PEP the three probe questions with one token."""

    def __init__(self, infra: Infra, token: str, interval: float):
        self.infra, self.token, self.interval = infra, token, interval
        self.timeline: list[tuple[datetime, dict, dict]] = []   # (t, outcome, latency)
        self._task = None
        self._stop = False

    async def probe_once(self) -> tuple[dict, dict]:
        res = await asyncio.gather(*[self.infra.pep(self.token, m, p) for m, p in PROBES.values()])
        out = {k: allowed(s) for k, (s, _) in zip(PROBES, res)}
        lat = {k: l for k, (_, l) in zip(PROBES, res)}
        out["_status"] = {k: s for k, (s, _) in zip(PROBES, res)}
        return out, lat

    async def _run(self):
        while not self._stop:
            t = utcnow()
            o, l = await self.probe_once()
            self.timeline.append((t, o, l))
            await asyncio.sleep(self.interval)

    def start(self):
        self._task = asyncio.create_task(self._run())

    async def stop(self):
        self._stop = True
        if self._task:
            await self._task

    def first_change(self, baseline: dict, after: datetime) -> Optional[datetime]:
        """First probe time (>= after) at which any probe allowed at baseline is refused."""
        for t, o, _ in self.timeline:
            if t < after:
                continue
            if any(baseline.get(k) is True and o.get(k) is False for k in PROBES):
                return t
        return None


async def trace_event(infra: Infra, event_id: str) -> dict:
    """Read every stage timestamp the system recorded for one event."""
    ev = await infra.q1("SELECT recorded_at, kafka_offset FROM trust_events WHERE event_id=$1::uuid", event_id)
    sc = await infra.q1(
        """SELECT score_id, calculated_at, identity_trust, behavioral_trust, contextual_trust, historical_trust,
                  overall_trust, score_level, authorization_level, gates_hit, historical_updated, history_alpha
           FROM trust_scores WHERE trigger_event_id=$1::uuid ORDER BY calculated_at LIMIT 1""", event_id)
    out = {"event_id": event_id, "recorded_at": ev and ev["recorded_at"], "kafka_offset": ev and ev["kafka_offset"]}
    if sc:
        out.update({k: sc[k] for k in sc.keys()})
        ob = await infra.q1("SELECT outbox_id, created_at, sent_at, status, attempts FROM trust_outbox WHERE score_id=$1",
                            sc["score_id"])
        if ob:
            out.update({"outbox_id": ob["outbox_id"], "outbox_created_at": ob["created_at"],
                        "outbox_sent_at": ob["sent_at"], "outbox_status": ob["status"],
                        "outbox_attempts": ob["attempts"]})
            pe = await infra.q1("SELECT outcome, decision_id, processed_at FROM governance_processed_events "
                                "WHERE idempotency_key=$1", ob["outbox_id"])
            if pe:
                out.update({"gov_outcome": pe["outcome"], "gov_processed_at": pe["processed_at"],
                            "decision_id": pe["decision_id"]})
                if pe["decision_id"]:
                    d = await infra.q1("SELECT decided_at, new_auth_level, blockchain_status, blockchain_tx_id "
                                       "FROM governance_decisions WHERE decision_id=$1", pe["decision_id"])
                    if d:
                        out.update({"decided_at": d["decided_at"], "decision_level": d["new_auth_level"],
                                    "ledger_status": d["blockchain_status"], "ledger_tx": d["blockchain_tx_id"]})
    return out


async def wait_settled(infra: Infra, eid, event_ids: list[str], timeout_s: float) -> bool:
    """All events evaluated and no hand-off of this entity still pending."""
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        n = await infra.q1("SELECT COUNT(DISTINCT trigger_event_id) n FROM trust_scores "
                           "WHERE trigger_event_id = ANY($1::uuid[])", event_ids)
        p = await infra.q1("SELECT COUNT(*) n FROM trust_outbox WHERE entity_id=$1 AND status='PENDING'", eid)
        if n["n"] == len(event_ids) and p["n"] == 0:
            return True
        await asyncio.sleep(CFG.poll_interval_s * 5)
    return False


class LedgerWatcher:
    """Polls the anchoring status of the entity's decisions DURING the trial, so the
    observed anchoring time is not delayed by the end-of-trial bookkeeping."""

    def __init__(self, infra: Infra, eid, interval: float = 0.05):
        self.infra, self.eid, self.interval = infra, eid, interval
        self.seen: dict = {}
        self._stop = False
        self._task = None

    async def _run(self):
        while not self._stop:
            await self.poll()
            await asyncio.sleep(self.interval)

    async def poll(self):
        rows = await self.infra.q("SELECT decision_id, blockchain_status FROM governance_decisions "
                                  "WHERE entity_id=$1 AND blockchain_status <> 'PENDING'", self.eid)
        now = utcnow()
        for r in rows:
            self.seen.setdefault(r["decision_id"], (r["blockchain_status"], now))

    def start(self):
        self._task = asyncio.create_task(self._run())

    async def finish(self, decision_ids: list, timeout_s: float) -> dict:
        t0 = time.monotonic()
        while any(d not in self.seen for d in decision_ids) and time.monotonic() - t0 < timeout_s:
            await asyncio.sleep(self.interval)
        self._stop = True
        if self._task:
            await self._task
        return self.seen


async def wait_ledger(infra: Infra, decision_ids: list, timeout_s: float) -> dict:
    """Poll anchoring status of decisions until none is PENDING. Returns {id: (status, observed_at)}."""
    seen: dict = {}
    t0 = time.monotonic()
    while decision_ids and time.monotonic() - t0 < timeout_s:
        rows = await infra.q("SELECT decision_id, blockchain_status FROM governance_decisions "
                             "WHERE decision_id = ANY($1::uuid[])", decision_ids)
        now = utcnow()
        for r in rows:
            if r["blockchain_status"] != "PENDING" and r["decision_id"] not in seen:
                seen[r["decision_id"]] = (r["blockchain_status"], now)
        if len(seen) == len(decision_ids):
            break
        await asyncio.sleep(0.05)
    return seen


# ─── independent re-computation of every evaluation (scoring accuracy) ──
ATTR_SQL = """SELECT e.entity_type, e.mfa_enabled, e.certificate_id, e.certificate_expiry, e.contract_start,
                  e.contract_expiry, e.updated_at, e.created_at, e.is_blocked, e.block_type,
                  COALESCE(e.onboarded_at, e.created_at) onboarded_at, o.is_active org_active, o.metadata
           FROM entities e JOIN organizations o ON o.org_id=e.org_id WHERE e.entity_id=$1"""


async def _attr_snapshot(infra: Infra, eid) -> dict:
    return dict(await infra.q1(ATTR_SQL, eid))


async def oracle_replay(infra: Infra, eid, before: Optional[dict] = None, changes: Optional[list] = None) -> list[dict]:
    """Recompute every evaluation of the entity with the reference model. Identity
    attributes are taken as they were at the time of each evaluation (snapshots
    taken by the runner before/after each attribute change)."""
    current = await _attr_snapshot(infra, eid)
    history = [(None, before or current)] + list(changes or [])

    def attrs_at(t):
        a = history[0][1]
        for ts, snap in history[1:]:
            if ts is not None and ts <= t:
                a = snap
        return a
    ent = current
    pol = await infra.q1("SELECT * FROM policies WHERE is_active=TRUE LIMIT 1")
    p = oracle.Params()
    if pol:
        p.w_identity, p.w_behavioral = float(pol["weight_identity"]), float(pol["weight_behavioral"])
        p.w_contextual, p.w_historical = float(pol["weight_contextual"]), float(pol["weight_historical"])
        p.th_full, p.th_limited = pol["threshold_full_access"], pol["threshold_limited"]
        p.th_read_only, p.th_monitoring, p.th_temp = (pol["threshold_read_only"], pol["threshold_monitoring"],
                                                      pol["threshold_temp_revoke"])
    meta = ent["metadata"] or {}
    if isinstance(meta, str):
        import json as _j
        meta = _j.loads(meta)
    loc = meta.get("location", "")
    countries = tuple(c for c in ("India", "Germany") if c in loc) or ("India", "Germany")
    rows = await infra.q("SELECT * FROM trust_scores WHERE entity_id=$1 ORDER BY calculated_at", eid)
    evs = await infra.q("SELECT * FROM trust_events WHERE entity_id=$1 ORDER BY recorded_at", eid)
    h = p.h0
    last_t = ent["onboarded_at"]
    qualifying = 0
    out = []
    for r in rows:
        now = r["calculated_at"]
        ent = attrs_at(now)
        e = oracle.Entity(
            entity_type=ent["entity_type"], org_active=ent["org_active"], org_countries=countries,
            mfa=ent["mfa_enabled"], certificate_id=ent["certificate_id"],
            certificate_expiry=ent["certificate_expiry"], contract_start=ent["contract_start"],
            contract_expiry=ent["contract_expiry"],
            credential_age_days=(now - (ent["updated_at"] or ent["created_at"])).days,
            is_blocked=False, block_type=None,
            onboarded_hours_ago=(now - ent["onboarded_at"]).total_seconds() / 3600,
            qualifying_evaluations=qualifying)
        events, trigger = [], None
        for x in evs:
            if x["recorded_at"] is None or x["recorded_at"] > now:
                continue
            data = x["event_data"] or {}
            if isinstance(data, str):
                import json as _j
                data = _j.loads(data)
            ctx = dict(data)
            if "request_time" not in ctx:
                ctx["request_time"] = x["recorded_at"]
            o = oracle.Event(x["event_type"], x["trust_dimension"], float(x["trust_impact"]), x["event_source"],
                             (now - x["occurred_at"]).total_seconds() / 3600,
                             ctx if x["trust_dimension"] == "CONTEXTUAL" else None)
            if x["event_id"] == r["trigger_event_id"]:
                trigger = o
            events.append(o)
        dt = (now - last_t).total_seconds() / 3600 if last_t else None
        ev = oracle.evaluate(e, events, h, dt, p, trigger=trigger, today=now.date())
        # identity attributes may have changed during the trial (identity scenarios):
        # the comparison of the identity dimension uses the final attributes, so it is only
        # strict for rows after the change; mismatches before it are flagged, not hidden.
        svc_gates = r["gates_hit"]
        if isinstance(svc_gates, str):
            import json as _j
            svc_gates = _j.loads(svc_gates)
        svc_g = sorted(g["gate"] for g in (svc_gates or []) if g["gate"] != "G2_BLOCKED")
        orc_g = sorted(g["gate"] for g in ev.gates_hit)
        rec = {
            "score_id": str(r["score_id"]), "trigger": r["trigger_event_type"],
            "svc": {"I": float(r["identity_trust"]), "B": float(r["behavioral_trust"]),
                    "C": float(r["contextual_trust"]), "H": float(r["historical_trust"]),
                    "T": float(r["overall_trust"]), "score_level": r["score_level"],
                    "gates": svc_g},
            "oracle": {"I": ev.t_identity, "B": ev.t_behavioral, "C": ev.t_contextual, "H": ev.h_prev,
                       "T": ev.overall, "score_level": ev.score_level, "gates": orc_g},
        }
        tol = 0.011
        rec["match_dims"] = all(abs(rec["svc"][k] - rec["oracle"][k]) <= tol + (0.02 if k == "H" else 0)
                                for k in ("I", "B", "C", "H"))
        rec["match_T"] = abs(rec["svc"]["T"] - rec["oracle"]["T"]) <= 0.03
        rec["match_level"] = rec["svc"]["score_level"] == ev.score_level
        rec["match_gates"] = svc_g == orc_g
        out.append(rec)
        # advance the oracle's own history chain (independent of the service's stored H)
        h = ev.h_next
        last_t = now
        if ev.overall >= p.th_limited:
            qualifying += 1
    return out


async def run_trial(infra: Infra, pop, scenario: dict, rep: int, probe_interval: Optional[float] = None) -> dict:
    """Execute one scenario on a fresh entity and return every measurement."""
    probe_interval = probe_interval if probe_interval is not None else CFG.poll_interval_s
    subj = await pop.new_subject(scenario)
    eid = subj["entity_id"]
    rec = {"scenario": scenario["id"], "label": scenario["label"], "category": scenario.get("category"),
           "source": scenario.get("source", "builtin"), "entity_type": scenario["entity_type"],
           "org": scenario["org"], "rep": rep, "entity_id": str(eid), "errors": []}
    try:
        rec.update(await pop.warm_up(eid))
    except Exception as e:
        rec["errors"].append(f"warmup: {e}")
        await pop.retire(eid)
        return rec

    token, jti = infra.mint_token(eid)
    prober = Prober(infra, token, probe_interval)
    base_o, _ = await prober.probe_once()
    rec["pep_baseline"] = {k: base_o[k] for k in PROBES}
    rec["pep_baseline_expected"] = expected_pep(rec["baseline_level"])
    prober.start()
    ledger = LedgerWatcher(infra, eid) if CFG.ledger_mode != "off" else None
    if ledger:
        ledger.start()
    before = await _attr_snapshot(infra, eid)
    changes = []   # (db time, snapshot after the change)

    published = []
    t_first = None
    for st in scenario["steps"]:
        if st.get("delay_s"):
            await asyncio.sleep(st["delay_s"])
        if "identity" in st:
            await pop.apply_identity(eid, st["identity"])
            changes.append((await infra.db_now(), await _attr_snapshot(infra, eid)))
        if "org" in st:
            await pop.apply_org(subj["org_id"], st["org"])
            changes.append((await infra.db_now(), await _attr_snapshot(infra, eid)))
        if "event" in st:
            p = await infra.publish(eid, st["event"], cert=subj["certificate_id"])
            published.append(p)
            t_first = t_first or p["_t_publish"]
    ids = [p["event_id"] for p in published]
    settled = await wait_settled(infra, eid, ids, CFG.trial_timeout_s)
    rec["settled"] = settled
    # give the PEP probe one more round after the last state change
    await asyncio.sleep(max(0.2, probe_interval * 3))
    await prober.stop()

    traces = [await trace_event(infra, i) for i in ids]
    for p, t in zip(published, traces):
        t["event_type"] = p["event_type"]
        t["t_publish"] = p["_t_publish"]
        t["publish_ack_ms"] = p["_publish_ack_ms"]
        t["ingest_ms"] = ms(p["_t_publish"], t.get("recorded_at"))
        t["evaluate_ms"] = ms(t.get("recorded_at"), t.get("calculated_at"))
        t["handoff_ms"] = ms(t.get("outbox_created_at"), t.get("gov_processed_at"))
        t["event_to_decision_ms"] = ms(p["_t_publish"], t.get("decided_at") or t.get("gov_processed_at"))
    rec["events"] = traces
    rec["n_events"] = len(ids)
    rec["n_ingested"] = sum(1 for t in traces if t.get("recorded_at"))
    rec["n_evaluated"] = sum(1 for t in traces if t.get("calculated_at"))

    last = await infra.q1("SELECT overall_trust, score_level, authorization_level, gates_hit FROM trust_scores "
                          "WHERE entity_id=$1 ORDER BY calculated_at DESC LIMIT 1", eid)
    act = await infra.q1("SELECT authorization_level, trust_score, tokens_valid_after FROM active_authorizations "
                         "WHERE entity_id=$1", eid)
    ent = await infra.q1("SELECT is_blocked, block_type FROM entities WHERE entity_id=$1", eid)
    rec["final_score"] = float(last["overall_trust"]) if last else None
    rec["final_score_level"] = last and last["score_level"]
    rec["final_computed_level"] = last and last["authorization_level"]
    rec["final_enforced_level"] = act and act["authorization_level"]
    rec["is_blocked"] = ent["is_blocked"]
    rec["block_type"] = ent["block_type"]

    # PEP after settling: old token (attacker's session) and a token minted now (re-authentication)
    final_old, _ = await prober.probe_once()
    if act and act["tokens_valid_after"]:
        # a token issued after tokens_valid_after (whole-second iat)
        wait = act["tokens_valid_after"].timestamp() + 1.0 - time.time()
        if wait > 0:
            await asyncio.sleep(min(wait, 2.0))
    new_tok, _ = infra.mint_token(eid)
    pnew = Prober(infra, new_tok, 1)
    final_new, _ = await pnew.probe_once()
    exp = expected_pep(rec["final_enforced_level"])
    rec["pep_final_old_token"] = {k: final_old[k] for k in PROBES}
    rec["pep_final_new_token"] = {k: final_new[k] for k in PROBES}
    rec["pep_final_expected"] = exp
    revoked = rec["final_enforced_level"] in ("TEMPORARY_REVOCATION", "IMMEDIATE_REVOCATION")
    rec["consistent_computed_enforced"] = rec["final_computed_level"] == rec["final_enforced_level"]
    rec["consistent_pep_new_token"] = all(final_new[k] == exp[k] for k in PROBES)
    # old token must be refused everywhere after a revocation; otherwise same as new token
    rec["consistent_pep_old_token"] = (all(final_old[k] is False for k in PROBES) if revoked
                                       else all(final_old[k] == exp[k] for k in PROBES))

    # detection = enforced restriction stronger than the baseline level
    rec["restricted"] = (rec["final_enforced_level"] is not None and
                         rank(rec["final_enforced_level"]) > rank(rec["baseline_level"]))
    rec["computed_restricted"] = (rec["final_computed_level"] is not None and
                                  rank(rec["final_computed_level"]) > rank(rec["baseline_level"]))
    t_enf = prober.first_change(rec["pep_baseline"], t_first) if t_first else None
    rec["event_to_pep_ms"] = ms(t_first, t_enf)
    dec_times = [t.get("decided_at") for t in traces if t.get("decided_at")]
    rec["event_to_first_decision_ms"] = ms(t_first, min(dec_times)) if dec_times else None
    rec["probe_samples"] = len(prober.timeline)
    rec["probe_interval_ms"] = probe_interval * 1000

    # ledger anchoring of every decision taken in this trial
    if CFG.ledger_mode != "off":
        dids = [t["decision_id"] for t in traces if t.get("decision_id")]
        seen = await ledger.finish(dids, CFG.ledger_timeout_s)
        led = []
        for t in traces:
            if t.get("decision_id"):
                stt, at = seen.get(t["decision_id"], (None, None))
                led.append({"decision_id": str(t["decision_id"]), "status": stt,
                            "anchor_observed_ms": ms(t.get("decided_at"), at)})
        rec["ledger"] = led

    # scoring accuracy (independent oracle), reported separately from enforcement
    try:
        rep_rows = await oracle_replay(infra, eid, before=before, changes=changes)
        rec["oracle_rows"] = len(rep_rows)
        rec["oracle_mismatches"] = [r for r in rep_rows if not (r["match_dims"] and r["match_T"]
                                                                and r["match_level"] and r["match_gates"])]
    except Exception as e:
        rec["errors"].append(f"oracle: {e}")
    await pop.retire(eid)
    return rec
