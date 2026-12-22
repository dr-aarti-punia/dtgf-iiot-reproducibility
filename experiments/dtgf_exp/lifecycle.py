"""Revocation and recovery tests.

  L1  temporary revocation, cooldown, automatic return to READ_ONLY; the old token
      stays refused, a new one works
  L2  immediate revocation: no automatic recovery, unblock needs owning org + auditor
  L3  same event delivered 3x and same hand-off posted 3x -> one evaluation, one decision
  L4  40 parallel PEP requests per round during a revocation: none allowed after the
      first refusal; 10 simultaneous events end in one final state

The cooldown is read back from entities.cooldown_until.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from pathlib import Path

from . import stats
from .config import CFG
from .infra import PROBES, allowed, expected_pep, utcnow
from .pipeline import Prober, ms
from .report_util import jdump, write_json

TRIGGER = {"event_type": "IDENTITY_ATTRIBUTE_CHANGE", "trust_dimension": "IDENTITY", "event_source": "ERP",
           "trust_impact": 0}


async def _enforced(infra, eid):
    r = await infra.q1("SELECT authorization_level, tokens_valid_after FROM active_authorizations WHERE entity_id=$1",
                       eid)
    return r["authorization_level"] if r else None, (r["tokens_valid_after"] if r else None)


async def _wait_level(infra, eid, pred, timeout):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        lvl, _ = await _enforced(infra, eid)
        if pred(lvl):
            return lvl, utcnow()
        await asyncio.sleep(0.05)
    lvl, _ = await _enforced(infra, eid)
    return lvl, None


async def _fresh_token(infra, eid):
    _, tva = await _enforced(infra, eid)
    if tva is not None:
        wait = tva.timestamp() + 1.0 - time.time()
        if wait > 0:
            await asyncio.sleep(min(wait, 2.0))
    return infra.mint_token(eid)[0]


async def _probe(infra, token):
    o, _ = await Prober(infra, token, 1).probe_once()
    return {k: o[k] for k in PROBES}


async def l1_temp_recovery(infra, pop) -> dict:
    subj = await pop.new_subject({"org": "isolated", "entity_type": "HUMAN"})
    eid = subj["entity_id"]
    r = {"test": "L1_TEMP_REVOCATION_RECOVERY"}
    r.update(await pop.warm_up(eid))
    old = infra.mint_token(eid)[0]
    r["pep_before"] = await _probe(infra, old)
    await pop.apply_org(subj["org_id"], {"is_active": False})
    t0 = utcnow()
    await infra.publish(eid, TRIGGER)
    lvl, t_rev = await _wait_level(infra, eid, lambda l: l == "TEMPORARY_REVOCATION", CFG.trial_timeout_s)
    r["revoked_level"], r["event_to_revocation_ms"] = lvl, ms(t0, t_rev)
    r["pep_old_token_after_revocation"] = await _probe(infra, old)
    ent = await infra.q1("SELECT blocked_at, cooldown_until, block_type FROM entities WHERE entity_id=$1", eid)
    r["cooldown_s_configured"] = ((ent["cooldown_until"] - ent["blocked_at"]).total_seconds()
                                  if ent["cooldown_until"] and ent["blocked_at"] else None)
    # reactivate the organization
    await pop.apply_org(subj["org_id"], {"is_active": True})
    evals, levels = 0, []
    t_fix = utcnow()
    deadline = time.monotonic() + (r["cooldown_s_configured"] or 0) + 120
    rec_lvl = None
    while time.monotonic() < deadline:
        st, _, body = await infra.recalc(eid)
        evals += 1
        await asyncio.sleep(0.5)
        lvl, _ = await _enforced(infra, eid)
        levels.append(lvl)
        if lvl not in ("TEMPORARY_REVOCATION", "IMMEDIATE_REVOCATION"):
            rec_lvl = lvl
            break
        await asyncio.sleep(1.0)
    r["recovered_level"] = rec_lvl
    r["evaluations_until_recovery"] = evals
    r["fix_to_recovery_ms"] = ms(t_fix, utcnow()) if rec_lvl else None
    r["levels_seen"] = levels
    r["pep_old_token_after_recovery"] = await _probe(infra, old)
    r["pep_new_token_after_recovery"] = await _probe(infra, await _fresh_token(infra, eid))
    r["pep_expected_after_recovery"] = expected_pep(rec_lvl)
    r["pass"] = (r["revoked_level"] == "TEMPORARY_REVOCATION"
                 and all(v is False for v in r["pep_old_token_after_revocation"].values())
                 and rec_lvl is not None
                 and all(v is False for v in r["pep_old_token_after_recovery"].values())
                 and r["pep_new_token_after_recovery"] == r["pep_expected_after_recovery"])
    await pop.retire(eid)
    return r


async def l2_immediate_unblock(infra, pop) -> dict:
    subj = await pop.new_subject({"org": "factory", "entity_type": "HUMAN"})
    eid = subj["entity_id"]
    r = {"test": "L2_IMMEDIATE_REVOCATION_MANUAL_UNBLOCK"}
    r.update(await pop.warm_up(eid))
    old = infra.mint_token(eid)[0]
    t0 = utcnow()
    for e in ({"event_type": "UNAUTHORIZED_ACCESS", "event_source": "FIREWALL", "trust_dimension": "BEHAVIORAL",
               "trust_impact": -30},
              {"event_type": "DATA_EXFILTRATION_INDICATOR", "event_source": "SIEM", "trust_dimension": "BEHAVIORAL",
               "trust_impact": -50}):
        await infra.publish(eid, e)
    lvl, t_rev = await _wait_level(infra, eid, lambda l: l == "IMMEDIATE_REVOCATION", CFG.trial_timeout_s)
    r["revoked_level"], r["event_to_revocation_ms"] = lvl, ms(t0, t_rev)
    # no automatic recovery
    for _ in range(3):
        await infra.recalc(eid)
        await asyncio.sleep(0.5)
    r["level_after_3_reevaluations"] = (await _enforced(infra, eid))[0]
    url = f"{CFG.governance_url}/governance/entities/{eid}/unblock"
    a1 = await infra.http.post(url, json={"approverEntityId": str(pop.approvers["factory"]),
                                          "reason": "experiment L2: owning org review"})
    r["after_owning_org_approval"] = {"http": a1.status_code, "body": _safe(a1),
                                      "level": (await _enforced(infra, eid))[0]}
    t_ap = utcnow()
    a2 = await infra.http.post(url, json={"approverEntityId": str(pop.approvers["auditor"]),
                                          "reason": "experiment L2: auditor review"})
    lvl2, t_unb = await _wait_level(infra, eid, lambda l: l not in ("IMMEDIATE_REVOCATION",), 10)
    r["after_auditor_approval"] = {"http": a2.status_code, "body": _safe(a2), "level": lvl2,
                                   "approval_to_enforced_ms": ms(t_ap, t_unb)}
    r["pep_old_token_after_unblock"] = await _probe(infra, old)
    r["pep_new_token_after_unblock"] = await _probe(infra, await _fresh_token(infra, eid))
    r["pep_expected_after_unblock"] = expected_pep(lvl2)
    r["pass"] = (lvl == "IMMEDIATE_REVOCATION" and r["level_after_3_reevaluations"] == "IMMEDIATE_REVOCATION"
                 and r["after_owning_org_approval"]["level"] == "IMMEDIATE_REVOCATION"
                 and lvl2 not in (None, "IMMEDIATE_REVOCATION")
                 and all(v is False for v in r["pep_old_token_after_unblock"].values())
                 and r["pep_new_token_after_unblock"] == r["pep_expected_after_unblock"])
    await pop.retire(eid)
    return r


def _safe(resp):
    try:
        b = resp.json()
        return {k: b[k] for k in ("status", "approvals", "required") if isinstance(b, dict) and k in b} or str(b)[:200]
    except Exception:
        return resp.text[:200]


async def l3_repeated(infra, pop) -> dict:
    subj = await pop.new_subject({"org": "factory", "entity_type": "HUMAN"})
    eid = subj["entity_id"]
    r = {"test": "L3_REPEATED_EVENTS_AND_HANDOFFS"}
    r.update(await pop.warm_up(eid))
    ev = {"event_type": "SUSPICIOUS_LOGIN", "event_source": "SIEM", "trust_dimension": "BEHAVIORAL",
          "trust_impact": -30, "event_data": {"alert_id": "dup-test"}}
    p = await infra.publish(eid, ev)
    # send the same event id twice more
    for _ in range(2):
        payload = {k: v for k, v in p.items() if not k.startswith("_")}
        await infra.producer.send_and_wait(CFG.kafka_topic, payload, key=str(eid).encode())
    await asyncio.sleep(3.0)
    r["kafka_deliveries"] = 3
    r["trust_events_rows"] = (await infra.q1("SELECT COUNT(*) n FROM trust_events WHERE event_id=$1::uuid",
                                             p["event_id"]))["n"]
    r["evaluations_for_event"] = (await infra.q1("SELECT COUNT(*) n FROM trust_scores WHERE trigger_event_id=$1::uuid",
                                                 p["event_id"]))["n"]
    # replay the hand-off with the same Idempotency-Key
    ob = await infra.q1("SELECT outbox_id, payload FROM trust_outbox WHERE entity_id=$1 ORDER BY created_at DESC LIMIT 1",
                        eid)
    nd0 = (await infra.q1("SELECT COUNT(*) n FROM governance_decisions WHERE entity_id=$1", eid))["n"]
    codes = []
    if ob:
        import json as _j
        payload = ob["payload"] if isinstance(ob["payload"], dict) else _j.loads(ob["payload"])
        for _ in range(3):
            rr = await infra.http.post(f"{CFG.governance_url}/governance/evaluate", json=payload,
                                       headers={"Idempotency-Key": str(ob["outbox_id"])})
            codes.append(rr.status_code)
    nd1 = (await infra.q1("SELECT COUNT(*) n FROM governance_decisions WHERE entity_id=$1", eid))["n"]
    r["handoff_replays_http"] = codes
    r["decisions_added_by_replays"] = nd1 - nd0
    r["pass"] = r["trust_events_rows"] == 1 and r["evaluations_for_event"] == 1 and r["decisions_added_by_replays"] == 0
    await pop.retire(eid)
    return r


async def l4_concurrent(infra, pop, parallel: int = 40) -> dict:
    subj = await pop.new_subject({"org": "factory", "entity_type": "HUMAN"})
    eid = subj["entity_id"]
    r = {"test": "L4_CONCURRENT_REQUESTS", "parallel_pep_requests": parallel}
    r.update(await pop.warm_up(eid))
    tok = infra.mint_token(eid)[0]
    stop = False
    log = []   # (t, status)

    async def hammer():
        while not stop:
            res = await asyncio.gather(*[infra.pep(tok, "GET", "/v1/trust/score/x") for _ in range(parallel)])
            t = utcnow()
            log.extend((t, s) for s, _ in res)

    task = asyncio.create_task(hammer())
    await asyncio.sleep(0.5)
    # 10 simultaneous severe events of the same entity
    evs = [{"event_type": "UNAUTHORIZED_ACCESS", "event_source": "FIREWALL", "trust_dimension": "BEHAVIORAL",
            "trust_impact": -30}] * 9 + [{"event_type": "DATA_EXFILTRATION_INDICATOR", "event_source": "SIEM",
                                          "trust_dimension": "BEHAVIORAL", "trust_impact": -50}]
    t0 = utcnow()
    pubs = await asyncio.gather(*[infra.publish(eid, e) for e in evs])
    lvl, t_rev = await _wait_level(infra, eid, lambda l: l == "IMMEDIATE_REVOCATION", CFG.trial_timeout_s)
    await asyncio.sleep(1.0)
    stop = True
    await task
    ids = [p["event_id"] for p in pubs]
    r["events_sent_concurrently"] = len(ids)
    r["events_evaluated"] = (await infra.q1("SELECT COUNT(DISTINCT trigger_event_id) n FROM trust_scores "
                                            "WHERE trigger_event_id = ANY($1::uuid[])", ids))["n"]
    r["final_enforced"] = lvl
    r["event_to_revocation_ms"] = ms(t0, t_rev)
    first_refusal = next((t for t, s in log if s in (401, 403)), None)
    after = [s for t, s in log if first_refusal and t > first_refusal]
    r["pep_requests_total"] = len(log)
    r["pep_allowed_after_first_refusal"] = sum(1 for s in after if s == 200)
    r["pep_errors"] = sum(1 for _, s in log if s not in (200, 401, 403))
    r["pass"] = (r["events_evaluated"] == len(ids) and lvl == "IMMEDIATE_REVOCATION"
                 and r["pep_allowed_after_first_refusal"] == 0)
    await pop.retire(eid)
    return r


async def run(infra, pop, outdir: Path, reps: int = 3) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    res = []
    with open(outdir / "lifecycle.jsonl", "w", encoding="utf-8") as fh:
        for rep in range(1, reps + 1):
            for fn in (l3_repeated, l4_concurrent, l2_immediate_unblock, l1_temp_recovery):
                try:
                    r = await fn(infra, pop)
                except Exception as e:
                    r = {"test": fn.__name__, "pass": False, "error": f"{e.__class__.__name__}: {e}"[:300]}
                r["rep"] = rep
                res.append(r)
                fh.write(jdump(r) + "\n")
                fh.flush()
                print(f"  rep {rep} {r['test']}: {'PASS' if r.get('pass') else 'FAIL'} "
                      f"{r.get('error', '')}")
    summ = {}
    for t in sorted({r["test"] for r in res}):
        rs = [r for r in res if r["test"] == t]
        summ[t] = {"runs": len(rs), "passed": sum(1 for r in rs if r.get("pass")),
                   "event_to_revocation_ms": stats.summarize([r.get("event_to_revocation_ms") for r in rs]),
                   "fix_to_recovery_ms": stats.summarize([r.get("fix_to_recovery_ms") for r in rs]),
                   "cooldown_s_configured": sorted({r.get("cooldown_s_configured") for r in rs
                                                    if r.get("cooldown_s_configured") is not None})}
    write_json(outdir / "lifecycle_summary.json", summ)
    return {t: f"{v['passed']}/{v['runs']}" for t, v in summ.items()}
