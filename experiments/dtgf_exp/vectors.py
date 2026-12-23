"""
R2.14 independently calculated test vectors.

Each vector carries a HAND expression (`hand`) written from the paper equations
with the numbers filled in, e.g. "100 - 10*exp(-0.05*2)". The expected value is
that expression, evaluated with Python's math only. It is then compared with
  (a) the reference model (oracle.py),
  (b) the trust-service's own functions (offline, if the service code is importable),
  (c) the RUNNING system (live: real entity, events through Kafka, value read from
      trust_scores) for the vectors marked live=True.
A colleague can re-check any row with a calculator: vectors.csv lists the expression.
"""
from __future__ import annotations

import asyncio
import math
import os
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import oracle
from .config import CFG

E = "math.exp"
P = oracle.Params()


def _hand(expr: str) -> float:
    return float(eval(expr, {"math": math, "min": min, "max": max}))


def build() -> list[dict]:
    V = []

    def add(vid, dim, desc, hand, oracle_fn, live=None, svc=None, kind="value"):
        V.append({"id": vid, "dimension": dim, "description": desc, "hand": hand, "kind": kind,
                  "expected": _hand(hand) if kind == "value" else hand,
                  "oracle_fn": oracle_fn, "live": live, "svc": svc})

    today = date(2026, 12, 21)
    ent = lambda **k: oracle.Entity(**k)  # noqa: E731
    # ─── identity ──────────────────────────────────────────────────
    for vid, desc, kw, hand in [
        ("V-I1", "all identity evidence valid", {}, "30+20+25+15+10"),
        ("V-I2", "MFA not enabled", {"mfa": False}, "30+0+25+15+10"),
        ("V-I3", "certificate expired yesterday", {"certificate_expiry": today - timedelta(days=1)}, "0+20+25+15+10"),
        ("V-I4", "contract expired yesterday", {"contract_start": today - timedelta(days=300),
                                                "contract_expiry": today - timedelta(days=1)}, "30+20+0+15+10"),
        ("V-I5", "organization inactive", {"org_active": False}, "30+20+25+0+10"),
        ("V-I6", "credential 120 days old", {"credential_age_days": 120}, "30+20+25+15+0"),
        ("V-I7", "nothing valid", {"certificate_id": None, "mfa": False, "org_active": False,
                                   "contract_start": today - timedelta(days=300),
                                   "contract_expiry": today - timedelta(days=1), "credential_age_days": 200}, "0"),
    ]:
        add(vid, "identity", desc, hand,
            (lambda kw=kw: oracle.identity_score(ent(**kw), today)[0]),
            live={"identity": kw_to_live(kw)} if vid != "V-I7" else None)
    # ─── behavioral ────────────────────────────────────────────────
    for vid, desc, evs, hand in [
        ("V-B1", "one failed login now", [("LOGIN_FAILURE", 0)], "100-10"),
        ("V-B2", "one failed login 2 days ago", [("LOGIN_FAILURE", 48)], f"100-10*{E}(-0.05*2)"),
        ("V-B3", "exfiltration indicator 10 days ago", [("DATA_EXFILTRATION_INDICATOR", 240)], f"100-50*{E}(-0.05*10)"),
        ("V-B4", "failed login 31 days ago (outside W=30)", [("LOGIN_FAILURE", 31 * 24)], "100"),
        ("V-B5", "five failed logins now", [("LOGIN_FAILURE", 0)] * 5, "100-5*10"),
        ("V-B6", "three exfiltration indicators now (clamped)", [("DATA_EXFILTRATION_INDICATOR", 0)] * 3,
         "max(0, 100-150)"),
        ("V-B7", "positive events only", [("LOGIN_SUCCESS", 0), ("MFA_SUCCESS", 0)], "100"),
        ("V-B8", "policy violation 1 day + unauthorized access 5 days",
         [("POLICY_VIOLATION", 24), ("UNAUTHORIZED_ACCESS", 120)], f"100-20*{E}(-0.05*1)-30*{E}(-0.05*5)"),
    ]:
        add(vid, "behavioral", desc, hand,
            (lambda evs=evs: oracle.behavioral_score([oracle.Event(t, age_hours=a) for t, a in evs], P)[0]),
            live={"events": [{"event_type": t, "trust_dimension": "BEHAVIORAL", "age_hours": a} for t, a in evs]},
            svc=("behavioral", evs))
    # ─── contextual ────────────────────────────────────────────────
    f = ent(org_countries=("India",), certificate_id="CERT-X")
    for vid, desc, ctx, hand in [
        ("V-C1", "unregistered device", {"device_id": "OTHER", "is_vpn": True, "location": "Pune, India",
                                         "request_time": "2026-12-21T10:00:00+05:30"}, "100-30"),
        ("V-C2", "no VPN + foreign location", {"device_id": "{CERT}", "is_vpn": False, "location": "Bucharest, Romania",
                                               "request_time": "2026-12-21T10:00:00+05:30"}, "100-20-20"),
        ("V-C3", "02:40 local time", {"device_id": "{CERT}", "is_vpn": True, "location": "Pune, India",
                                      "request_time": "2026-12-21T02:40:00+05:30"}, "100-15"),
        ("V-C4", "all four anomalies", {"device_id": "OTHER", "is_vpn": False, "location": "Lagos, Nigeria",
                                        "request_time": "2026-12-21T23:30:00+05:30"}, "100-30-20-20-15"),
        ("V-C5", "office hours boundary 22:00 (inside)", {"device_id": "{CERT}", "is_vpn": True,
                                                          "location": "Pune, India",
                                                          "request_time": "2026-12-21T22:00:00+05:30"}, "100"),
    ]:
        def fn(ctx=ctx):
            c = dict(ctx)
            if c.get("device_id") == "{CERT}":
                c["device_id"] = "CERT-X"
            trig = oracle.Event("NORMAL_OPERATION", "CONTEXTUAL", 0, "IIOT", 0, c)
            return oracle.contextual_score([trig], trig, f, P)[0]
        add(vid, "contextual", desc, hand, fn,
            live={"events": [{"event_type": "NORMAL_OPERATION", "trust_dimension": "CONTEXTUAL", "age_hours": 0,
                              "event_data": ctx}]}, svc=("contextual", ctx))
    add("V-C6", "contextual", "stored contextual anomaly (-20) 4 days old, evaluated by a later non-contextual event",
        f"100-20*{E}(-0.05*4)",
        lambda: oracle.contextual_score([oracle.Event("LOCATION_ANOMALY", "CONTEXTUAL", -20, "VPN", 96)], None, f, P)[0],
        live={"events": [{"event_type": "LOCATION_ANOMALY", "trust_dimension": "CONTEXTUAL", "trust_impact": -20,
                          "age_hours": 96, "event_data": {"device_id": "{CERT}", "is_vpn": True,
                                                          "location": "Pune, India",
                                                          "request_time": "2026-12-21T10:00:00+05:30"}},
                         {"event_type": "LOGIN_SUCCESS", "trust_dimension": "BEHAVIORAL", "age_hours": 0}]})
    add("V-C7", "contextual", "request with all four anomalies (recorded impact -20) 4 days old, evaluated by a later "
        "non-contextual event: every anomaly persists", f"100-85*{E}(-0.05*4)",
        lambda: oracle.contextual_score([oracle.Event("LOCATION_ANOMALY", "CONTEXTUAL", -20, "VPN", 96, {
            "device_id": "OTHER", "is_vpn": False, "location": "Lagos, Nigeria",
            "request_time": "2026-12-21T23:30:00+05:30"})], None, f, P)[0],
        live={"events": [{"event_type": "LOCATION_ANOMALY", "trust_dimension": "CONTEXTUAL", "trust_impact": -20,
                          "age_hours": 96, "event_data": {"device_id": "OTHER", "is_vpn": False,
                                                          "location": "Lagos, Nigeria",
                                                          "request_time": "2026-12-21T23:30:00+05:30"}},
                         {"event_type": "LOGIN_SUCCESS", "trust_dimension": "BEHAVIORAL", "age_hours": 0}]})
    # ─── historical ────────────────────────────────────────────────
    add("V-H1", "historical", "alpha_k at the reference cadence (24 h)", "1-(1-0.85)**(24/24)",
        lambda: oracle.alpha_k(24, P), svc=("alpha", 24))
    add("V-H2", "historical", "alpha_k after 1 minute", "1-(1-0.85)**((1/60)/24)",
        lambda: oracle.alpha_k(1 / 60, P), svc=("alpha", 1 / 60))
    add("V-H3", "historical", "alpha_k after 72 h", "1-(1-0.85)**3", lambda: oracle.alpha_k(72, P), svc=("alpha", 72))
    add("V-H4", "historical", "H update: H_prev=50, T=90, dt=24 h", "0.85*90+0.15*50",
        lambda: oracle.alpha_k(24, P) * 90 + (1 - oracle.alpha_k(24, P)) * 50)
    add("V-H5", "historical", "three evaluations 1 min apart move H from 50 toward T=90 by",
        "(90-50)*(1-((1-0.85)**((1/60)/24))**3)",
        lambda: (90 - 50) * (1 - (1 - oracle.alpha_k(1 / 60, P)) ** 3))
    # ─── aggregate + thresholds ────────────────────────────────────
    add("V-T1", "aggregate", "weighted sum I=100,B=90,C=70,H=80", "0.20*100+0.35*90+0.25*70+0.20*80",
        lambda: 0.20 * 100 + 0.35 * 90 + 0.25 * 70 + 0.20 * 80)
    for t, lvl in [(80.0, "FULL_ACCESS"), (79.99, "LIMITED_ACCESS"), (60.0, "LIMITED_ACCESS"),
                   (59.99, "READ_ONLY"), (40.0, "READ_ONLY"), (39.99, "ENHANCED_MONITORING"),
                   (25.0, "ENHANCED_MONITORING"), (24.99, "TEMPORARY_REVOCATION"), (10.0, "TEMPORARY_REVOCATION"),
                   (9.99, "IMMEDIATE_REVOCATION")]:
        add(f"V-L{t}", "threshold", f"T = {t} -> {lvl}", lvl, (lambda t=t: oracle.ladder(t, P)),
            svc=("ladder", t), kind="level")
    # ─── gates ─────────────────────────────────────────────────────
    gcases = [
        ("V-G3", "org inactive -> TEMPORARY_REVOCATION", {"org_active": False}, [], "TEMPORARY_REVOCATION"),
        ("V-G4", "contract expired -> ENHANCED_MONITORING", {"contract_expiry": today - timedelta(days=1)}, [],
         "ENHANCED_MONITORING"),
        ("V-G5a", "device cert expired 3 d (grace) -> READ_ONLY",
         {"entity_type": "DEVICE", "certificate_expiry": today - timedelta(days=3)}, [], "READ_ONLY"),
        ("V-G5b", "device cert expired 20 d -> TEMPORARY_REVOCATION",
         {"entity_type": "DEVICE", "certificate_expiry": today - timedelta(days=20)}, [], "TEMPORARY_REVOCATION"),
        ("V-G6", "human without MFA -> LIMITED_ACCESS", {"mfa": False}, [], "LIMITED_ACCESS"),
        ("V-G7", "exfil + unauthorized access in 24 h -> IMMEDIATE_REVOCATION", {},
         [oracle.Event("DATA_EXFILTRATION_INDICATOR", source="SIEM", age_hours=1),
          oracle.Event("UNAUTHORIZED_ACCESS", source="FIREWALL", age_hours=2)], "IMMEDIATE_REVOCATION"),
        ("V-G7n", "single exfil, uncorroborated -> no G7 (score decides)", {},
         [oracle.Event("DATA_EXFILTRATION_INDICATOR", source="SIEM", age_hours=1)], "FULL_ACCESS"),
        ("V-G9a", "5 failed logins in 1 min -> ENHANCED_MONITORING (burst)", {},
         [oracle.Event("LOGIN_FAILURE", source="IAM", age_hours=i / 3600.0) for i in range(5)], "ENHANCED_MONITORING"),
        ("V-G9b", "policy violation + failed login 3 h apart -> ENHANCED_MONITORING (accumulation)", {},
         [oracle.Event("POLICY_VIOLATION", source="IIOT", age_hours=4),
          oracle.Event("LOGIN_FAILURE", source="IAM", age_hours=1)], "ENHANCED_MONITORING"),
        ("V-G9n", "4 failed logins, no severe event -> no G9 (score decides)", {},
         [oracle.Event("LOGIN_FAILURE", source="IAM", age_hours=i / 3600.0) for i in range(4)], "FULL_ACCESS"),
        ("V-G9m", "single policy violation -> no G9", {},
         [oracle.Event("POLICY_VIOLATION", source="IIOT", age_hours=1)], "FULL_ACCESS"),
        ("V-G8", "enrolled 10 h ago -> LIMITED_ACCESS", {"onboarded_hours_ago": 10}, [], "LIMITED_ACCESS"),
        ("V-G8b", "only 4 qualifying evaluations -> LIMITED_ACCESS", {"qualifying_evaluations": 4}, [],
         "LIMITED_ACCESS"),
        ("V-Gx", "contract expired AND no MFA -> most restrictive ENHANCED_MONITORING",
         {"contract_expiry": today - timedelta(days=1), "mfa": False}, [], "ENHANCED_MONITORING"),
    ]
    for vid, desc, kw, evs, lvl in gcases:
        add(vid, "gate", desc, lvl,
            (lambda kw=kw, evs=evs: oracle.most_restrictive(
                "FULL_ACCESS", *[g["cap"] for g in oracle.gates("FULL_ACCESS", ent(**kw), evs, today, P)])),
            svc=("gate", kw, evs), kind="level")
    return V


def kw_to_live(kw: dict) -> dict:
    out = {}
    for k, v in kw.items():
        if k == "mfa":
            out["mfa_enabled"] = v
        elif k == "certificate_expiry":
            out["certificate_expiry_days"] = -1
        elif k == "contract_expiry":
            out["contract_expiry_days"] = -1
        elif k == "org_active":
            out["org_active"] = v
        elif k == "credential_age_days":
            out["credential_age_days"] = v
    return out


# ─── offline comparison with the trust-service's own functions ─────
def _service_value(v: dict):
    """Run the trust-service implementation for this vector, if importable."""
    src = os.environ.get("EXP_TRUST_SRC", str(Path(__file__).resolve().parents[2] / "services" / "trust-service"))
    if src not in sys.path:
        sys.path.insert(0, src)
    try:
        from app.modules import behavioral_trust as bt, gates as gt, historical_trust as ht  # noqa
        from app.modules.contextual_trust import ContextualTrustModule
        from app.models import AuthorizationLevel  # noqa
    except Exception as e:  # service code not available in this environment
        return ("unavailable", str(e)[:120])
    s = v["svc"]
    if s is None:
        return None
    now = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
    if s[0] == "behavioral":
        evs = [{"event_type": t, "occurred_at": now - timedelta(hours=a)} for t, a in s[1]]
        return bt.behavioral_score(evs, now, 0.05, 30)
    if s[0] == "contextual":
        ctx = dict(s[1])
        if ctx.get("device_id") == "{CERT}":
            ctx["device_id"] = "CERT-X"
        pen, _ = ContextualTrustModule()._request_penalty(
            {"certificate_id": "CERT-X", "org_metadata": {"location": "Pune, Maharashtra, India"}}, ctx)
        return max(0.0, min(100.0, 100.0 - pen))
    if s[0] == "alpha":
        return ht.time_aware_alpha(s[1], 0.85, 24.0)
    if s[0] == "ladder":
        from app.modules.trust_aggregator import TrustAggregationEngine
        eng = TrustAggregationEngine()
        pol = type("P", (), {"threshold_full_access": 80, "threshold_limited": 60, "threshold_read_only": 40,
                             "threshold_monitoring": 25, "threshold_temp_revoke": 10})
        return eng._map_to_authorization(s[1], pol).value
    if s[0] == "gate":
        kw, evs = s[1], s[2]
        e = oracle.Entity(**kw)
        today = date(2026, 12, 21)
        nowd = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
        facts = gt.GateFacts(
            entity_type=e.entity_type, org_active=e.org_active, contract_start=e.contract_start,
            contract_expiry=e.contract_expiry, certificate_id=e.certificate_id,
            certificate_expiry=e.certificate_expiry, mfa_enabled=e.mfa,
            onboarded_at=nowd - timedelta(hours=e.onboarded_hours_ago),
            qualifying_evaluations=e.qualifying_evaluations,
            recent_severe_events=[(x.event_type, x.source, nowd - timedelta(hours=x.age_hours)) for x in evs])
        return gt.evaluate_gates("FULL_ACCESS", facts, nowd, gates_enabled=True, onboarding_enabled=True).final_level.value
    return None


def run_offline() -> list[dict]:
    rows = []
    for v in build():
        o = v["oracle_fn"]()
        s = _service_value(v)
        if v["kind"] == "value":
            ok_o = abs(o - v["expected"]) < 1e-6
            ok_s = None if s is None or isinstance(s, tuple) else abs(float(s) - v["expected"]) < 1e-6
        else:
            ok_o = o == v["expected"]
            ok_s = None if s is None or isinstance(s, tuple) else s == v["expected"]
        rows.append({"id": v["id"], "dimension": v["dimension"], "description": v["description"],
                     "hand_expression": v["hand"], "expected": v["expected"], "oracle": o,
                     "service_function": s if not isinstance(s, tuple) else "unavailable",
                     "oracle_ok": ok_o, "service_ok": ok_s, "live_vector": v["live"] is not None})
    return rows


# ─── live vectors on the running system ───────────────────────────
async def run_live(infra, pop) -> list[dict]:
    out = []
    for v in build():
        if not v["live"]:
            continue
        lv = v["live"]
        scen = {"id": v["id"], "label": "identity", "entity_type": "HUMAN", "org": "factory", "steps": []}
        subj = await pop.new_subject(scen)
        eid = subj["entity_id"]
        rec = {"id": v["id"], "dimension": v["dimension"], "hand_expression": v["hand"], "expected": v["expected"]}
        try:
            await pop.warm_up(eid)
            idc = dict(lv.get("identity", {}))
            org_active = idc.pop("org_active", None)
            cred = idc.pop("credential_age_days", None)
            if idc:
                await pop.apply_identity(eid, idc)
            if cred is not None:
                await infra.x("UPDATE entities SET updated_at = NOW() - $2::interval WHERE entity_id=$1",
                              eid, timedelta(days=cred))
            if org_active is not None:
                oid = await pop.isolated_org()
                await infra.x("UPDATE entities SET org_id=$2 WHERE entity_id=$1", eid, oid)
                await infra.x("UPDATE organizations SET is_active=$2 WHERE org_id=$1", oid, org_active)
            evs = lv.get("events") or [{"event_type": "IDENTITY_ATTRIBUTE_CHANGE", "trust_dimension": "IDENTITY",
                                         "age_hours": 0}]
            last_id = None
            for e in evs:
                data = dict(e.get("event_data", {}))
                data["timestamp_occurred"] = (datetime.now(timezone.utc) - timedelta(hours=e["age_hours"])).isoformat()
                p = await infra.publish(eid, {"event_type": e["event_type"], "event_source": "SIEM",
                                              "trust_dimension": e["trust_dimension"],
                                              "trust_impact": e.get("trust_impact", -1 if e["event_type"] in
                                                                    oracle.PENALTY_TABLE else 0),
                                              "event_data": data}, cert=subj["certificate_id"])
                last_id = p["event_id"]
            row = None
            for _ in range(int(CFG.trial_timeout_s / 0.1)):
                row = await infra.q1("SELECT identity_trust, behavioral_trust, contextual_trust FROM trust_scores "
                                     "WHERE trigger_event_id=$1::uuid", last_id)
                if row:
                    break
                await asyncio.sleep(0.1)
            col = {"identity": "identity_trust", "behavioral": "behavioral_trust",
                   "contextual": "contextual_trust"}[v["dimension"]]
            got = float(row[col]) if row else None
            rec.update({"live_value": got, "live_ok": got is not None and abs(got - v["expected"]) <= 0.011})
        except Exception as ex:
            rec.update({"live_value": None, "live_ok": False, "error": str(ex)[:200]})
        await pop.retire(eid)
        out.append(rec)
    return out
