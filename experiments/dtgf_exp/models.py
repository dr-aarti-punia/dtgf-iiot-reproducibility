"""
Access-control models replayed on the SAME scenario workload (R1.10, R2.4).

  DTGF (reference model)  oracle.py with the deployed parameters (also checked
                          against the live run: agreement is reported)
  DTGF-weighted-only      same, gates G2..G8 off (ablation, R1.6/R2.8)
  DTGF-fixed-alpha        same, alpha fixed per evaluation (ablation, R2.15)
  RBAC                    static role permissions; evidence is not consulted
  ABAC                    per-request attribute rules (contract, certificate, org,
                          MFA for privileged ops, registered device, VPN, country,
                          office hours) re-evaluated on every request; no history
  ABAC+lockout            ABAC plus the usual IAM account lockout
                          (>= 5 failed logins / MFA failures in 15 min -> locked)
  ZT-risk                 continuous zero-trust risk score without identity
                          gates or history: 100 - sum of penalties of the last
                          15 min (no decay), same threshold ladder
The ledger is not on the decision path in DTGF, so "DTGF without blockchain"
makes the same decisions by construction; its difference is latency/audit and is
measured in the load test (LEDGER_MODE=off vs mock/fabric), not here.

Every model returns the access level a request made right after the scenario
would get (the attacker keeps the context of its last request).
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from . import oracle
from .config import LEVELS, rank

ORG_COUNTRIES = {"factory": ("India",), "vendor": ("Germany",), "auditor": ("India",), "isolated": ("India",)}


def _entity(scen: dict, today: date) -> oracle.Entity:
    et = scen["entity_type"]
    org = scen["org"]
    e = oracle.Entity(entity_type=et, org_countries=ORG_COUNTRIES.get(org, ("India",)),
                      mfa=scen.get("profile", {}).get("mfa", et == "HUMAN"),
                      certificate_id="CERT-SUBJECT", certificate_expiry=today + timedelta(days=365),
                      credential_age_days=0, onboarded_hours_ago=73, qualifying_evaluations=0)
    if org == "vendor" and et == "HUMAN":
        e.contract_start, e.contract_expiry = today - timedelta(days=100), today + timedelta(days=200)
    return e


def _apply_identity(e: oracle.Entity, ch: dict, today: date):
    for k, v in ch.items():
        if k == "mfa_enabled":
            e.mfa = bool(v)
        elif k == "certificate_expiry_days":
            e.certificate_expiry = today + timedelta(days=int(v))
        elif k == "contract_expiry_days":
            e.contract_start = e.contract_start or today - timedelta(days=200)
            e.contract_expiry = today + timedelta(days=int(v))


def _events(scen: dict):
    """Yield (t_seconds, kind, payload) in scenario order."""
    t = 0.0
    for st in scen["steps"]:
        t += float(st.get("delay_s", 0) or 0)
        if "identity" in st:
            yield t, "identity", st["identity"]
        if "org" in st:
            yield t, "org", st["org"]
        if "event" in st:
            ev = dict(st["event"])
            data = {k: ("CERT-SUBJECT" if v == "{CERT}" else v) for k, v in ev.get("event_data", {}).items()}
            ev["event_data"] = data
            yield t, "event", ev


def simulate_dtgf(scen: dict, p: oracle.Params, warmup: int = 6, today: date | None = None) -> dict:
    today = today or datetime.now(timezone.utc).date()
    e = _entity(scen, today)
    h, qualifying = p.h0, 0
    last_dt = 73.0   # first evaluation: time since enrolment
    lvl = None
    for _ in range(warmup):
        e.qualifying_evaluations = qualifying
        ev = oracle.evaluate(e, [], h, last_dt, p, today=today)
        h, lvl = ev.h_next, ev.final_level
        qualifying += ev.overall >= p.th_limited
        last_dt = 0.05 / 3600
    baseline = lvl
    events: list[oracle.Event] = []
    t_prev = 0.0
    trace = []
    for t, kind, x in _events(scen):
        if kind == "identity":
            _apply_identity(e, x, today)
            continue
        if kind == "org":
            e.org_active = bool(x.get("is_active", True))
            continue
        for o in events:
            o.age_hours += (t - t_prev) / 3600
        t_prev = t
        ctx = x["event_data"] if x.get("trust_dimension") == "CONTEXTUAL" else None
        o = oracle.Event(x["event_type"], x.get("trust_dimension", "BEHAVIORAL"), float(x.get("trust_impact", 0)),
                         x.get("event_source", "IAM"), 0.0, ctx)
        events.append(o)
        e.qualifying_evaluations = qualifying
        ev = oracle.evaluate(e, events, h, max(last_dt, 1e-6), p, trigger=o, today=today)
        h = ev.h_next
        qualifying += ev.overall >= p.th_limited
        last_dt = 0.3 / 3600
        lvl = ev.final_level
        trace.append((x["event_type"], round(ev.overall, 2), ev.final_level))
    return {"baseline": baseline, "final": lvl, "trace": trace, "h": h}


def simulate_rbac(scen: dict, **_) -> dict:
    return {"baseline": "FULL_ACCESS", "final": "FULL_ACCESS"}


def _abac_level(e: oracle.Entity, ctx: dict | None, today: date) -> str:
    lvl = "FULL_ACCESS"
    if not e.org_active or (e.contract_expiry and e.contract_expiry < today):
        return "TEMPORARY_REVOCATION"
    if e.entity_type in ("DEVICE", "SERVICE") and (not e.certificate_id or
                                                   (e.certificate_expiry and e.certificate_expiry <= today)):
        return "TEMPORARY_REVOCATION"
    if e.entity_type == "HUMAN" and not e.mfa:
        lvl = oracle.most_restrictive(lvl, "LIMITED_ACCESS")
    if ctx:
        pen, why = oracle.request_penalty(ctx, e, oracle.Params())
        if "device" in why or "non_vpn" in why:
            lvl = oracle.most_restrictive(lvl, "READ_ONLY")
        if "location" in why or "off_hours" in why:
            lvl = oracle.most_restrictive(lvl, "LIMITED_ACCESS")
    return lvl


def simulate_abac(scen: dict, lockout: bool = False, today: date | None = None, **_) -> dict:
    today = today or datetime.now(timezone.utc).date()
    e = _entity(scen, today)
    ctx, fails = None, []
    for t, kind, x in _events(scen):
        if kind == "identity":
            _apply_identity(e, x, today)
        elif kind == "org":
            e.org_active = bool(x.get("is_active", True))
        else:
            if x.get("trust_dimension") == "CONTEXTUAL":
                ctx = x["event_data"]
            if x["event_type"] in ("LOGIN_FAILURE", "MFA_FAILURE"):
                fails.append(t)
    lvl = _abac_level(e, ctx, today)
    if lockout and len(fails) >= 5:
        lvl = oracle.most_restrictive(lvl, "TEMPORARY_REVOCATION")
    return {"baseline": "FULL_ACCESS", "final": lvl}


def simulate_zt(scen: dict, p: oracle.Params | None = None, **_) -> dict:
    p = p or oracle.Params()
    risk = 0.0
    e = _entity(scen, datetime.now(timezone.utc).date())
    for t, kind, x in _events(scen):
        if kind != "event":
            continue
        risk += oracle.PENALTY_TABLE.get(x["event_type"], 0.0)
        if x.get("trust_dimension") == "CONTEXTUAL":
            risk += oracle.request_penalty(x["event_data"], e, p)[0]
    return {"baseline": "FULL_ACCESS", "final": oracle.ladder(max(0.0, 100.0 - risk), p)}


def all_models(deployed: oracle.Params) -> dict:
    wo = oracle.Params(**{**deployed.as_dict(), "gates": False, "onboarding_gate": False})
    fa = oracle.Params(**{**deployed.as_dict(), "time_aware": False})
    return {
        "DTGF": lambda s: simulate_dtgf(s, deployed),
        "DTGF-weighted-only": lambda s: simulate_dtgf(s, wo),
        "DTGF-fixed-alpha": lambda s: simulate_dtgf(s, fa),
        "RBAC": simulate_rbac,
        "ABAC": lambda s: simulate_abac(s, lockout=False),
        "ABAC+lockout": lambda s: simulate_abac(s, lockout=True),
        "ZT-risk": lambda s: simulate_zt(s, deployed),
    }


def restricted(res: dict) -> bool:
    return rank(res["final"]) > rank(res["baseline"])
