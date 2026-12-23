"""
Reference model of DTGF-IIoT written from the (revised) paper equations, NOT by
importing the trust-service code. It is used to

  * compute the expected values of the test vectors (R2.14),
  * check every live evaluation of the closed loop (scoring accuracy, reported
    separately from enforcement consistency, R1.3),
  * run the offline calibration / sensitivity sweeps (R1.10, R2.15) and the
    weighted-only ablation baseline.

Equations (paper numbering may differ after revision; parameters are inputs):
  T_I = 30*cert_valid + 20*mfa + 25*contract_active + 15*org_active + 10*cred_fresh
  T_B = clamp(100 - sum_i P(type_i) * exp(-lambda * age_i_days)),  age_i <= W
  T_C = clamp(100 - request_penalty - sum_j |impact_j| * exp(-lambda * age_j_days)),
        j = stored CONTEXTUAL events with impact < 0 (the trigger event itself excluded
        when its live request parameters are evaluated instead)
  T_k = w_I T_I + w_B T_B + w_C T_C + w_H H_(k-1)
  H_k = a_k T_k + (1 - a_k) H_(k-1),  a_k = 1 - (1 - alpha)^(dt_k / dt_ref)
  level = threshold ladder(T_k); final = most restrictive(level, gate caps G2..G8)

Known interpretation choices (mirrors the spec text, documented in README):
  * office hours 06:00-22:00 are read in the offset carried by request_time
    (send an explicit request_time with a timezone to get deterministic results);
  * positive events (LOGIN_SUCCESS, MFA_SUCCESS, ...) do not raise any dimension.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from typing import Optional

from .config import LEVELS, rank

PENALTY_TABLE = {
    "LOGIN_FAILURE": 10.0,
    "MFA_FAILURE": 10.0,
    "POLICY_VIOLATION": 20.0,
    "UNAUTHORIZED_ACCESS": 30.0,
    "SUSPICIOUS_LOGIN": 30.0,
    "DATA_EXFILTRATION_INDICATOR": 50.0,
}
SEVERE_CORROBORATING = {"UNAUTHORIZED_ACCESS", "SUSPICIOUS_LOGIN", "POLICY_VIOLATION"}
CTX_DEVICE, CTX_LOCATION, CTX_NON_VPN, CTX_OFF_HOURS = 30.0, 20.0, 20.0, 15.0


@dataclass
class Params:
    w_identity: float = 0.20
    w_behavioral: float = 0.35
    w_contextual: float = 0.25
    w_historical: float = 0.20
    th_full: float = 80
    th_limited: float = 60
    th_read_only: float = 40
    th_monitoring: float = 25
    th_temp: float = 10
    decay_lambda: float = 0.05        # per day
    window_days: float = 30
    alpha: float = 0.85
    ref_hours: float = 24.0
    time_aware: bool = True
    h0: float = 50.0
    penalty_scale: float = 1.0        # sensitivity: multiplies every penalty
    gates: bool = True
    onboarding_gate: bool = True
    onboard_min_evals: int = 5
    onboard_min_hours: float = 72.0
    cert_mandatory_types: tuple = ("DEVICE", "SERVICE")
    cert_grace_days: int = 7
    exfil_hours: float = 24.0
    pattern_gate: bool = True         # G9 (added 21 Dec 2026)
    burst_failures: int = 5
    burst_minutes: float = 10.0
    pattern_hours: float = 24.0

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class Entity:
    entity_type: str = "HUMAN"          # HUMAN | DEVICE | SERVICE
    org_active: bool = True
    org_countries: tuple = ("India",)
    mfa: bool = True
    certificate_id: Optional[str] = "CERT-X"
    certificate_expiry: Optional[date] = None
    contract_start: Optional[date] = None
    contract_expiry: Optional[date] = None
    credential_age_days: float = 10
    is_blocked: bool = False
    block_type: Optional[str] = None
    onboarded_hours_ago: float = 73.0
    qualifying_evaluations: int = 5


@dataclass
class Event:
    event_type: str
    dimension: str = "BEHAVIORAL"
    impact: float = 0.0
    source: str = "SIEM"
    age_hours: float = 0.0
    context: Optional[dict] = None     # request attributes of a contextual event


@dataclass
class Evaluation:
    t_identity: float
    t_behavioral: float
    t_contextual: float
    h_prev: float
    overall: float
    score_level: str
    gates_hit: list
    final_level: str
    alpha_k: float
    h_next: float
    steps: dict = field(default_factory=dict)


def ladder(t: float, p: Params) -> str:
    if t >= p.th_full:
        return "FULL_ACCESS"
    if t >= p.th_limited:
        return "LIMITED_ACCESS"
    if t >= p.th_read_only:
        return "READ_ONLY"
    if t >= p.th_monitoring:
        return "ENHANCED_MONITORING"
    if t >= p.th_temp:
        return "TEMPORARY_REVOCATION"
    return "IMMEDIATE_REVOCATION"


def most_restrictive(*levels: str) -> str:
    return LEVELS[max(rank(l) for l in levels)]


def identity_score(e: Entity, today: date) -> tuple[float, dict]:
    cert = bool(e.certificate_id) and (e.certificate_expiry is None or e.certificate_expiry > today)
    if e.contract_start is None and e.contract_expiry is None:
        contract = True
    else:
        contract = not ((e.contract_start and e.contract_start > today) or
                        (e.contract_expiry and e.contract_expiry < today))
    fresh = e.credential_age_days < 90
    parts = {"cert": 30.0 * cert, "mfa": 20.0 * e.mfa, "contract": 25.0 * contract,
             "org": 15.0 * e.org_active, "credential": 10.0 * fresh}
    return sum(parts.values()), parts


def _decayed(penalties: list[tuple[float, float]], p: Params) -> float:
    """penalties: (P, age_days). Returns the decayed sum inside the window."""
    tot = 0.0
    for pen, age in penalties:
        if age <= p.window_days:
            tot += abs(pen) * p.penalty_scale * math.exp(-p.decay_lambda * max(0.0, age))
    return tot


def behavioral_score(events: list[Event], p: Params) -> tuple[float, float]:
    s = _decayed([(PENALTY_TABLE[e.event_type], e.age_hours / 24.0)
                  for e in events if e.event_type in PENALTY_TABLE], p)
    return max(0.0, min(100.0, 100.0 - s)), s


def request_penalty(ctx: Optional[dict], e: Entity, p: Params) -> tuple[float, list]:
    if not ctx:
        return 0.0, []
    pen, why = 0.0, []
    if ctx.get("device_id") and e.certificate_id and ctx["device_id"] != e.certificate_id:
        pen += CTX_DEVICE; why.append("device")
    if ctx.get("is_vpn", True) is False:
        pen += CTX_NON_VPN; why.append("non_vpn")
    loc = ctx.get("location")
    if loc and not any(c in loc for c in e.org_countries):
        pen += CTX_LOCATION; why.append("location")
    rt = ctx.get("request_time")
    if rt is not None:
        t = (datetime.fromisoformat(rt) if isinstance(rt, str) else rt).time()
        if not (time(6, 0) <= t <= time(22, 0)):
            pen += CTX_OFF_HOURS; why.append("off_hours")
    return pen * p.penalty_scale, why


def contextual_score(events: list[Event], trigger: Optional[Event], e: Entity, p: Params) -> tuple[float, dict]:
    """Eq. 9: every contextual event in the window counts with all anomalies it revealed
    (or its recorded impact, if larger), decayed by age; the trigger is no special case."""
    unscaled = Params(**{**p.as_dict(), "penalty_scale": 1.0})   # _decayed applies the scale
    pens, why = [], []
    for x in events:
        if x.dimension != "CONTEXTUAL":
            continue
        rp, w = request_penalty(x.context, e, unscaled)
        pens.append((max(rp, -x.impact, 0.0), x.age_hours / 24.0))
        if x is trigger:
            why = w
    s = _decayed(pens, p)
    return max(0.0, min(100.0, 100.0 - s)), {"request_why": why, "stored": s}


def gates(score_level: str, e: Entity, events: list[Event], today: date, p: Params) -> list[dict]:
    hits = []
    if p.gates:
        if e.is_blocked:
            hits.append(("G2_BLOCKED", "IMMEDIATE_REVOCATION" if e.block_type == "IMMEDIATE_REVOCATION"
                         else "TEMPORARY_REVOCATION"))
        if not e.org_active:
            hits.append(("G3_ORG_INACTIVE", "TEMPORARY_REVOCATION"))
        if (e.contract_expiry and e.contract_expiry < today) or (e.contract_start and e.contract_start > today):
            hits.append(("G4_CONTRACT_INVALID", "ENHANCED_MONITORING"))
        if e.entity_type.upper() in p.cert_mandatory_types:
            if not e.certificate_id:
                hits.append(("G5_CERT_INVALID", "TEMPORARY_REVOCATION"))
            elif e.certificate_expiry is not None and e.certificate_expiry <= today:
                hits.append(("G5_CERT_INVALID", "READ_ONLY" if (today - e.certificate_expiry).days <= p.cert_grace_days
                             else "TEMPORARY_REVOCATION"))
        if e.entity_type.upper() == "HUMAN" and not e.mfa:
            hits.append(("G6_NO_MFA_PRIVILEGED", "LIMITED_ACCESS"))
        horizon = min(p.exfil_hours, e.onboarded_hours_ago)
        recent = [x for x in events if x.age_hours <= horizon]
        exf = [x for x in recent if x.event_type == "DATA_EXFILTRATION_INDICATOR"]
        other = any(x.event_type in SEVERE_CORROBORATING for x in recent)
        if exf and (other or len({x.source for x in exf}) >= 2):
            hits.append(("G7_CORROBORATED_EXFIL", "IMMEDIATE_REVOCATION"))
        if p.pattern_gate:
            ph = min(p.pattern_hours, e.onboarded_hours_ago)
            bh = min(p.burst_minutes / 60.0, e.onboarded_hours_ago)
            auth = {"LOGIN_FAILURE", "MFA_FAILURE"}
            n_fail = sum(1 for x in events if x.event_type in auth and x.age_hours <= bh)
            inwin = [x.event_type for x in events if x.age_hours <= ph
                     and (x.event_type in SEVERE_CORROBORATING or x.event_type in auth)]
            if n_fail >= p.burst_failures or (any(t in SEVERE_CORROBORATING for t in inwin) and len(inwin) >= 2):
                hits.append(("G9_ATTACK_PATTERN", "ENHANCED_MONITORING"))
    if p.onboarding_gate and (e.onboarded_hours_ago < p.onboard_min_hours
                              or e.qualifying_evaluations < p.onboard_min_evals):
        hits.append(("G8_ONBOARDING", "LIMITED_ACCESS"))
    return [{"gate": g, "cap": c} for g, c in hits]


def alpha_k(dt_hours: Optional[float], p: Params) -> float:
    if not p.time_aware:
        return p.alpha
    if dt_hours is None or dt_hours <= 0:
        return 0.0
    return 1.0 - (1.0 - p.alpha) ** (dt_hours / p.ref_hours)


def evaluate(e: Entity, events: list[Event], h_prev: float, dt_hours: Optional[float],
             p: Params, trigger: Optional[Event] = None, today: Optional[date] = None) -> Evaluation:
    today = today or datetime.now(timezone.utc).date()
    ti, ti_parts = identity_score(e, today)
    tb, tb_pen = behavioral_score(events, p)
    tc, tc_parts = contextual_score(events, trigger, e, p)
    t = p.w_identity * ti + p.w_behavioral * tb + p.w_contextual * tc + p.w_historical * h_prev
    t = max(0.0, min(100.0, t))
    lvl = ladder(t, p)
    hits = gates(lvl, e, events, today, p)
    final = most_restrictive(lvl, *[h["cap"] for h in hits])
    a = alpha_k(dt_hours, p)
    h_next = max(0.0, min(100.0, a * t + (1 - a) * h_prev))
    return Evaluation(ti, tb, tc, h_prev, t, lvl, hits, final, a, h_next,
                      {"identity_parts": ti_parts, "behavioral_penalty": tb_pen, "contextual": tc_parts})
