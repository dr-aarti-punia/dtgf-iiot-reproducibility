"""
R1.10 / R2.15 parameter calibration and sensitivity on the labelled scenario set
(built-in + red-team), with the reference model (oracle.py). These are
MODEL-LEVEL results (the model is validated against the live system by
`baselines/model_vs_live_agreement.json` and the oracle replay in closed_loop);
label them as such in the paper.

Sweeps (one factor at a time around the deployed values, plus weight policies):
  penalty_scale, decay lambda, window W, alpha, threshold shift, weight policy
For every setting: precision, recall, FPR, authorization flips vs. deployed,
false restrictions (benign restricted), missed restrictions (malicious not),
mean recovery time (hours, hourly re-evaluation, no new evidence).

Cadence test (R2.15): after a severe event, an adversary triggers bursts of
clean evaluations to pump history; we report H and the level after k rapid
evaluations for time-aware vs fixed alpha, and irregular cadences.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import oracle, stats
from . import scenarios as scen_mod
from .models import _entity, simulate_dtgf
from .config import rank
from .report_util import write_csv, write_json

HERE = Path(__file__).resolve().parents[1]


def _metrics(sc: list[dict], p: oracle.Params, ref: dict | None = None) -> dict:
    res = {s["id"]: simulate_dtgf(s, p) for s in sc}
    lab = {s["id"]: s["label"] for s in sc}
    tp = sum(1 for k, r in res.items() if lab[k] == "malicious" and rank(r["final"]) > rank(r["baseline"]))
    fn = sum(1 for k, r in res.items() if lab[k] == "malicious" and rank(r["final"]) <= rank(r["baseline"]))
    fp = sum(1 for k, r in res.items() if lab[k] == "benign" and rank(r["final"]) > rank(r["baseline"]))
    tn = sum(1 for k, r in res.items() if lab[k] == "benign" and rank(r["final"]) <= rank(r["baseline"]))
    c = stats.classification(tp, fp, tn, fn)
    flips = sum(1 for k in res if ref and res[k]["final"] != ref[k]["final"]) if ref else 0
    # audit fix N2: average only attacks whose SCORE is below the FULL_ACCESS threshold at the end of
    # the attack. An attack restricted by a gate alone has no score recovery ("not applicable", not 1 h).
    per_attack = {}
    for s in sc:
        if lab[s["id"]] == "malicious":
            left_band = bool(res[s["id"]]["trace"]) and res[s["id"]]["trace"][-1][1] < p.th_full
            per_attack[s["id"]] = recovery_hours(s, p) if left_band else "not applicable"
    rec = [r for r in per_attack.values() if isinstance(r, float)]
    return {"precision": c["precision"], "recall": c["recall_detection_rate"], "fpr": c["false_positive_rate"],
            "false_restrictions": fp, "missed_restrictions": fn, "authorization_flips_vs_deployed": flips,
            "mean_recovery_hours": (sum(rec) / len(rec)) if rec else None,
            "recovery_attacks_included": len(rec),
            "recovery_hours_per_attack": "; ".join(f"{k}={v if v is not None else 'not within 60 d'}"
                                                   for k, v in per_attack.items()),
            "never_recovers_within_60d": sum(1 for s in sc if lab[s["id"]] != "identity"
                                             and recovery_hours(s, p) is None
                                             and rank(simulate_dtgf(s, p)["final"]) > rank(simulate_dtgf(s, p)["baseline"])),
            "_levels": {k: r["final"] for k, r in res.items()}}


def recovery_hours(s: dict, p: oracle.Params, max_hours: int = 24 * 60):
    """Hours until the SCORE-based level returns to the baseline and STAYS there, with hourly
    evaluations and no new evidence (a score that falls out again has not recovered). Gate G7 / revocations follow the governance lifecycle (cooldown,
    approvals) and are excluded here: this measures the scoring dynamics only."""
    r = simulate_dtgf(s, p)
    if rank(r["final"]) <= rank(r["baseline"]):
        return 0.0
    # rebuild the evidence of the scenario, then age it hour by hour
    from .models import _events
    from datetime import datetime, timezone
    today = datetime.now(timezone.utc).date()
    e = _entity(s, today)
    e.qualifying_evaluations = 99
    events = []
    for t, kind, x in _events(s):
        if kind == "event":
            ctx = x["event_data"] if x.get("trust_dimension") == "CONTEXTUAL" else None
            events.append(oracle.Event(x["event_type"], x.get("trust_dimension", "BEHAVIORAL"),
                                       float(x.get("trust_impact", 0)), x.get("event_source", "IAM"), 0.0, ctx))
        elif kind != "event":
            return None   # identity / org changes do not recover by time
    q = oracle.Params(**{**p.as_dict(), "gates": False, "onboarding_gate": False})
    h = r["h"]   # audit fix B2: H after the last evaluation (was: the last aggregate score T)
    back = None
    for hour in range(1, max_hours + 1):
        for o in events:
            o.age_hours += 1
        ev = oracle.evaluate(e, events, h, 1.0, q, today=today)
        h = ev.h_next
        if rank(ev.final_level) > rank(r["baseline"]):
            back = None
        elif back is None:
            back = float(hour)
    return back


def cadence_test(p: oracle.Params) -> list[dict]:
    """History pumping: H after k rapid clean evaluations following a severe drop."""
    rows = []
    e = oracle.Entity(qualifying_evaluations=99)
    for mode in ("time_aware", "fixed_alpha"):
        q = oracle.Params(**{**p.as_dict(), "time_aware": mode == "time_aware", "gates": False,
                             "onboarding_gate": False})
        for gap_s, label in [(1, "burst 1 s"), (60, "every 1 min"), (3600, "hourly"), (86400, "daily")]:
            h = 40.0   # history after an incident
            for k in range(1, 11):
                ev = oracle.evaluate(e, [], h, gap_s / 3600.0, q)
                h = ev.h_next
                if k in (1, 3, 5, 10):
                    rows.append({"alpha_mode": mode, "cadence": label, "evaluations": k, "H": round(h, 4),
                                 "T": round(ev.overall, 4), "level": ev.final_level})
    # irregular: alternating 1 s and 23 h gaps
    for mode in ("time_aware", "fixed_alpha"):
        q = oracle.Params(**{**p.as_dict(), "time_aware": mode == "time_aware", "gates": False,
                             "onboarding_gate": False})
        h = 40.0
        for k, gap in enumerate([1, 82800, 1, 82800, 1, 82800], 1):
            ev = oracle.evaluate(e, [], h, gap / 3600.0, q)
            h = ev.h_next
        rows.append({"alpha_mode": mode, "cadence": "irregular 1 s / 23 h x3", "evaluations": 6,
                     "H": round(h, 4), "T": round(ev.overall, 4), "level": ev.final_level})
    return rows


def run(outdir: Path, redteam_dir: Path | None = None) -> dict:
    sc = [s for s in scen_mod.load(redteam_dir) if s["label"] in ("malicious", "benign")]
    base = oracle.Params()
    ref = _metrics(sc, base)
    rows = []

    def add(factor, value, p):
        m = _metrics(sc, p, ref["_levels"] and {k: {"final": v} for k, v in ref["_levels"].items()})
        rows.append({"factor": factor, "value": value, **{k: v for k, v in m.items() if not k.startswith("_")}})

    add("deployed", "-", base)
    for v in (0.5, 0.75, 1.25, 1.5, 2.0):
        add("penalty_scale", v, oracle.Params(**{**base.as_dict(), "penalty_scale": v}))
    for v in (0.01, 0.025, 0.1, 0.2):
        add("decay_lambda_per_day", v, oracle.Params(**{**base.as_dict(), "decay_lambda": v}))
    for v in (7, 14, 60):
        add("window_days", v, oracle.Params(**{**base.as_dict(), "window_days": v}))
    for v in (0.5, 0.7, 0.95):
        add("alpha", v, oracle.Params(**{**base.as_dict(), "alpha": v}))
    for d in (-10, -5, 5, 10):
        add("threshold_shift", d, oracle.Params(**{**base.as_dict(), "th_full": base.th_full + d,
                                                   "th_limited": base.th_limited + d,
                                                   "th_read_only": base.th_read_only + d,
                                                   "th_monitoring": base.th_monitoring + d,
                                                   "th_temp": base.th_temp + d}))
    pol = json.loads((HERE / "calibration_policies.json").read_text(encoding="utf-8"))
    for name, w in pol.items():
        if name.startswith("_"):
            continue
        add("weight_policy", name, oracle.Params(**{**base.as_dict(), "w_identity": w[0], "w_behavioral": w[1],
                                                    "w_contextual": w[2], "w_historical": w[3]}))
    write_csv(outdir / "sensitivity.csv", rows)
    # threshold trade-off curve (FULL_ACCESS threshold only)
    curve = []
    for th in range(70, 96, 1):
        m = _metrics(sc, oracle.Params(**{**base.as_dict(), "th_full": th}))
        curve.append({"th_full_access": th, "recall": m["recall"], "fpr": m["fpr"], "precision": m["precision"]})
    write_csv(outdir / "threshold_tradeoff.csv", curve)
    write_csv(outdir / "alpha_cadence.csv", cadence_test(base))
    write_json(outdir / "calibration_meta.json", {
        "scenarios": [s["id"] for s in sc], "n_malicious": sum(s["label"] == "malicious" for s in sc),
        "n_benign": sum(s["label"] == "benign" for s in sc), "deployed_params": base.as_dict(),
        "level": "model-level (reference model); validated against the live system in closed_loop/baselines",
        "recovery_definition": recovery_hours.__doc__.strip(),
        "recovery_average": "mean over attacks whose score is below the FULL_ACCESS threshold at the end of the "
                            "attack; attacks whose score never left the band are 'not applicable'"})
    return {"settings": len(rows), "deployed": {k: rows[0][k] for k in ("recall", "fpr", "precision")}}
