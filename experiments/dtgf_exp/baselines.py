"""Compare DTGF with the baseline models on one recorded workload.

Input: trials.jsonl and scenarios_used.json from closed_loop/. 'DTGF-live' is what
the system enforced; the other rows replay each model over the same trials.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import oracle, stats
from .models import all_models, restricted
from .report_util import write_csv, write_json


def _deployed_params(cl_dir: Path) -> oracle.Params:
    p = oracle.Params()
    mf = cl_dir / "manifest.json"
    if mf.exists():
        pol = json.loads(mf.read_text(encoding="utf-8")).get("active_policy") or {}
        for a, b in [("w_identity", "weight_identity"), ("w_behavioral", "weight_behavioral"),
                     ("w_contextual", "weight_contextual"), ("w_historical", "weight_historical"),
                     ("th_full", "threshold_full_access"), ("th_limited", "threshold_limited"),
                     ("th_read_only", "threshold_read_only"), ("th_monitoring", "threshold_monitoring"),
                     ("th_temp", "threshold_temp_revoke")]:
            if pol.get(b) is not None:
                setattr(p, a, float(pol[b]))
    return p


def run(cl_dir: Path, outdir: Path) -> dict:
    trials = [json.loads(l) for l in (cl_dir / "trials.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    trials = [t for t in trials if t.get("final_enforced_level")]
    scen = {s["id"]: s for s in json.loads((cl_dir / "scenarios_used.json").read_text(encoding="utf-8"))}
    p = _deployed_params(cl_dir)
    models = all_models(p)
    sim = {m: {sid: f(s) for sid, s in scen.items()} for m, f in models.items()}

    rows, levels = [], []
    detect = [t for t in trials if t["label"] in ("malicious", "benign")]

    def metrics(name, is_restricted, delay=None):
        tp = sum(1 for t in detect if t["label"] == "malicious" and is_restricted(t))
        fn = sum(1 for t in detect if t["label"] == "malicious" and not is_restricted(t))
        fp = sum(1 for t in detect if t["label"] == "benign" and is_restricted(t))
        tn = sum(1 for t in detect if t["label"] == "benign" and not is_restricted(t))
        c = stats.classification(tp, fp, tn, fn)
        # identity scenarios
        idt = [t for t in trials if t["label"] == "identity"]
        rows.append({"model": name, "trials": len(detect), **{k: c[k] for k in
                     ("tp", "fp", "tn", "fn", "precision", "recall_detection_rate", "false_positive_rate", "f1")},
                     "recall_ci95": _ci(c["recall_ci"]), "fpr_ci95": _ci(c["fpr_ci"]),
                     "identity_changes_restricted": f"{sum(1 for t in idt if is_restricted(t))}/{len(idt)}",
                     "detection_delay_ms_mean": delay})

    live_delay = stats.mean_ci([t.get("event_to_pep_ms") for t in detect
                                if t["label"] == "malicious" and t["restricted"]])["mean"]
    metrics("DTGF-live (measured)", lambda t: t["restricted"], live_delay)
    for m in models:
        metrics(m + " (replay)", lambda t, m=m: restricted(sim[m][t["scenario"]]))
    write_csv(outdir / "comparison.csv", rows)

    for sid, s in scen.items():
        live = [t for t in trials if t["scenario"] == sid]
        levels.append({"scenario": sid, "label": s["label"],
                       "live_enforced": ";".join(sorted({t["final_enforced_level"] for t in live})),
                       **{m: sim[m][sid]["final"] for m in models}})
    write_csv(outdir / "per_scenario_levels.csv", levels)

    agree = sum(1 for t in trials if sim["DTGF"][t["scenario"]]["final"] == t["final_enforced_level"])
    write_json(outdir / "model_vs_live_agreement.json", {
        "trials": len(trials), "dtgf_model_equals_live_enforced": stats.wilson(agree, len(trials)),
        "disagreements": [{"scenario": t["scenario"], "rep": t["rep"], "live": t["final_enforced_level"],
                           "model": sim["DTGF"][t["scenario"]]["final"]} for t in trials
                          if sim["DTGF"][t["scenario"]]["final"] != t["final_enforced_level"]][:20],
        "params": p.as_dict()})
    return {r["model"]: (r["recall_detection_rate"], r["false_positive_rate"]) for r in rows}


def _ci(c):
    return None if c["p"] is None else f"[{c['ci95_low']:.3f}, {c['ci95_high']:.3f}]"
