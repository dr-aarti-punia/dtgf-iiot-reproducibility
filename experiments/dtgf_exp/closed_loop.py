"""Closed-loop experiment: evidence -> Kafka -> trust -> outbox -> governance -> PEP -> ledger.

Every (scenario, repetition) cell uses a new entity. Output in closed_loop/:
  trials.jsonl       one record per trial
  per_scenario.csv   scores, levels and delays per scenario
  detection.json     precision, recall and FPR with Wilson intervals
  consistency.json   computed vs enforced vs PEP; scoring accuracy
  contingency.csv    scenario x entity type x organization
  event_traces.csv   per-event stage times, entity ids replaced by trial index
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from . import stats
from .config import CFG, LEVELS
from .pipeline import run_trial
from .workload import contingency, schedule
from .report_util import write_csv, write_json, jdump


async def run(infra, pop, scenarios: list[dict], outdir: Path, repetitions: int, log=print) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    cells = schedule(scenarios, repetitions, CFG.seed)
    trials = []
    with open(outdir / "trials.jsonl", "w", encoding="utf-8") as fh:
        for i, (s, r) in enumerate(cells, 1):
            rec = await run_trial(infra, pop, s, r)
            rec["trial_index"] = i
            trials.append(rec)
            fh.write(jdump(rec) + "\n")
            fh.flush()
            log(f"[{i}/{len(cells)}] {s['id']} rep {r}: baseline={rec.get('baseline_level')} "
                f"computed={rec.get('final_computed_level')} enforced={rec.get('final_enforced_level')} "
                f"event->PEP={_f(rec.get('event_to_pep_ms'))} ms errors={rec['errors'] or '-'}")
    return summarize(trials, outdir)


def _f(x):
    return "-" if x is None else f"{x:.0f}"


def summarize(trials: list[dict], outdir: Path) -> dict:
    ok = [t for t in trials if not any(e.startswith("warmup") for e in t["errors"])]
    # per scenario
    by = defaultdict(list)
    for t in ok:
        by[t["scenario"]].append(t)
    rows = []
    for sid, ts in sorted(by.items()):
        levels = defaultdict(int)
        for t in ts:
            levels[t.get("final_enforced_level")] += 1
        d = stats.summarize([t.get("event_to_pep_ms") for t in ts])
        dd = stats.summarize([t.get("event_to_first_decision_ms") for t in ts])
        sc = stats.mean_ci([t.get("final_score") for t in ts])
        rows.append({
            "scenario": sid, "label": ts[0]["label"], "source": ts[0]["source"], "trials": len(ts),
            "baseline_levels": ";".join(sorted({t["baseline_level"] for t in ts})),
            "final_score_mean": sc["mean"], "final_score_ci95": _ci(sc),
            "enforced_levels": ";".join(f"{k}:{v}" for k, v in sorted(levels.items(), key=lambda kv: str(kv[0]))),
            "restricted_trials": sum(t["restricted"] for t in ts),
            "restriction_rate": sum(t["restricted"] for t in ts) / len(ts),
            "events_published": sum(t["n_events"] for t in ts),
            "events_ingested": sum(t["n_ingested"] for t in ts),
            "events_evaluated": sum(t["n_evaluated"] for t in ts),
            "event_to_decision_ms_mean": dd["mean"], "event_to_decision_ms_p95": dd["p95"],
            "event_to_pep_ms_mean": d["mean"], "event_to_pep_ms_p50": d["p50"], "event_to_pep_ms_p95": d["p95"],
            "event_to_pep_n": d["n"],
            "consistent_all": sum(1 for t in ts if t.get("consistent_computed_enforced")
                                  and t.get("consistent_pep_new_token") and t.get("consistent_pep_old_token")),
        })
    write_csv(outdir / "per_scenario.csv", rows)

    # detection (identity-state scenarios excluded)
    det = {}
    for scope, sel in [("all", lambda t: True), ("builtin", lambda t: t["source"] == "builtin"),
                       ("redteam", lambda t: t["source"].startswith("redteam"))]:
        tt = [t for t in ok if t["label"] in ("malicious", "benign") and sel(t)]
        if not tt:
            continue
        for basis in ("enforced", "computed"):
            key = "restricted" if basis == "enforced" else "computed_restricted"
            tp = sum(1 for t in tt if t["label"] == "malicious" and t[key])
            fn = sum(1 for t in tt if t["label"] == "malicious" and not t[key])
            fp = sum(1 for t in tt if t["label"] == "benign" and t[key])
            tn = sum(1 for t in tt if t["label"] == "benign" and not t[key])
            det[f"{scope}_{basis}"] = stats.classification(tp, fp, tn, fn)
        det[f"{scope}_detection_delay_ms"] = stats.summarize(
            [t.get("event_to_pep_ms") for t in tt if t["label"] == "malicious" and t["restricted"]])
    det["definition"] = ("detected = enforced level after the scenario is more restrictive than the entity's "
                         "baseline level; delay = first PEP refusal observed by the runner minus publish time of "
                         "the scenario's first event")
    write_json(outdir / "detection.json", det)

    # enforcement consistency
    n = len(ok)
    cons = {
        "trials": n,
        "computed_eq_enforced": stats.wilson(sum(1 for t in ok if t.get("consistent_computed_enforced")), n),
        "pep_new_token_matches_enforced": stats.wilson(sum(1 for t in ok if t.get("consistent_pep_new_token")), n),
        "pep_old_token_matches_enforced": stats.wilson(sum(1 for t in ok if t.get("consistent_pep_old_token")), n),
        "revocations": sum(1 for t in ok if t.get("final_enforced_level") in LEVELS[4:]),
        "old_token_refused_after_revocation": sum(
            1 for t in ok if t.get("final_enforced_level") in LEVELS[4:]
            and all(v is False for v in t["pep_final_old_token"].values())),
        "trials_not_settled": sum(1 for t in ok if not t.get("settled")),
        "inconsistent_trials": [{"trial": t["trial_index"], "scenario": t["scenario"],
                                 "computed": t.get("final_computed_level"), "enforced": t.get("final_enforced_level"),
                                 "pep_new": t.get("pep_final_new_token"), "pep_old": t.get("pep_final_old_token"),
                                 "expected": t.get("pep_final_expected")}
                                for t in ok if not (t.get("consistent_computed_enforced")
                                                    and t.get("consistent_pep_new_token")
                                                    and t.get("consistent_pep_old_token"))],
    }
    evals = sum(t.get("oracle_rows", 0) for t in ok)
    mism = [m for t in ok for m in t.get("oracle_mismatches", [])]
    cons["scoring_accuracy_vs_oracle"] = {"evaluations_checked": evals, "mismatches": len(mism),
                                          "agreement": stats.wilson(evals - len(mism), evals),
                                          "examples": mism[:10]}
    led = [l for t in ok for l in t.get("ledger", [])]
    if led:
        cons["ledger"] = {
            "mode_requested": CFG.ledger_mode,
            "decisions": len(led),
            "status_counts": {s: sum(1 for l in led if l["status"] == s) for s in {l["status"] for l in led}},
            "anchored_committed": stats.wilson(sum(1 for l in led if l["status"] == "COMMITTED"), len(led)),
            "anchor_observed_ms": stats.summarize([l["anchor_observed_ms"] for l in led if l["status"] == "COMMITTED"]),
            "note": "COMMITTED_MOCK = connector unreachable / in-memory fallback; counted as NOT anchored.",
        }
    write_json(outdir / "consistency.json", cons)

    # level coverage + transitions
    trans = defaultdict(int)
    for t in ok:
        trans[(t["baseline_level"], t.get("final_enforced_level"))] += 1
    write_csv(outdir / "transitions.csv", [{"from": a, "to": b, "trials": c} for (a, b), c in sorted(
        trans.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1])))])
    cov = {lvl: sum(1 for t in ok if t.get("final_enforced_level") == lvl) for lvl in LEVELS}

    ct = contingency(ok)
    write_csv(outdir / "contingency.csv", ct["rows"])

    tr = []
    for t in ok:
        for e in t["events"]:
            tr.append({"trial": t["trial_index"], "scenario": t["scenario"], "label": t["label"],
                       "event_type": e["event_type"], "ingest_ms": e.get("ingest_ms"),
                       "evaluate_ms": e.get("evaluate_ms"), "handoff_ms": e.get("handoff_ms"),
                       "event_to_decision_ms": e.get("event_to_decision_ms"),
                       "behavioral": _num(e.get("behavioral_trust")), "contextual": _num(e.get("contextual_trust")),
                       "overall": _num(e.get("overall_trust")), "score_level": e.get("score_level"),
                       "final_level": e.get("authorization_level"), "gov_outcome": e.get("gov_outcome"),
                       "ledger_status": e.get("ledger_status")})
    write_csv(outdir / "event_traces.csv", tr)

    summary = {"trials": len(trials), "usable_trials": n, "level_coverage": cov,
               "detection": {k: v for k, v in det.items() if k.endswith("_enforced")},
               "consistency": {k: cons[k] for k in ("computed_eq_enforced", "pep_new_token_matches_enforced",
                                                    "pep_old_token_matches_enforced")},
               "scoring_accuracy": cons["scoring_accuracy_vs_oracle"]["agreement"],
               "contingency_total_entities": ct["total_entities"]}
    write_json(outdir / "summary.json", summary)
    return summary


def _ci(m):
    return None if m["ci95_low"] is None else f"[{m['ci95_low']:.2f}, {m['ci95_high']:.2f}]"


def _num(x):
    return None if x is None else float(x)
