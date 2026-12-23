"""Builds paper-ready tables (Markdown) from a run directory. Only reads files
written by the other steps; prints 'not run' where a step is missing."""
from __future__ import annotations

import csv
import json
from pathlib import Path


def _j(p: Path):
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def _csv(p: Path):
    if not p.exists():
        return None
    with open(p, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def f(x, d=2):
    if x in (None, "", "None"):
        return "–"
    try:
        return f"{float(x):.{d}f}"
    except (TypeError, ValueError):
        return str(x)


def pct(x):
    return "–" if x in (None, "", "None") else f"{100 * float(x):.1f}%"


def wil(w):
    if not w or w.get("p") is None:
        return "–"
    return f"{w['k']}/{w['n']} = {100 * w['p']:.1f}% [{100 * w['ci95_low']:.1f}, {100 * w['ci95_high']:.1f}]"


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def build(run: Path) -> Path:
    L = [f"# DTGF-IIoT revision experiments — results of `{run.name}`", "",
         "Every number below was measured from the running system by `experiments/run.py` "
         "(or, where marked *model-level*, computed with the reference model on the same scenarios). "
         "Nothing is hardcoded. Raw files are in this run directory.", ""]
    m = _j(run / "closed_loop" / "manifest.json") or _j(run / "manifest.json")
    if m:
        dh = m.get("docker_host")
        L += ["## Test environment (R1.11, R2.13)", "",
              f"* Created: {m.get('created_at')}",
              f"* Docker host: {json.dumps(dh) if isinstance(dh, dict) else dh}",
              f"* PostgreSQL: {m.get('postgresql')}",
              f"* Ledger requested: `{m.get('ledger', {}).get('mode_requested')}`, connector reports "
              f"`{m.get('ledger', {}).get('fabric_gateway')}`",
              f"* Active policy: {json.dumps(m.get('active_policy'))}",
              f"* Fixture: {m.get('fixture', {}).get('note')}",
              f"* PEP route probed: `{m.get('config', {}).get('pep_route')}`; repetitions: "
              f"{m.get('config', {}).get('repetitions')}; seed {m.get('config', {}).get('seed')}", ""]
        if m.get("containers"):
            L += [table(["container", "image", "CPU limit (nano)", "memory limit (bytes)"],
                        [[k, v.get("image"), v.get("nano_cpus"), v.get("memory_limit_bytes")]
                         for k, v in m["containers"].items()]), ""]

    vo, vl = _csv(run / "vectors" / "vectors_offline.csv"), _csv(run / "vectors" / "vectors_live.csv")
    L += ["## Independently calculated test vectors (R2.14)", ""]
    if vo:
        ok = sum(1 for r in vo if r["oracle_ok"] == "True" and r["service_ok"] in ("True", ""))
        L += [f"Offline: {ok}/{len(vo)} vectors agree (hand expression = reference model = trust-service function)."]
    if vl:
        ok = sum(1 for r in vl if r["live_ok"] == "True")
        L += [f"Live (real entity, evidence through Kafka, value read from trust_scores): {ok}/{len(vl)} agree.", "",
              table(["vector", "dimension", "hand expression", "expected", "live"],
                    [[r["id"], r["dimension"], f"`{r['hand_expression']}`", f(r["expected"], 3), f(r["live_value"], 2)]
                     for r in vl])]
    if not vo and not vl:
        L += ["not run"]
    L += [""]

    cl = run / "closed_loop"
    ps = _csv(cl / "per_scenario.csv")
    L += ["## Closed loop: evidence -> trust -> governance -> PEP -> ledger (R2.3, R1.2)", ""]
    if ps:
        L += [table(["scenario", "label", "n", "final T (mean [95% CI])", "enforced levels", "restricted",
                     "events pub/ingested/evaluated", "event->decision p95 ms", "event->PEP mean / p95 ms"],
                    [[r["scenario"], r["label"], r["trials"], f"{f(r['final_score_mean'])} {r['final_score_ci95'] or ''}",
                      r["enforced_levels"], f"{r['restricted_trials']}/{r['trials']}",
                      f"{r['events_published']}/{r['events_ingested']}/{r['events_evaluated']}",
                      f(r["event_to_decision_ms_p95"], 0),
                      f"{f(r['event_to_pep_ms_mean'], 0)} / {f(r['event_to_pep_ms_p95'], 0)}"] for r in ps]), ""]
        det = _j(cl / "detection.json") or {}
        rows = []
        for k, v in det.items():
            if isinstance(v, dict) and "tp" in v:
                rows.append([k, v["tp"], v["fp"], v["tn"], v["fn"], f(v["precision"], 3),
                             wil(v["recall_ci"]), wil(v["fpr_ci"])])
        L += ["### Detection (identity-state scenarios excluded)", "", det.get("definition", ""), "",
              table(["scope_basis", "TP", "FP", "TN", "FN", "precision", "detection rate (recall) [95% CI]",
                     "false-positive rate [95% CI]"], rows), ""]
        d = det.get("all_detection_delay_ms")
        if d:
            L += [f"Detection delay (event -> first PEP refusal), detected attacks: mean {f(d['mean'], 0)} ms "
                  f"[{f(d['ci95_low'], 0)}, {f(d['ci95_high'], 0)}], p50 {f(d['p50'], 0)}, p95 {f(d['p95'], 0)} ms "
                  f"(n={d['n']}).", ""]
        c = _j(cl / "consistency.json") or {}
        L += ["### Enforcement consistency, reported separately from scoring accuracy (R1.3)", "",
              table(["check", "result [95% CI]"], [
                  ["computed level == enforced level (active_authorizations)", wil(c.get("computed_eq_enforced"))],
                  ["PEP answer (re-authenticated token) == enforced level", wil(c.get("pep_new_token_matches_enforced"))],
                  ["PEP answer (token from before the scenario) == expected", wil(c.get("pep_old_token_matches_enforced"))],
                  ["old token refused after revocation", f"{c.get('old_token_refused_after_revocation')}/{c.get('revocations')}"],
                  ["trials not settled within timeout", c.get("trials_not_settled")],
                  ["scoring accuracy: evaluations equal to reference model",
                   wil((c.get("scoring_accuracy_vs_oracle") or {}).get("agreement"))],
              ]), ""]
        if c.get("ledger"):
            lg = c["ledger"]
            L += [f"Ledger anchoring: {wil(lg['anchored_committed'])} decisions COMMITTED; status counts "
                  f"{lg['status_counts']}; decision -> anchored observed p50 {f(lg['anchor_observed_ms']['p50'], 0)} ms, "
                  f"p95 {f(lg['anchor_observed_ms']['p95'], 0)} ms (poll 50 ms). {lg['note']}", ""]
        ct = _csv(cl / "contingency.csv")
        if ct:
            L += ["### Entity–scenario contingency table (one fresh entity per trial)", "",
                  table(["scenario", "entity type", "organization", "trials = entities"],
                        [[r["scenario"], r["entity_type"], r["org"], r["trials"]] for r in ct]), ""]
    else:
        L += ["not run", ""]

    lc = _j(run / "lifecycle" / "lifecycle_summary.json")
    L += ["## Lifecycle: revocation, recovery, repeated and concurrent requests (R1.3, R2.12)", ""]
    if lc:
        L += [table(["test", "passed", "event->revocation p50 ms", "fix->recovery mean ms", "cooldown configured s"],
                    [[k, f"{v['passed']}/{v['runs']}", f(v["event_to_revocation_ms"]["p50"], 0),
                      f(v["fix_to_recovery_ms"]["mean"], 0), v["cooldown_s_configured"]] for k, v in lc.items()]), ""]
    else:
        L += ["not run", ""]

    bc = _csv(run / "baselines" / "comparison.csv")
    L += ["## Baselines on the same workload (R1.10, R2.4)", ""]
    if bc:
        ag = _j(run / "baselines" / "model_vs_live_agreement.json") or {}
        L += [f"Reference model vs. live enforced level: {wil(ag.get('dtgf_model_equals_live_enforced'))}.", "",
              table(["model", "TP", "FP", "TN", "FN", "precision", "recall", "FPR", "F1",
                     "identity changes restricted"],
                    [[r["model"], r["tp"], r["fp"], r["tn"], r["fn"], f(r["precision"], 3),
                      f(r["recall_detection_rate"], 3), f(r["false_positive_rate"], 3), f(r["f1"], 3),
                      r["identity_changes_restricted"]] for r in bc]), ""]
    else:
        L += ["not run", ""]

    sv = _csv(run / "calibration" / "sensitivity.csv")
    L += ["## Parameter sensitivity (R1.10, R2.15) — *model-level*", ""]
    if sv:
        L += [table(["factor", "value", "precision", "recall", "FPR", "false restr.", "missed restr.",
                     "flips vs deployed", "mean score recovery h (restricted attacks)"],
                    [[r["factor"], r["value"], f(r["precision"], 3), f(r["recall"], 3), f(r["fpr"], 3),
                      r["false_restrictions"], r["missed_restrictions"], r["authorization_flips_vs_deployed"],
                      f(r["mean_recovery_hours"], 1)] for r in sv]), ""]
        ac = _csv(run / "calibration" / "alpha_cadence.csv")
        if ac:
            L += ["History pumping test (H starts at 40 after an incident):", "",
                  table(["alpha", "cadence", "evaluations", "H", "level"],
                        [[r["alpha_mode"], r["cadence"], r["evaluations"], r["H"], r["level"]] for r in ac]), ""]
    else:
        L += ["not run", ""]

    ls = _j(run / "load" / "load_summary.json")
    L += ["## Increasing load and stage breakdown (R2.13, R1.11)", ""]
    if ls:
        rows = []
        for n, v in ls["levels"].items():
            s = v["stages"]
            rows.append([n, f"{f(v['evaluated_per_s']['mean'])} [{f(v['evaluated_per_s']['ci95_low'])}, "
                            f"{f(v['evaluated_per_s']['ci95_high'])}]",
                         f(v["decisions_per_s"]["mean"]),
                         *[f"{f(s[k]['p50'], 1)} / {f(s[k]['p95'], 1)}" for k in
                           ("S1_ingest_ms", "S2_evaluate_commit_ms", "S3_handoff_decide_ms", "S4_event_to_pep_ms",
                            "S5_decision_to_anchor_ms", "event_to_decision_ms")],
                         v["not_ingested"]])
        L += [f"Window {ls['duration_s']} s after {ls['warmup_s']} s warm-up, {ls['reps']} repetitions per level, "
              f"ledger `{ls['ledger_mode']}`, PEP route `{ls['pep_route']}`. Stage cells: p50 / p95 ms.", "",
              table(["concurrent entities", "evaluated events/s [95% CI]", "decisions/s", "S1 ingest",
                     "S2 evaluate+commit", "S3 hand-off+decision", "S4 event->PEP", "S5 decision->ledger",
                     "event->decision", "not ingested"], rows), ""]
        rows = []
        for n, v in ls["levels"].items():
            for k, s in v["micro"].items():
                rows.append([n, k, s["n"], f(s["p50"], 1), f(s["p95"], 1), f(s["p99"], 1)])
        L += ["Micro-benchmarks at the same concurrency:", "",
              table(["concurrency", "metric", "n", "p50 ms", "p95 ms", "p99 ms"], rows), ""]
    else:
        L += ["not run", ""]

    fs = _j(run / "faults" / "faults_summary.json")
    L += ["## Fault injection (R1.8)", ""]
    if fs:
        L += [table(["fault", "runs recovered", "recovery ms mean [95% CI]", "access kept after attack ms (mean)",
                     "stale unsafe probes", "unavailable probes", "missed events", "inconsistent at end",
                     "hand-offs retried OK / dead", "ledger status after"],
                    [[k, f"{v['recovered_runs']}/{v['runs']}",
                      f"{f(v['recovery_ms']['mean'], 0)} [{f(v['recovery_ms']['ci95_low'], 0)}, "
                      f"{f(v['recovery_ms']['ci95_high'], 0)}]",
                      f(v["access_kept_after_attack_ms"]["mean"], 0), wil(v["stale_unsafe_share"]),
                      wil(v["unavailable_share"]), f"{v['missed_events']}/{v['events_acked']}", v["inconsistent_end"],
                      f"{v['recovered_handoffs']} / {v['dead_handoffs']}", v["ledger_status_after"]]
                     for k, v in fs.items()]), "",
              "`none` is the control run (same protocol, nothing stopped): compare every fault with it.", ""]
    else:
        L += ["not run", ""]
    p = run / "REPORT.md"
    p.write_text("\n".join(L), encoding="utf-8")
    return p
