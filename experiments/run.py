#!/usr/bin/env python3
"""DTGF-IIoT experiments.

  python run.py preflight [--apply-migrations]
  python run.py vectors
  python run.py closed-loop [--reps N]
  python run.py baselines --run DIR
  python run.py calibration [--run DIR]
  python run.py faults [--only kafka,redis,...]
  python run.py load [--levels 1,5,10,25,50]
  python run.py lifecycle
  python run.py report --run DIR
  python run.py all

Results go to $EXP_RESULTS_DIR/<run-id>/ (default /results in the runner container).
"""
import argparse
import asyncio
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

from dtgf_exp import manifest, preflight, scenarios as scen  # noqa: E402
from dtgf_exp.config import CFG  # noqa: E402
from dtgf_exp.fixtures import Population  # noqa: E402
from dtgf_exp.infra import Infra  # noqa: E402
from dtgf_exp.report_util import write_csv, write_json  # noqa: E402


def docker_or_none():
    try:
        from dtgf_exp.infra import DockerCtl
        d = DockerCtl()
        d.info()
        return d
    except Exception as e:
        print(f"(docker socket not available: {e.__class__.__name__}; hardware/fault steps limited)")
        return None


async def main(a):
    run_id = a.run or datetime.now(timezone.utc).strftime("run_%Y%m%d_%H%M%S")
    out = Path(a.results or CFG.results_dir) / run_id
    out.mkdir(parents=True, exist_ok=True)
    print(f"Run directory: {out}")
    offline = a.cmd in ("report", "calibration", "baselines")
    if offline:   # only read files
        await step(a.cmd, a, None, None, out, None)
        return
    infra = Infra()
    need_kafka = True
    await infra.start(kafka=False)
    try:
        if need_kafka:
            try:
                await infra.start_kafka()
            except Exception as e:
                print(f"Kafka producer could not start: {e}")
                if a.cmd != "faults":
                    raise
        if a.cmd in ("preflight", "all") and getattr(a, "apply_migrations", False):
            fresh = await preflight.bootstrap_base(infra, ROOT)
            # fixtures need the columns of migration 002
            has = await infra.q1("SELECT to_regclass('public.trust_outbox') IS NOT NULL AS ok")
            if not has["ok"]:
                sql = (ROOT / "database" / "migrations" / "002_revision_gates_outbox_lifecycle.sql").read_text(encoding="utf-8")
                async with infra.pool.acquire() as c:
                    await c.execute(sql)
                print("  applied database/migrations/002_revision_gates_outbox_lifecycle.sql")
                fresh = True
            if fresh:
                print("  schema changed: restart trust-service and governance-engine once so they see it.")
        pop = Population(infra, run_id)
        await pop.ensure_orgs()
        dk = docker_or_none() if a.cmd in ("preflight", "faults", "load", "all") else None
        cmds = ["preflight", "vectors", "closed-loop", "lifecycle", "baselines", "calibration", "load", "faults",
                "report"] if a.cmd == "all" else [a.cmd]
        for c in cmds:
            t0 = time.time()
            print(f"\n=== {c} ===")
            await step(c, a, infra, pop, out, dk)
            print(f"=== {c} done in {time.time() - t0:.0f} s ===")
    finally:
        await infra.stop()


async def step(c, a, infra, pop, out, dk):
    if c == "preflight":
        res = await preflight.run(infra, ROOT, apply_migrations=a.apply_migrations)
        write_json(out / "preflight.json", res)
        m = await manifest.build(infra, ROOT, docker=dk)
        write_json(out / "manifest.json", m)
        if not res["ok"]:
            raise SystemExit("PREFLIGHT FAILED: fix the FAIL lines above before running experiments.")
    elif c == "vectors":
        from dtgf_exp import vectors
        off = vectors.run_offline()
        write_csv(out / "vectors" / "vectors_offline.csv", off)
        bad = [r for r in off if r["oracle_ok"] is False or r["service_ok"] is False]
        print(f"offline vectors: {len(off)}, failures: {len(bad)}")
        for r in bad:
            print("  FAIL", r)
        if not a.offline_only:
            live = await vectors.run_live(infra, pop)
            write_csv(out / "vectors" / "vectors_live.csv", live)
            lbad = [r for r in live if not r.get("live_ok")]
            print(f"live vectors: {len(live)}, failures: {len(lbad)}")
            for r in lbad:
                print("  FAIL", r)
    elif c == "closed-loop":
        from dtgf_exp import closed_loop
        sc = scen.load(HERE / "scenarios" / "redteam")
        if a.scenarios:
            keep = set(a.scenarios.split(","))
            sc = [s for s in sc if s["id"] in keep]
        write_json(out / "closed_loop" / "scenarios_used.json", sc)
        m = await manifest.build(infra, ROOT, docker=dk, extra={"step": "closed-loop"})
        write_json(out / "closed_loop" / "manifest.json", m)
        manifest.check_ledger_mode(m["ledger"]) if CFG.ledger_mode != "off" else None
        s = await closed_loop.run(infra, pop, sc, out / "closed_loop", a.reps or CFG.repetitions)
        print(s)
    elif c == "lifecycle":
        from dtgf_exp import lifecycle
        s = await lifecycle.run(infra, pop, out / "lifecycle", reps=a.reps or 3)
        print(s)
    elif c == "baselines":
        from dtgf_exp import baselines
        s = baselines.run(out / "closed_loop", out / "baselines")
        print(s)
    elif c == "calibration":
        from dtgf_exp import calibration
        s = calibration.run(out / "calibration", HERE / "scenarios" / "redteam")
        print(s)
    elif c == "load":
        from dtgf_exp import load
        levels = [int(x) for x in a.levels.split(",")]
        s = await load.run(infra, pop, out / "load", levels, reps=a.reps or 5, docker=dk,
                           duration_s=a.duration)
        print(s)
    elif c == "faults":
        from dtgf_exp import faults
        if dk is None:
            msg = "fault injection needs the docker socket (see README): skipped"
            if a.cmd == "all":
                print(msg)
                return
            raise SystemExit(msg)
        only = a.only.split(",") if a.only else None
        s = await faults.run(infra, pop, dk, out / "faults", only=only, reps=a.reps or 3,
                             outage_s=a.outage)
        print(s)
    elif c == "report":
        from dtgf_exp import report
        p = report.build(out)
        print(f"report written: {p}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["preflight", "vectors", "closed-loop", "lifecycle", "baselines", "calibration",
                                    "load", "faults", "report", "all"])
    ap.add_argument("--run", help="run id (directory name) to create or reuse")
    ap.add_argument("--results", help="results root (default $EXP_RESULTS_DIR or /results)")
    ap.add_argument("--reps", type=int, help="repetitions")
    ap.add_argument("--scenarios", help="comma list of scenario ids (closed-loop)")
    ap.add_argument("--levels", default="1,2,5,10,20,40", help="load levels: concurrent entities")
    ap.add_argument("--duration", type=float, default=30.0, help="seconds per load level")
    ap.add_argument("--only", help="faults to run, e.g. kafka,redis,keycloak,governance,ledger,delay")
    ap.add_argument("--outage", type=float, default=20.0, help="fault outage length in seconds")
    ap.add_argument("--apply-migrations", action="store_true")
    ap.add_argument("--offline-only", action="store_true", help="vectors: skip live part")
    asyncio.run(main(ap.parse_args()))
