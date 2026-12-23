# DTGF-IIoT experiments

Experiment code, configuration and result traces for the paper "Data-Driven Dynamic Trust Evaluation for Adaptive Access Governance in IIoT-Cloud Ecosystems".

## Files

- `experiments/`: the experiment runner. `run.py` is the entry point, `calibration_policies.json` holds the weight configurations of Table 7.
- `docker-compose.experiments.yml`: runner container and experiment settings, used on top of the system's own `docker-compose.yml`.
- `.env.example`: variables to set before a run.
- `results/run_final3/`: configuration, traces and `REPORT.md` of the main run. This is the run the paper reports.
- `results/run_final2/`: the earlier complete run, kept for comparison. See "What changed in run_final3" below.
- `results/lifecycle_repetitions/`: the three lifecycle runs of the earlier build behind the 7-of-9 L1 history.
- `analysis/table15/`: script and output for Table 15.
- `ENVIRONMENT.md`: test machine and software versions (Table 10a).

## Recomputing the tables

This needs Python 3.11 only. It recomputes the baselines, the sensitivity analysis, the report and Table 15 from the recorded traces.

```bash
python3.11 -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r experiments/requirements.txt
cp -r results/run_final3 results/check
python experiments/run.py baselines   --results results --run check
python experiments/run.py calibration --results results --run check
python experiments/run.py report      --results results --run check
python analysis/table15/table15_recalc.py experiments table15_check.json
```

For `run_final3` the recomputed `results/check/calibration/sensitivity.csv` is identical to the stored one, including the `weight_policy` rows. (For the earlier `run_final2` the `weight_policy` rows were computed with an earlier weight file and differ from Table 7; see the notes below.)

## Running the experiments

`preflight`, `vectors`, `closed-loop`, `lifecycle`, `load` and `faults` measure the running system. They need the DTGF-IIoT services, the database scripts and, for ledger results, the Fabric network. These are not in this repository. Put `experiments/`, `docker-compose.experiments.yml` and `.env` in the root folder of the system, then:

1. Copy `.env.example` to `.env` and set your own secrets. `EXP_JWT_SECRET` needs at least 32 random characters.
2. Start the core services. We kept the dashboard, ELK and Grafana off.
   ```
   docker compose -f docker-compose.yml -f docker-compose.experiments.yml up -d --build postgresql redis zookeeper kafka keycloak trust-service policy-service governance-engine audit-service blockchain-connector api-gateway
   docker compose -f docker-compose.yml -f docker-compose.experiments.yml --profile experiments build exp-runner
   ```
3. Run the preflight. All lines must say `[OK]`. On a new database, restart `trust-service` and `governance-engine` after the migrations and run it again. The preflight applies and checks the contextual-penalty migration (`003`) used by run_final3.
   ```
   docker compose -f docker-compose.yml -f docker-compose.experiments.yml --profile experiments run --rm exp-runner preflight --apply-migrations --run run1
   ```
4. Run everything with the in-memory ledger (about 1.5 h). Results go to `experiments/results/run1/`.
   ```
   powershell -ExecutionPolicy Bypass -File .\experiments\run_all.ps1 -RunId run1 -LedgerMode mock -Reps 10
   ```

With Fabric, as in the paper:

1. Start the network, deploy the chaincodes and start the ledger connector on the host. `http://localhost:8005/health` must show `fabric_gateway: connected`.
2. Stop the connector container and start the proxy: `docker compose -f docker-compose.yml -f docker-compose.experiments.yml --profile hostledger up -d ledger-proxy`
3. Set `EXP_FABRIC_CONTAINERS=peer0.factory.dtgf.local,peer0.vendor.dtgf.local,orderer.dtgf.local` for the ledger fault.
4. Use `run_all.ps1` with `-LedgerMode fabric -HostConnector`.

## Settings of the main run

Seed 20261220. 18 scenarios with 10 repetitions each (180 trials, a new entity for every trial). Load levels 1, 2, 5, 10, 20 and 40, 3 repetitions of 30 s. Faults: 3 repetitions, 20 s outage. The lifecycle tests were run with 9 repetitions. The cooldown after a temporary revocation was 2 min instead of the default 60 min. Test entities were enrolled 73 h in the past to pass the 72 h onboarding window. The full configuration and the MD5 sums of the measured service files are in `results/run_final3/manifest.json`.

## What changed in run_final3

`run_final3` is the single build behind every number the paper reports. It differs from the earlier `run_final2` in two ways:

- **Contextual penalties persist (Eq. 9).** In `run_final2` only the recorded impact of a contextual event was kept after the event's own evaluation. An anomaly found in a request therefore stopped counting in later evaluations, which briefly returned one attack scenario (ATK_COMPOUND) to FULL_ACCESS for about one second. The rule was corrected so that every anomaly found in a request is stored with the event and keeps counting, with the decay of Eq. 9, in all later evaluations. The recovery time in the sensitivity analysis (Table 14d) and Table 15 is now measured from the full penalty at the time of the event. The attack levels in the closed-loop test did not change.
- **Token signature verification is part of the measured build.** `run_final2` was measured before signature verification was added, so its load and fault tests did not include it; in `run_final3` every token signature is verified during the whole suite.

The complete suite (preflight, vectors, closed loop, lifecycle, baselines, calibration, load, faults, report) was rerun on this one build. The code did not change during the run (the service-file MD5 sums in `manifest.json` match before and after). All results are reported, including the ones that are worse than `run_final2` (for example the Kafka-outage window).

## Notes on the results

- Lifecycle test L1 (automatic return to READ_ONLY) passed in all 9 of 9 repetitions of `run_final3`. On the earlier build it had passed in 7 of 9 repetitions; the cause of those two failures was not established, so the test should be repeated further. The earlier build's repetitions are kept in `results/lifecycle_repetitions/` and `results/run_final2/lifecycle/`, so the 7-of-9 history stays visible. L2, L3 and L4 passed 9 of 9 on both builds.
- The `weight_policy` rows in `results/run_final3/calibration/sensitivity.csv` match the four configurations of Table 7 and are reproduced exactly by the recompute above. (In `results/run_final2/` these rows were computed with an earlier weight file, `calibration_policies_as_run.json`, which differs from Table 7.) Table 15 comes from `analysis/table15/`.
- All tokens used in the run were valid. In a separate check, six kinds of invalid token that an earlier build had accepted were refused with HTTP 401. The signature-verification code in this build is identical, by MD5, to the code tested in that check.
- Gate G9 was added after a first run missed two attack scenarios, and was tested on the same scenarios. There is no independent red-team set.
- Known side effect of the corrected rule: repeated events with the same contextual anomaly add up, as Eq. 9 says. An entity that legitimately sends many events outside business hours would lose contextual trust quickly. No scenario tests this; it is noted in the paper's limitations.
- Some values the paper takes from earlier builds are not repeated here and are not in `run_final3`: the dedicated ledger test (50/50), the tamper test, the 26,516-decision ledger throughput run, and the runs made before gate G9 and before the fail-safe mechanism. These are marked in the paper as separate tests or earlier builds.
- `results/run_final2/` is kept as the earlier complete run for comparison and for the L1 history. The paper's numbers come from `run_final3`.
- Comments and docstrings were shortened, and passwords and local paths removed, before publication. The code itself is otherwise the code used for the paper.

All data are synthetic. Entity ids are random UUIDs, and the IP addresses in the scenarios are made up.


## AI assistance

AI tools were used in preparing this package and the paper; their use is described in the paper.

## License

- Code (the `experiments/` runner and the `analysis/` script): MIT License, see `LICENSE`.
- Data (the result traces under `results/` and the recomputed tables): Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/.
