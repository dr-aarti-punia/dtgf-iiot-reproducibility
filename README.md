# DTGF-IIoT experiments

Experiment code, configuration and result traces for the paper "Data-Driven Dynamic Trust Evaluation for Adaptive Access Governance in IIoT-Cloud Ecosystems".

## Files

- `experiments/`: the experiment runner. `run.py` is the entry point, `calibration_policies.json` holds the weight configurations of Table 7.
- `docker-compose.experiments.yml`: runner container and experiment settings, used on top of the system's own `docker-compose.yml`.
- `.env.example`: variables to set before a run.
- `results/run_final4/`: configuration, traces and `REPORT.md` of the main run. This is the run the paper reports. `results/run_final4/ledger_transactions.csv` is the list of the main run's ledger transactions with their validation codes.
- `results/run_final3/` and `results/run_final2/`: the two earlier complete runs that the paper still refers to (Section 5.1). Both are superseded; see "What changed in run_final4" below.
- `results/lifecycle_repetitions/`: the three earlier lifecycle runs behind the 7-of-9 L1 history (Table 14a).
- `analysis/table15/`: script and output for Table 15.
- `ENVIRONMENT.md`: test machine and software versions (Table 10a).

## Recomputing the tables

This needs Python 3.11 only. It recomputes the baselines, the sensitivity analysis, the report and Table 15 from the recorded traces. (Repeating the measurements themselves needs the full DTGF-IIoT system, which is not in this repository.)

```bash
python3.11 -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r experiments/requirements.txt
cp -r results/run_final4 results/check
python experiments/run.py baselines   --results results --run check
python experiments/run.py calibration --results results --run check
python experiments/run.py report      --results results --run check
python analysis/table15/table15_recalc.py experiments table15_check.json
```

For `run_final4` the recomputed `results/check/calibration/sensitivity.csv` is identical to the stored one, including the `weight_policy` rows, and `table15_check.json` reproduces Table 15. (For the earlier `run_final2` the `weight_policy` rows were computed with an earlier weight file and differ from Table 7; see the notes below.)

## Running the experiments

`preflight`, `vectors`, `closed-loop`, `lifecycle`, `load` and `faults` measure the running system. They need the DTGF-IIoT services, the database scripts and, for ledger results, the Fabric network. These are not in this repository. Put `experiments/`, `docker-compose.experiments.yml` and `.env` in the root folder of the system, then:

1. Copy `.env.example` to `.env` and set your own secrets. `EXP_JWT_SECRET` needs at least 32 random characters.
2. Start the core services. We kept the dashboard, ELK and Grafana off.
   ```
   docker compose -f docker-compose.yml -f docker-compose.experiments.yml up -d --build postgresql redis zookeeper kafka keycloak trust-service policy-service governance-engine audit-service blockchain-connector api-gateway
   docker compose -f docker-compose.yml -f docker-compose.experiments.yml --profile experiments build exp-runner
   ```
3. Run the preflight. All lines must say `[OK]`. On a new database, restart `trust-service` and `governance-engine` after the migrations and run it again. The preflight applies and checks the contextual-penalty migration (`003`).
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

Seed 20261220. 18 scenarios with 10 repetitions each (180 trials, a new entity for every trial). Load levels 1, 2, 5, 10, 20 and 40, 3 repetitions of 30 s. Faults: 3 repetitions, 20 s outage. The lifecycle tests were run with 9 repetitions. The cooldown after a temporary revocation was 2 min instead of the default 60 min. Test entities were enrolled 73 h in the past to pass the 72 h onboarding window. The full configuration and the MD5 sums of the measured service files are in `results/run_final4/manifest.json`.

## What changed in run_final4

`run_final4` is the build the paper's measured results (Sections 5.2-5.6) come from. The settings equal the earlier `run_final3` (the manifests were compared); the governance chaincode (version 1.2), the ledger connector, and the recovery average in `calibration.py` are what differ. Some values in the paper come from earlier builds or from separate tests and are identified where they appear; the ones that cannot be reproduced from this archive are listed in the paper's data-and-code-availability note.

- **Ledger validity is now checked against Fabric (the main correction).** The governance chaincode (1.2) writes each decision under its own composite key of entity and decision identifiers, and a second transaction updates a forward-only current-state key, so that overlapping decisions of one entity no longer conflict on a shared key. The connector counts a decision as anchored only if Fabric marks the transaction as valid; otherwise it is submitted again. In the earlier `run_final3`, the COMMITTED status recorded in the database did not check Fabric's validation code: reading the blocks of that run afterwards showed that only **51 of its 140** closed-loop decisions **had been validly recorded on the ledger during the trials** (overlapping decisions of one entity had been rejected by Fabric without being noticed). After the fix, the complete run was repeated. In `run_final4`, 140 of 140 closed-loop decisions and all 14,238 database decisions of the run are valid, counted from the blocks of all three peers. `results/run_final4/ledger_transactions.csv` lists the 27,909 transactions of the run (14,523 decision records and 13,386 current-state updates), all valid; 285 decision records that come from the load micro-test, the 50-entity test and the tamper test are marked `no` in the `in_governance_database` column. Detection, enforced levels and consistency did not change (70/70, 0/60, 180/180).
- **Recovery hours are averaged differently (audit fix N2).** `calibration.py` now averages the score-recovery time only over attacks whose score is below the FULL_ACCESS threshold at the end of the attack; an attack restricted by a gate alone has no score recovery and is marked "not applicable" rather than counted as a short time. The deployed mean recovery is **410.6 h** over five attacks; `sensitivity.csv` (Table 14d) and Table 15 recompute to the values printed in the paper. The attack levels and recall did not change.
- **Results that became weaker, and are reported as such.** Peak throughput is 78.00 events/s at 20 entities and 61.69 at 40 (earlier build 92.52 and 78.26; the intervals overlap and the cause was not isolated). In the trust-service outage, five of six attacked entities lost access within 2.7-3.2 s, but one entity received a late unsafe answer 24.4 s after the attack, after the service had restarted; the cause was not established.

The complete suite (preflight, vectors, closed loop, lifecycle, baselines, calibration, load, faults, report) was run on this one frozen build without repeating any step; the service-file MD5 sums in `manifest.json` match before and after.

## Notes on the results

- Lifecycle test L1 (automatic return to READ_ONLY) passed in all 9 of 9 repetitions of `run_final4`. On an earlier build it had passed in 7 of 9 repetitions; the cause of those two failures was not established, so the test should be repeated further. The earlier repetitions are kept in `results/lifecycle_repetitions/`, so the 7-of-9 history stays visible. L2, L3 and L4 passed 9 of 9.
- The `weight_policy` rows in `results/run_final4/calibration/sensitivity.csv` match the four configurations of Table 7 and are reproduced exactly by the recompute above. (In `results/run_final2/` these rows were computed with an earlier weight file, `calibration_policies_as_run.json`, which differs from Table 7.) Table 15 comes from `analysis/table15/`.
- All tokens used in the run were valid. In a separate check, six kinds of invalid token that an earlier build had accepted were refused with HTTP 401. The signature-verification code in this build is identical, by MD5, to the code tested in that check.
- Gate G9 was added after a first run missed two attack scenarios, and was tested on the same scenarios. There is no independent red-team set.
- Known side effect of the contextual rule corrected in `run_final3`: repeated events with the same contextual anomaly add up, as Eq. 9 says. An entity that legitimately sends many events outside business hours would lose contextual trust quickly. No scenario tests this; it is noted in the paper's limitations.
- Comments and docstrings were shortened, and passwords and local paths removed, before publication. The code itself is otherwise the code used for the paper.

## Which runs are in this archive

- **`results/run_final4/`** — the main run; all of the paper's measured numbers come from it.
- **`results/run_final3/`** — an earlier complete run, superseded. Its database COMMITTED status did not check Fabric's validation code, so its ledger counts overstate validity (only 51 of 140 closed-loop decisions had been validly recorded on the ledger during the trials). It is kept because the paper refers to it in Section 5.1.
- **`results/run_final2/`** — an earlier complete run, superseded by the contextual-persistence fix made in `run_final3`. On `run_final2` one attack scenario (ATK_CRED_COMPROMISE, in all ten of its trials) briefly returned to FULL_ACCESS for about a second before the fix; `results/run_final3/` and `results/run_final4/` no longer show this. Kept because the paper refers to it in Section 5.1.
- **`results/lifecycle_repetitions/`** — the three earlier lifecycle runs behind the 7-of-9 L1 history.

All data are synthetic. Entity ids are random UUIDs, and the IP addresses in the scenarios are made up.


## AI assistance

AI tools were used in preparing this package and the paper; their use is described in the paper.

## License

- Code (the `experiments/` runner and the `analysis/` script): MIT License, see `LICENSE`.
- Data (the result traces under `results/` and the recomputed tables): Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/.
