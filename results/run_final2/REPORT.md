# DTGF-IIoT experiments: results of `run_final2`

> Note: the lifecycle table below (L1 3/3) is from a later repetition that overwrote the main run. The main run gave L1 1/3; over all nine repetitions L1 passed 7/9. The `weight_policy` rows used an earlier weight file, not Table 7. See the notes in the README.

Measured on the running system with `experiments/run.py` (tables marked *model-level* use the reference model). Raw files are in this run directory.

## Test environment

* Created: 2026-12-21T19:42:34.036481+00:00
* Code: G9 gate, stale-evaluation check, ledger retry, governance chaincode v1.1, trust-service fail-safe (degraded mode + severe-evidence fast path), recovery race fix
* Docker host / hardware: see table below, entered by hand on 22 Dec 2026

| Item | Value (as measured) |
|---|---|
| Machine | ASUS Vivobook K3605ZC laptop (single host; all services co-located) |
| CPU | 12th Gen Intel Core i7-12700H, 14 cores / 20 logical processors (Win32_Processor MaxClockSpeed 2300 MHz) |
| RAM (host) | 25,420,607,488 bytes ~ 23.7 GiB visible to Windows |
| Host OS | Windows 11 Home Single Language, version 10.0.26300, 64-bit |
| WSL | WSL 2.7.3.0, kernel 6.6.114.1-microsoft-standard-WSL2; no %USERPROFILE%\.wslconfig (WSL defaults) |
| Docker | Docker Desktop 4.103.0 (249122); Engine 29.10.2 (API 1.57), containerd v2.4.2, runc 1.5.3; cgroup v2; storage overlayfs |
| Docker VM resources | NCPU 20; MemTotal 12,365,910,016 bytes ~ 11.5 GiB |
| Per-container limits | none: NanoCpus = 0, CpuQuota = 0, Memory = 0 for all dtgf-*, Fabric peer/orderer/ccaas and ledger-proxy containers |
| Hyperledger Fabric | peer and orderer v2.5.9 (Go 1.22.4); 1 orderer, 3 peers (factory, vendor, auditor), chaincode as a service (governance, trustpolicy) |
| Other components | PostgreSQL 15.20; Kafka Confluent 7.5.0 (+ ZooKeeper 7.5.0); Redis 7.4.12; Keycloak 22.0 |
* PostgreSQL: PostgreSQL 15.20 on x86_64-pc-linux-musl, compiled by gcc (Alpine 15.2.0) 15.2.0, 64-bit
* Ledger requested: `fabric`, connector reports `connected`
* Active policy: {"policy_id": "f0000000-0000-0000-0000-000000000001", "policy_name": "Standard Industrial Trust Policy", "policy_version": "4.1", "weight_identity": 0.2, "weight_behavioral": 0.35, "weight_contextual": 0.25, "weight_historical": 0.2, "threshold_full_access": 80.0, "threshold_limited": 60.0, "threshold_read_only": 40.0, "threshold_monitoring": 25.0, "threshold_temp_revoke": 10.0}
* Fixture: Entity enrolment date is set in the past so the 72 h onboarding window is satisfied; the qualifying evaluations themselves are real evaluations of the running trust service.
* PEP route probed: `gateway`; repetitions: 10; seed 20261220

## Independently calculated test vectors

Offline: 51/51 vectors agree (written-out expression = reference model = trust-service function).
Live (real entity, evidence through Kafka, value read from trust_scores): 20/20 agree.

| vector | dimension | written-out expression | expected | live |
|---|---|---|---|---|
| V-I1 | identity | `30+20+25+15+10` | 100.000 | 100.00 |
| V-I2 | identity | `30+0+25+15+10` | 80.000 | 80.00 |
| V-I3 | identity | `0+20+25+15+10` | 70.000 | 70.00 |
| V-I4 | identity | `30+20+0+15+10` | 75.000 | 75.00 |
| V-I5 | identity | `30+20+25+0+10` | 85.000 | 85.00 |
| V-I6 | identity | `30+20+25+15+0` | 90.000 | 90.00 |
| V-B1 | behavioral | `100-10` | 90.000 | 90.00 |
| V-B2 | behavioral | `100-10*math.exp(-0.05*2)` | 90.952 | 90.95 |
| V-B3 | behavioral | `100-50*math.exp(-0.05*10)` | 69.673 | 69.67 |
| V-B4 | behavioral | `100` | 100.000 | 100.00 |
| V-B5 | behavioral | `100-5*10` | 50.000 | 50.00 |
| V-B6 | behavioral | `max(0, 100-150)` | 0.000 | 0.00 |
| V-B7 | behavioral | `100` | 100.000 | 100.00 |
| V-B8 | behavioral | `100-20*math.exp(-0.05*1)-30*math.exp(-0.05*5)` | 57.611 | 57.61 |
| V-C1 | contextual | `100-30` | 70.000 | 70.00 |
| V-C2 | contextual | `100-20-20` | 60.000 | 60.00 |
| V-C3 | contextual | `100-15` | 85.000 | 85.00 |
| V-C4 | contextual | `100-30-20-20-15` | 15.000 | 15.00 |
| V-C5 | contextual | `100` | 100.000 | 100.00 |
| V-C6 | contextual | `100-20*math.exp(-0.05*4)` | 83.625 | 83.63 |

## Closed loop: evidence -> trust -> governance -> PEP -> ledger

| scenario | label | n | final T (mean [95% CI]) | enforced levels | restricted | events pub/ingested/evaluated | event->decision p95 ms | event->PEP mean / p95 ms |
|---|---|---|---|---|---|---|---|---|
| ATK_API_ABUSE | malicious | 10 | 72.18 [72.18, 72.18] | ENHANCED_MONITORING:10 | 10/10 | 30/30/30 | 676 | 649 / 686 |
| ATK_BRUTE_FORCE | malicious | 10 | 80.48 [80.48, 80.48] | ENHANCED_MONITORING:10 | 10/10 | 50/50/50 | 1793 | 1671 / 1803 |
| ATK_COMPOUND | malicious | 10 | 57.98 [57.98, 57.98] | IMMEDIATE_REVOCATION:10 | 10/10 | 70/70/70 | 958 | 941 / 977 |
| ATK_CRED_COMPROMISE | malicious | 10 | 71.98 [71.98, 71.98] | ENHANCED_MONITORING:10 | 10/10 | 30/30/30 | 967 | 1255 / 2016 |
| ATK_INSIDER_EXFIL | malicious | 10 | 69.98 [69.98, 69.98] | IMMEDIATE_REVOCATION:10 | 10/10 | 20/20/20 | 993 | 959 / 1015 |
| ATK_LOW_AND_SLOW | malicious | 10 | 87.48 [87.48, 87.48] | ENHANCED_MONITORING:10 | 10/10 | 20/20/20 | 2981 | 2853 / 2992 |
| ATK_ROGUE_DEVICE | malicious | 10 | 75.18 [75.18, 75.18] | LIMITED_ACCESS:10 | 10/10 | 20/20/20 | 995 | 966 / 1018 |
| BEN_DEVICE_TELEMETRY | benign | 10 | 93.18 [93.18, 93.18] | FULL_ACCESS:10 | 0/10 | 50/50/50 | - | - / - |
| BEN_MAINTENANCE_NIGHT | benign | 10 | 94.23 [94.23, 94.23] | FULL_ACCESS:10 | 0/10 | 20/20/20 | - | - / - |
| BEN_NORMAL_SHIFT | benign | 10 | 97.98 [97.98, 97.98] | FULL_ACCESS:10 | 0/10 | 30/30/30 | - | - / - |
| BEN_SERVICE_BATCH | benign | 10 | 93.18 [93.18, 93.18] | FULL_ACCESS:10 | 0/10 | 100/100/100 | - | - / - |
| BEN_TRAVEL | benign | 10 | 92.98 [92.98, 92.98] | FULL_ACCESS:10 | 0/10 | 20/20/20 | - | - / - |
| BEN_TYPO_LOGIN | benign | 10 | 94.48 [94.48, 94.48] | FULL_ACCESS:10 | 0/10 | 20/20/20 | - | - / - |
| ID_CERT_EXPIRED_LONG | identity | 10 | 87.18 [87.18, 87.18] | TEMPORARY_REVOCATION:10 | 10/10 | 10/10/10 | 975 | 927 / 990 |
| ID_CERT_GRACE | identity | 10 | 87.18 [87.18, 87.18] | READ_ONLY:10 | 10/10 | 10/10/10 | 955 | 868 / 962 |
| ID_CONTRACT_EXPIRED | identity | 10 | 92.98 [92.98, 92.98] | ENHANCED_MONITORING:10 | 10/10 | 10/10/10 | 972 | 942 / 988 |
| ID_MFA_REMOVED | identity | 10 | 93.98 [93.98, 93.98] | LIMITED_ACCESS:10 | 10/10 | 10/10/10 | 977 | 778 / 1000 |
| ID_ORG_SUSPENDED | identity | 10 | 94.98 [94.98, 94.98] | TEMPORARY_REVOCATION:10 | 10/10 | 10/10/10 | 970 | 864 / 989 |

### Detection (identity-state scenarios excluded)

detected = enforced level after the scenario is more restrictive than the entity's baseline level; delay = first PEP refusal observed by the runner minus publish time of the scenario's first event

| scope_basis | TP | FP | TN | FN | precision | detection rate (recall) [95% CI] | false-positive rate [95% CI] |
|---|---|---|---|---|---|---|---|
| all_enforced | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| all_computed | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| builtin_enforced | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| builtin_computed | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |

Detection delay (event -> first PEP refusal), detected attacks: mean 1328 ms [1155, 1501], p50 968, p95 2959 ms (n=70).

### Enforcement consistency, reported separately from scoring accuracy

| check | result [95% CI] |
|---|---|
| computed level == enforced level (active_authorizations) | 180/180 = 100.0% [97.9, 100.0] |
| PEP answer (re-authenticated token) == enforced level | 180/180 = 100.0% [97.9, 100.0] |
| PEP answer (token from before the scenario) == expected | 180/180 = 100.0% [97.9, 100.0] |
| old token refused after revocation | 40/40 |
| trials not settled within timeout | 0 |
| scoring accuracy: evaluations equal to reference model | 1610/1610 = 100.0% [99.8, 100.0] |

Ledger anchoring: 149/150 = 99.3% [96.3, 99.9] decisions COMMITTED; status counts {'COMMITTED_MOCK': 1, 'COMMITTED': 149}; decision -> anchored observed p50 1058 ms, p95 2091 ms (poll 50 ms). COMMITTED_MOCK = connector unreachable / in-memory fallback; counted as NOT anchored.

### Entity-scenario contingency table (one fresh entity per trial)

| scenario | entity type | organization | trials = entities |
|---|---|---|---|
| ATK_API_ABUSE | SERVICE | vendor | 10 |
| ATK_BRUTE_FORCE | HUMAN | factory | 10 |
| ATK_COMPOUND | HUMAN | vendor | 10 |
| ATK_CRED_COMPROMISE | HUMAN | factory | 10 |
| ATK_INSIDER_EXFIL | HUMAN | factory | 10 |
| ATK_LOW_AND_SLOW | HUMAN | factory | 10 |
| ATK_ROGUE_DEVICE | DEVICE | factory | 10 |
| BEN_DEVICE_TELEMETRY | DEVICE | factory | 10 |
| BEN_MAINTENANCE_NIGHT | HUMAN | vendor | 10 |
| BEN_NORMAL_SHIFT | HUMAN | factory | 10 |
| BEN_SERVICE_BATCH | SERVICE | vendor | 10 |
| BEN_TRAVEL | HUMAN | factory | 10 |
| BEN_TYPO_LOGIN | HUMAN | factory | 10 |
| ID_CERT_EXPIRED_LONG | SERVICE | vendor | 10 |
| ID_CERT_GRACE | DEVICE | factory | 10 |
| ID_CONTRACT_EXPIRED | HUMAN | vendor | 10 |
| ID_MFA_REMOVED | HUMAN | factory | 10 |
| ID_ORG_SUSPENDED | HUMAN | isolated | 10 |

## Lifecycle: revocation, recovery, repeated and concurrent requests

| test | passed | event->revocation p50 ms | fix->recovery mean ms | cooldown configured s |
|---|---|---|---|---|
| L1_TEMP_REVOCATION_RECOVERY | 3/3 | 1013 | 121639 | [120.0] |
| L2_IMMEDIATE_REVOCATION_MANUAL_UNBLOCK | 3/3 | 156 | - | [] |
| L3_REPEATED_EVENTS_AND_HANDOFFS | 3/3 | - | - | [] |
| L4_CONCURRENT_REQUESTS | 3/3 | 761 | - | [] |

## Baselines on the same workload

Reference model vs. live enforced level: 180/180 = 100.0% [97.9, 100.0].

| model | TP | FP | TN | FN | precision | recall | FPR | F1 | identity changes restricted |
|---|---|---|---|---|---|---|---|---|---|
| DTGF-live (measured) | 70 | 0 | 60 | 0 | 1.000 | 1.000 | 0.000 | 1.000 | 50/50 |
| DTGF (replay) | 70 | 0 | 60 | 0 | 1.000 | 1.000 | 0.000 | 1.000 | 50/50 |
| DTGF-weighted-only (replay) | 50 | 0 | 60 | 20 | 1.000 | 0.714 | 0.000 | 0.833 | 0/50 |
| DTGF-fixed-alpha (replay) | 70 | 0 | 60 | 0 | 1.000 | 1.000 | 0.000 | 1.000 | 50/50 |
| RBAC (replay) | 0 | 0 | 60 | 70 | - | 0.000 | 0.000 | - | 0/50 |
| ABAC (replay) | 30 | 20 | 40 | 40 | 0.600 | 0.429 | 0.333 | 0.500 | 50/50 |
| ABAC+lockout (replay) | 40 | 20 | 40 | 30 | 0.667 | 0.571 | 0.333 | 0.615 | 50/50 |
| ZT-risk (replay) | 70 | 0 | 60 | 0 | 1.000 | 1.000 | 0.000 | 1.000 | 0/50 |

## Parameter sensitivity (*model-level*)

| factor | value | precision | recall | FPR | false restr. | missed restr. | flips vs deployed | mean recovery h |
|---|---|---|---|---|---|---|---|---|
| deployed | - | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 130.9 |
| penalty_scale | 0.5 | 1.000 | 0.857 | 0.000 | 0 | 1 | 1 | 26.5 |
| penalty_scale | 0.75 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 74.2 |
| penalty_scale | 1.25 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 175.8 |
| penalty_scale | 1.5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 209.5 |
| penalty_scale | 2.0 | 1.000 | 1.000 | 0.000 | 0 | 0 | 1 | 272.8 |
| decay_lambda_per_day | 0.01 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 294.2 |
| decay_lambda_per_day | 0.025 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 212.1 |
| decay_lambda_per_day | 0.1 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 66.2 |
| decay_lambda_per_day | 0.2 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 33.8 |
| window_days | 7 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 68.6 |
| window_days | 14 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 105.1 |
| window_days | 60 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 130.9 |
| alpha | 0.5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 133.2 |
| alpha | 0.7 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 131.5 |
| alpha | 0.95 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 130.3 |
| threshold_shift | -10 | 1.000 | 0.857 | 0.000 | 0 | 1 | 1 | 47.8 |
| threshold_shift | -5 | 1.000 | 0.857 | 0.000 | 0 | 1 | 1 | 76.7 |
| threshold_shift | 5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 196.4 |
| threshold_shift | 10 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 296.3 |
| weight_policy | default_v4.1 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 130.9 |
| weight_policy | behavior_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 171.3 |
| weight_policy | context_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 60.6 |
| weight_policy | identity_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 82.4 |
| weight_policy | equal | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 95.8 |

History pumping test (H starts at 40 after an incident):

| alpha | cadence | evaluations | H | level |
|---|---|---|---|---|
| time_aware | burst 1 s | 1 | 40.0011 | FULL_ACCESS |
| time_aware | burst 1 s | 3 | 40.0032 | FULL_ACCESS |
| time_aware | burst 1 s | 5 | 40.0053 | FULL_ACCESS |
| time_aware | burst 1 s | 10 | 40.0105 | FULL_ACCESS |
| time_aware | every 1 min | 1 | 40.0632 | FULL_ACCESS |
| time_aware | every 1 min | 3 | 40.1894 | FULL_ACCESS |
| time_aware | every 1 min | 5 | 40.3153 | FULL_ACCESS |
| time_aware | every 1 min | 10 | 40.629 | FULL_ACCESS |
| time_aware | hourly | 1 | 43.6482 | FULL_ACCESS |
| time_aware | hourly | 3 | 50.2925 | FULL_ACCESS |
| time_aware | hourly | 5 | 56.1534 | FULL_ACCESS |
| time_aware | hourly | 10 | 67.958 | FULL_ACCESS |
| time_aware | daily | 1 | 80.8 | FULL_ACCESS |
| time_aware | daily | 3 | 98.0339 | FULL_ACCESS |
| time_aware | daily | 5 | 99.7987 | FULL_ACCESS |
| time_aware | daily | 10 | 99.9993 | FULL_ACCESS |
| fixed_alpha | burst 1 s | 1 | 80.8 | FULL_ACCESS |
| fixed_alpha | burst 1 s | 3 | 98.0339 | FULL_ACCESS |
| fixed_alpha | burst 1 s | 5 | 99.7987 | FULL_ACCESS |
| fixed_alpha | burst 1 s | 10 | 99.9993 | FULL_ACCESS |
| fixed_alpha | every 1 min | 1 | 80.8 | FULL_ACCESS |
| fixed_alpha | every 1 min | 3 | 98.0339 | FULL_ACCESS |
| fixed_alpha | every 1 min | 5 | 99.7987 | FULL_ACCESS |
| fixed_alpha | every 1 min | 10 | 99.9993 | FULL_ACCESS |
| fixed_alpha | hourly | 1 | 80.8 | FULL_ACCESS |
| fixed_alpha | hourly | 3 | 98.0339 | FULL_ACCESS |
| fixed_alpha | hourly | 5 | 99.7987 | FULL_ACCESS |
| fixed_alpha | hourly | 10 | 99.9993 | FULL_ACCESS |
| fixed_alpha | daily | 1 | 80.8 | FULL_ACCESS |
| fixed_alpha | daily | 3 | 98.0339 | FULL_ACCESS |
| fixed_alpha | daily | 5 | 99.7987 | FULL_ACCESS |
| fixed_alpha | daily | 10 | 99.9993 | FULL_ACCESS |
| time_aware | irregular 1 s / 23 h x3 | 6 | 97.8464 | FULL_ACCESS |
| fixed_alpha | irregular 1 s / 23 h x3 | 6 | 99.9356 | FULL_ACCESS |

## Increasing load and stage breakdown

Window 30.0 s after 5.0 s warm-up, 3 repetitions per level, ledger `fabric`, PEP route `gateway`. Stage cells: p50 / p95 ms.

| concurrent entities | evaluated events/s [95% CI] | decisions/s | S1 ingest | S2 evaluate+commit | S3 hand-off+decision | S4 event->PEP | S5 decision->ledger | event->decision | not ingested |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 5.93 [5.93, 5.93] | 2.97 | 1.9 / 5.7 | 7.9 / 12.6 | 447.2 / 866.9 | 522.7 / 1010.3 | 1998.9 / 7616.5 | 458.0 / 875.8 | 0 |
| 2 | 11.80 [11.80, 11.80] | 5.87 | 1.7 / 7.8 | 7.4 / 13.1 | 432.1 / 853.8 | 448.9 / 940.6 | 1106.5 / 2138.6 | 442.8 / 861.6 | 0 |
| 5 | 29.31 [29.22, 29.41] | 14.64 | 1.7 / 17.7 | 7.2 / 13.4 | 357.5 / 766.3 | 278.8 / 824.1 | 216.2 / 1204.5 | 370.0 / 777.4 | 0 |
| 10 | 57.52 [56.88, 58.17] | 28.86 | 2.1 / 26.4 | 8.3 / 14.9 | 325.0 / 755.9 | 162.0 / 824.0 | 190.2 / 817.7 | 340.4 / 769.1 | 0 |
| 20 | 79.57 [51.47, 107.67] | 39.78 | 74.2 / 213.5 | 11.7 / 18.1 | 1264.4 / 10192.5 | 276.9 / 582.3 | 251.1 / 4614.7 | 1369.5 / 10256.8 | 0 |
| 40 | 77.99 [75.89, 80.09] | 39.01 | 305.4 / 581.0 | 16.3 / 27.3 | 4096.8 / 12199.0 | 651.0 / 1351.9 | 351.2 / 6336.4 | 4304.4 / 12400.4 | 0 |

Micro-benchmarks at the same concurrency:

| concurrency | metric | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|
| 1 | fresh_trust_computation_ms | 3 | 13.5 | 14.1 | 14.2 |
| 1 | ledger_submit_commit_ms | 3 | 2050.0 | 2057.4 | 2058.1 |
| 1 | pep_decision_ms | 3 | 3.2 | 3.4 | 3.5 |
| 2 | fresh_trust_computation_ms | 6 | 16.1 | 20.2 | 20.6 |
| 2 | ledger_submit_commit_ms | 6 | 2072.3 | 2080.4 | 2080.5 |
| 2 | pep_decision_ms | 6 | 4.1 | 5.1 | 5.1 |
| 5 | fresh_trust_computation_ms | 15 | 55.1 | 62.4 | 63.8 |
| 5 | ledger_submit_commit_ms | 15 | 2035.6 | 2050.1 | 2050.3 |
| 5 | pep_decision_ms | 15 | 6.4 | 9.4 | 9.8 |
| 10 | fresh_trust_computation_ms | 30 | 76.9 | 97.4 | 98.9 |
| 10 | ledger_submit_commit_ms | 30 | 123.8 | 131.6 | 1551.2 |
| 10 | pep_decision_ms | 30 | 15.7 | 20.6 | 21.4 |
| 20 | fresh_trust_computation_ms | 60 | 58.5 | 88.4 | 91.6 |
| 20 | ledger_submit_commit_ms | 60 | 177.3 | 265.4 | 272.9 |
| 20 | pep_decision_ms | 60 | 33.0 | 64.8 | 65.7 |
| 40 | fresh_trust_computation_ms | 120 | 83.2 | 116.3 | 119.0 |
| 40 | ledger_submit_commit_ms | 120 | 340.4 | 413.4 | 425.3 |
| 40 | pep_decision_ms | 120 | 82.2 | 128.4 | 132.6 |

## Fault injection

| fault | runs recovered | recovery ms mean [95% CI] | access kept after attack ms (mean) | stale unsafe probes | unavailable probes | missed events | inconsistent at end | hand-offs retried OK / dead | ledger status after |
|---|---|---|---|---|---|---|---|---|---|
| delay | 3/3 | 2125 [2115, 2135] | 916 | 24/96 = 25.0% [17.4, 34.5] | 0/96 = 0.0% [0.0, 3.8] | 0/27 | 0 | 0 / 0 | {'PENDING': 6} |
| governance | 3/3 | 4044 [4025, 4062] | 22734 | 66/192 = 34.4% [28.0, 41.3] | 48/192 = 25.0% [19.4, 31.6] | 0/27 | 0 | 6 / 0 | {'PENDING': 9} |
| kafka | 3/3 | 19356 [19191, 19521] | 10253 | 225/1816 = 12.4% [11.0, 14.0] | 0/1816 = 0.0% [0.0, 0.2] | 0/27 | 0 | 0 / 0 | {'COMMITTED': 10, 'PENDING': 8} |
| keycloak | 3/3 | 190 [173, 206] | 553 | 17/929 = 1.8% [1.1, 2.9] | 0/929 = 0.0% [0.0, 0.4] | 0/27 | 0 | 0 / 0 | {'COMMITTED': 9} |
| ledger | 3/3 | 692 [547, 838] | 682 | 20/934 = 2.1% [1.4, 3.3] | 0/934 = 0.0% [0.0, 0.4] | 0/27 | 0 | 0 / 0 | {'COMMITTED_MOCK': 9} |
| none | 3/3 | 2125 [2078, 2172] | 882 | 24/98 = 24.5% [17.0, 33.9] | 0/98 = 0.0% [0.0, 3.8] | 0/27 | 0 | 0 / 0 | {'PENDING': 9} |
| redis | 3/3 | 855 [-952, 2663] | 0 | 0/48 = 0.0% [0.0, 7.4] | 40/48 = 83.3% [70.4, 91.3] | 0/27 | 0 | 5 / 0 | {'COMMITTED': 12, 'PENDING': 5} |
| trust | 3/3 | 5579 [5552, 5605] | 3673 | 74/1085 = 6.8% [5.5, 8.5] | 4/1085 = 0.4% [0.1, 0.9] | 0/27 | 0 | 0 / 0 | {'COMMITTED': 17, 'PENDING': 4} |

`none` is the control run (same protocol, nothing stopped): compare every fault with it.
