# DTGF-IIoT revision experiments — results of `run_final3`

Every number below was measured from the running system by `experiments/run.py` (or, where marked *model-level*, computed with the reference model on the same scenarios). Nothing is hardcoded. Raw files are in this run directory.

## Test environment (R1.11, R2.13)

* Created: 2026-12-22T21:51:24.616863+00:00
* Docker host: docker socket not mounted: fill hardware by hand (see README)
* PostgreSQL: PostgreSQL 15.20 on x86_64-pc-linux-musl, compiled by gcc (Alpine 15.2.0) 15.2.0, 64-bit
* Ledger requested: `fabric`, connector reports `connected`
* Active policy: {"policy_id": "f0000000-0000-0000-0000-000000000001", "policy_name": "Standard Industrial Trust Policy", "policy_version": "4.1", "weight_identity": 0.2, "weight_behavioral": 0.35, "weight_contextual": 0.25, "weight_historical": 0.2, "threshold_full_access": 80.0, "threshold_limited": 60.0, "threshold_read_only": 40.0, "threshold_monitoring": 25.0, "threshold_temp_revoke": 10.0}
* Fixture: Entity enrolment date is set in the past so the 72 h onboarding window is satisfied; the qualifying evaluations themselves are real evaluations of the running trust service.
* PEP route probed: `gateway`; repetitions: 10; seed 20261220

## Independently calculated test vectors (R2.14)

Offline: 52/52 vectors agree (hand expression = reference model = trust-service function).
Live (real entity, evidence through Kafka, value read from trust_scores): 21/21 agree.

| vector | dimension | hand expression | expected | live |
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
| V-C7 | contextual | `100-85*math.exp(-0.05*4)` | 30.408 | 30.41 |

## Closed loop: evidence -> trust -> governance -> PEP -> ledger (R2.3, R1.2)

| scenario | label | n | final T (mean [95% CI]) | enforced levels | restricted | events pub/ingested/evaluated | event->decision p95 ms | event->PEP mean / p95 ms |
|---|---|---|---|---|---|---|---|---|
| ATK_API_ABUSE | malicious | 10 | 72.18 [72.18, 72.18] | ENHANCED_MONITORING:10 | 10/10 | 30/30/30 | 677 | 663 / 692 |
| ATK_BRUTE_FORCE | malicious | 10 | 80.48 [80.48, 80.48] | ENHANCED_MONITORING:10 | 10/10 | 50/50/50 | 1783 | 1746 / 1792 |
| ATK_COMPOUND | malicious | 10 | 41.73 [41.73, 41.73] | IMMEDIATE_REVOCATION:10 | 10/10 | 70/70/70 | 986 | 951 / 1001 |
| ATK_CRED_COMPROMISE | malicious | 10 | 55.73 [55.73, 55.73] | ENHANCED_MONITORING:10 | 10/10 | 30/30/30 | 945 | 944 / 966 |
| ATK_INSIDER_EXFIL | malicious | 10 | 69.98 [69.98, 69.98] | IMMEDIATE_REVOCATION:10 | 10/10 | 20/20/20 | 976 | 956 / 994 |
| ATK_LOW_AND_SLOW | malicious | 10 | 87.48 [87.48, 87.48] | ENHANCED_MONITORING:10 | 10/10 | 20/20/20 | 2987 | 2966 / 3017 |
| ATK_ROGUE_DEVICE | malicious | 10 | 70.18 [70.18, 70.18] | LIMITED_ACCESS:10 | 10/10 | 20/20/20 | 983 | 932 / 997 |
| BEN_DEVICE_TELEMETRY | benign | 10 | 93.18 [93.18, 93.18] | FULL_ACCESS:10 | 0/10 | 50/50/50 | – | – / – |
| BEN_MAINTENANCE_NIGHT | benign | 10 | 94.23 [94.23, 94.23] | FULL_ACCESS:10 | 0/10 | 20/20/20 | – | – / – |
| BEN_NORMAL_SHIFT | benign | 10 | 97.98 [97.98, 97.98] | FULL_ACCESS:10 | 0/10 | 30/30/30 | – | – / – |
| BEN_SERVICE_BATCH | benign | 10 | 93.18 [93.18, 93.18] | FULL_ACCESS:10 | 0/10 | 100/100/100 | – | – / – |
| BEN_TRAVEL | benign | 10 | 92.98 [92.98, 92.98] | FULL_ACCESS:10 | 0/10 | 20/20/20 | – | – / – |
| BEN_TYPO_LOGIN | benign | 10 | 94.48 [94.48, 94.48] | FULL_ACCESS:10 | 0/10 | 20/20/20 | – | – / – |
| ID_CERT_EXPIRED_LONG | identity | 10 | 87.18 [87.18, 87.18] | TEMPORARY_REVOCATION:10 | 10/10 | 10/10/10 | 975 | 939 / 990 |
| ID_CERT_GRACE | identity | 10 | 87.18 [87.18, 87.18] | READ_ONLY:10 | 10/10 | 10/10/10 | 957 | 945 / 973 |
| ID_CONTRACT_EXPIRED | identity | 10 | 92.98 [92.98, 92.98] | ENHANCED_MONITORING:10 | 10/10 | 10/10/10 | 988 | 968 / 1003 |
| ID_MFA_REMOVED | identity | 10 | 93.98 [93.98, 93.98] | LIMITED_ACCESS:10 | 10/10 | 10/10/10 | 972 | 959 / 982 |
| ID_ORG_SUSPENDED | identity | 10 | 94.98 [94.98, 94.98] | TEMPORARY_REVOCATION:10 | 10/10 | 10/10/10 | 991 | 955 / 1021 |

### Detection (identity-state scenarios excluded)

detected = enforced level after the scenario is more restrictive than the entity's baseline level; delay = first PEP refusal observed by the runner minus publish time of the scenario's first event

| scope_basis | TP | FP | TN | FN | precision | detection rate (recall) [95% CI] | false-positive rate [95% CI] |
|---|---|---|---|---|---|---|---|
| all_enforced | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| all_computed | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| builtin_enforced | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| builtin_computed | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |

Detection delay (event -> first PEP refusal), detected attacks: mean 1308 ms [1131, 1486], p50 949, p95 2973 ms (n=70).

### Enforcement consistency, reported separately from scoring accuracy (R1.3)

| check | result [95% CI] |
|---|---|
| computed level == enforced level (active_authorizations) | 180/180 = 100.0% [97.9, 100.0] |
| PEP answer (re-authenticated token) == enforced level | 180/180 = 100.0% [97.9, 100.0] |
| PEP answer (token from before the scenario) == expected | 180/180 = 100.0% [97.9, 100.0] |
| old token refused after revocation | 40/40 |
| trials not settled within timeout | 0 |
| scoring accuracy: evaluations equal to reference model | 1610/1610 = 100.0% [99.8, 100.0] |

Ledger anchoring: 139/140 = 99.3% [96.1, 99.9] decisions COMMITTED; status counts {'COMMITTED': 139, 'COMMITTED_MOCK': 1}; decision -> anchored observed p50 1069 ms, p95 2097 ms (poll 50 ms). COMMITTED_MOCK = connector unreachable / in-memory fallback; counted as NOT anchored.

### Entity–scenario contingency table (one fresh entity per trial)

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

## Lifecycle: revocation, recovery, repeated and concurrent requests (R1.3, R2.12)

| test | passed | event->revocation p50 ms | fix->recovery mean ms | cooldown configured s |
|---|---|---|---|---|
| L1_TEMP_REVOCATION_RECOVERY | 9/9 | 969 | 121631 | [120.0] |
| L2_IMMEDIATE_REVOCATION_MANUAL_UNBLOCK | 9/9 | 103 | – | [] |
| L3_REPEATED_EVENTS_AND_HANDOFFS | 9/9 | – | – | [] |
| L4_CONCURRENT_REQUESTS | 9/9 | 671 | – | [] |

## Baselines on the same workload (R1.10, R2.4)

Reference model vs. live enforced level: 180/180 = 100.0% [97.9, 100.0].

| model | TP | FP | TN | FN | precision | recall | FPR | F1 | identity changes restricted |
|---|---|---|---|---|---|---|---|---|---|
| DTGF-live (measured) | 70 | 0 | 60 | 0 | 1.000 | 1.000 | 0.000 | 1.000 | 50/50 |
| DTGF (replay) | 70 | 0 | 60 | 0 | 1.000 | 1.000 | 0.000 | 1.000 | 50/50 |
| DTGF-weighted-only (replay) | 50 | 0 | 60 | 20 | 1.000 | 0.714 | 0.000 | 0.833 | 0/50 |
| DTGF-fixed-alpha (replay) | 70 | 0 | 60 | 0 | 1.000 | 1.000 | 0.000 | 1.000 | 50/50 |
| RBAC (replay) | 0 | 0 | 60 | 70 | – | 0.000 | 0.000 | – | 0/50 |
| ABAC (replay) | 30 | 20 | 40 | 40 | 0.600 | 0.429 | 0.333 | 0.500 | 50/50 |
| ABAC+lockout (replay) | 40 | 20 | 40 | 30 | 0.667 | 0.571 | 0.333 | 0.615 | 50/50 |
| ZT-risk (replay) | 70 | 0 | 60 | 0 | 1.000 | 1.000 | 0.000 | 1.000 | 0/50 |

## Parameter sensitivity (R1.10, R2.15) — *model-level*

| factor | value | precision | recall | FPR | false restr. | missed restr. | flips vs deployed | mean score recovery h (restricted attacks) |
|---|---|---|---|---|---|---|---|---|
| deployed | - | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 293.6 |
| penalty_scale | 0.5 | 1.000 | 0.857 | 0.000 | 0 | 1 | 1 | 98.2 |
| penalty_scale | 0.75 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 203.3 |
| penalty_scale | 1.25 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 376.6 |
| penalty_scale | 1.5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 1 | 439.1 |
| penalty_scale | 2.0 | 1.000 | 1.000 | 0.000 | 0 | 0 | 1 | 545.0 |
| decay_lambda_per_day | 0.01 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 515.3 |
| decay_lambda_per_day | 0.025 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 450.6 |
| decay_lambda_per_day | 0.1 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 152.6 |
| decay_lambda_per_day | 0.2 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 77.9 |
| window_days | 7 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 121.0 |
| window_days | 14 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 219.7 |
| window_days | 60 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 302.1 |
| alpha | 0.5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 301.3 |
| alpha | 0.7 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 294.4 |
| alpha | 0.95 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 292.7 |
| threshold_shift | -10 | 1.000 | 0.857 | 0.000 | 0 | 1 | 1 | 144.2 |
| threshold_shift | -5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 216.6 |
| threshold_shift | 5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 414.9 |
| threshold_shift | 10 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 571.9 |
| weight_policy | default_v4.1 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 293.6 |
| weight_policy | behavior_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 352.1 |
| weight_policy | context_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 246.4 |
| weight_policy | history_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 310.7 |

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

## Increasing load and stage breakdown (R2.13, R1.11)

Window 30.0 s after 5.0 s warm-up, 3 repetitions per level, ledger `fabric`, PEP route `gateway`. Stage cells: p50 / p95 ms.

| concurrent entities | evaluated events/s [95% CI] | decisions/s | S1 ingest | S2 evaluate+commit | S3 hand-off+decision | S4 event->PEP | S5 decision->ledger | event->decision | not ingested |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 5.73 [5.73, 5.73] | 2.87 | 2.3 / 10.4 | 7.3 / 12.8 | 458.3 / 942.4 | 467.1 / 1342.7 | 1996.5 / 7789.0 | 469.2 / 951.9 | 0 |
| 2 | 11.40 [11.40, 11.40] | 5.73 | 2.0 / 8.0 | 7.7 / 14.6 | 426.0 / 850.1 | 441.7 / 1035.8 | 1125.7 / 6090.3 | 434.6 / 863.9 | 0 |
| 5 | 28.27 [28.18, 28.35] | 14.14 | 2.2 / 19.5 | 7.2 / 15.1 | 391.7 / 782.4 | 335.2 / 827.9 | 210.9 / 1249.3 | 404.6 / 794.4 | 0 |
| 10 | 55.53 [55.12, 55.95] | 27.69 | 3.0 / 29.0 | 8.2 / 14.8 | 343.3 / 751.2 | 177.9 / 792.4 | 191.1 / 848.7 | 360.8 / 765.3 | 0 |
| 20 | 92.52 [63.74, 121.31] | 45.67 | 35.8 / 147.0 | 11.3 / 17.1 | 5889.0 / 12413.9 | 299.4 / 563.9 | 260.3 / 6114.1 | 5919.2 / 12450.3 | 0 |
| 40 | 78.26 [73.11, 83.40] | 39.02 | 340.0 / 610.0 | 15.6 / 26.7 | 3942.8 / 14172.8 | 715.7 / 1236.3 | 360.3 / 6383.9 | 4331.0 / 14264.8 | 0 |

Micro-benchmarks at the same concurrency:

| concurrency | metric | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|
| 1 | fresh_trust_computation_ms | 3 | 12.5 | 17.4 | 17.9 |
| 1 | ledger_submit_commit_ms | 3 | 2040.9 | 2044.2 | 2044.5 |
| 1 | pep_decision_ms | 3 | 3.0 | 3.6 | 3.7 |
| 2 | fresh_trust_computation_ms | 6 | 17.8 | 19.1 | 19.3 |
| 2 | ledger_submit_commit_ms | 6 | 2047.8 | 2051.3 | 2051.4 |
| 2 | pep_decision_ms | 6 | 4.4 | 4.9 | 4.9 |
| 5 | fresh_trust_computation_ms | 15 | 24.1 | 69.5 | 70.1 |
| 5 | ledger_submit_commit_ms | 15 | 2047.2 | 2049.0 | 2049.0 |
| 5 | pep_decision_ms | 15 | 6.2 | 8.1 | 8.2 |
| 10 | fresh_trust_computation_ms | 30 | 46.4 | 103.9 | 104.8 |
| 10 | ledger_submit_commit_ms | 30 | 64.1 | 109.0 | 109.9 |
| 10 | pep_decision_ms | 30 | 14.1 | 18.8 | 19.5 |
| 20 | fresh_trust_computation_ms | 60 | 64.4 | 90.5 | 93.9 |
| 20 | ledger_submit_commit_ms | 60 | 151.7 | 173.6 | 2163.4 |
| 20 | pep_decision_ms | 60 | 35.0 | 65.2 | 67.2 |
| 40 | fresh_trust_computation_ms | 120 | 93.2 | 110.1 | 113.1 |
| 40 | ledger_submit_commit_ms | 120 | 340.7 | 385.5 | 395.7 |
| 40 | pep_decision_ms | 120 | 81.1 | 133.9 | 145.0 |

## Fault injection (R1.8)

| fault | runs recovered | recovery ms mean [95% CI] | access kept after attack ms (mean) | stale unsafe probes | unavailable probes | missed events | inconsistent at end | hand-offs retried OK / dead | ledger status after |
|---|---|---|---|---|---|---|---|---|---|
| delay | 3/3 | 2122 [2109, 2135] | 869 | 24/99 = 24.2% [16.9, 33.5] | 0/99 = 0.0% [0.0, 3.7] | 0/27 | 0 | 0 / 0 | {'PENDING': 9} |
| governance | 3/3 | 4182 [3624, 4740] | 22943 | 69/196 = 35.2% [28.9, 42.1] | 52/196 = 26.5% [20.8, 33.1] | 0/27 | 0 | 6 / 0 | {'PENDING': 9} |
| kafka | 3/3 | 16089 [1466, 30713] | 13281 | 311/1659 = 18.7% [16.9, 20.7] | 0/1659 = 0.0% [0.0, 0.2] | 0/27 | 0 | 0 / 0 | {'COMMITTED': 1, 'PENDING': 8} |
| keycloak | 3/3 | 189 [163, 216] | 631 | 19/930 = 2.0% [1.3, 3.2] | 0/930 = 0.0% [0.0, 0.4] | 0/27 | 0 | 0 / 0 | {'COMMITTED': 9} |
| ledger | 3/3 | 636 [543, 729] | 602 | 18/932 = 1.9% [1.2, 3.0] | 0/932 = 0.0% [0.0, 0.4] | 0/27 | 0 | 0 / 0 | {'COMMITTED_MOCK': 9} |
| none | 3/3 | 2053 [1749, 2358] | 585 | 17/96 = 17.7% [11.4, 26.5] | 0/96 = 0.0% [0.0, 3.8] | 0/27 | 0 | 0 / 0 | {'PENDING': 9} |
| redis | 3/3 | 1073 [-557, 2703] | 3418 | 4/64 = 6.2% [2.5, 15.0] | 36/64 = 56.2% [44.1, 67.7] | 0/27 | 0 | 2 / 0 | {'COMMITTED': 11, 'PENDING': 2} |
| trust | 3/3 | 5572 [5542, 5602] | 2969 | 72/1057 = 6.8% [5.4, 8.5] | 5/1057 = 0.5% [0.2, 1.1] | 0/27 | 0 | 0 / 0 | {'COMMITTED': 9, 'PENDING': 12} |

`none` is the control run (same protocol, nothing stopped): compare every fault with it.
