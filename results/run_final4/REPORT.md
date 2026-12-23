# DTGF-IIoT revision experiments — results of `run_final4`

Every number below was measured from the running system by `experiments/run.py` (or, where marked *model-level*, computed with the reference model on the same scenarios). Nothing is hardcoded. Raw files are in this run directory.

## Test environment (R1.11, R2.13)

* Created: 2026-12-23T12:57:07.315907+00:00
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
| ATK_API_ABUSE | malicious | 10 | 72.18 [72.18, 72.18] | ENHANCED_MONITORING:10 | 10/10 | 30/30/30 | 660 | 629 / 673 |
| ATK_BRUTE_FORCE | malicious | 10 | 80.48 [80.48, 80.48] | ENHANCED_MONITORING:10 | 10/10 | 50/50/50 | 1761 | 1587 / 1777 |
| ATK_COMPOUND | malicious | 10 | 41.73 [41.73, 41.73] | IMMEDIATE_REVOCATION:10 | 10/10 | 70/70/70 | 971 | 942 / 980 |
| ATK_CRED_COMPROMISE | malicious | 10 | 55.73 [55.73, 55.73] | ENHANCED_MONITORING:10 | 10/10 | 30/30/30 | 958 | 844 / 970 |
| ATK_INSIDER_EXFIL | malicious | 10 | 69.98 [69.98, 69.98] | IMMEDIATE_REVOCATION:10 | 10/10 | 20/20/20 | 995 | 922 / 1012 |
| ATK_LOW_AND_SLOW | malicious | 10 | 87.48 [87.48, 87.48] | ENHANCED_MONITORING:10 | 10/10 | 20/20/20 | 2981 | 2892 / 2998 |
| ATK_ROGUE_DEVICE | malicious | 10 | 70.18 [70.18, 70.18] | LIMITED_ACCESS:10 | 10/10 | 20/20/20 | 976 | 946 / 996 |
| BEN_DEVICE_TELEMETRY | benign | 10 | 93.18 [93.18, 93.18] | FULL_ACCESS:10 | 0/10 | 50/50/50 | – | – / – |
| BEN_MAINTENANCE_NIGHT | benign | 10 | 94.23 [94.23, 94.23] | FULL_ACCESS:10 | 0/10 | 20/20/20 | – | – / – |
| BEN_NORMAL_SHIFT | benign | 10 | 97.98 [97.98, 97.98] | FULL_ACCESS:10 | 0/10 | 30/30/30 | – | – / – |
| BEN_SERVICE_BATCH | benign | 10 | 93.18 [93.18, 93.18] | FULL_ACCESS:10 | 0/10 | 100/100/100 | – | – / – |
| BEN_TRAVEL | benign | 10 | 92.98 [92.98, 92.98] | FULL_ACCESS:10 | 0/10 | 20/20/20 | – | – / – |
| BEN_TYPO_LOGIN | benign | 10 | 94.48 [94.48, 94.48] | FULL_ACCESS:10 | 0/10 | 20/20/20 | – | – / – |
| ID_CERT_EXPIRED_LONG | identity | 10 | 87.18 [87.18, 87.18] | TEMPORARY_REVOCATION:10 | 10/10 | 10/10/10 | 950 | 687 / 978 |
| ID_CERT_GRACE | identity | 10 | 87.18 [87.18, 87.18] | READ_ONLY:10 | 10/10 | 10/10/10 | 978 | 818 / 989 |
| ID_CONTRACT_EXPIRED | identity | 10 | 92.98 [92.98, 92.98] | ENHANCED_MONITORING:10 | 10/10 | 10/10/10 | 986 | 957 / 992 |
| ID_MFA_REMOVED | identity | 10 | 93.98 [93.98, 93.98] | LIMITED_ACCESS:10 | 10/10 | 10/10/10 | 981 | 897 / 998 |
| ID_ORG_SUSPENDED | identity | 10 | 94.98 [94.98, 94.98] | TEMPORARY_REVOCATION:10 | 10/10 | 10/10/10 | 994 | 959 / 1012 |

### Detection (identity-state scenarios excluded)

detected = enforced level after the scenario is more restrictive than the entity's baseline level; delay = first PEP refusal observed by the runner minus publish time of the scenario's first event

| scope_basis | TP | FP | TN | FN | precision | detection rate (recall) [95% CI] | false-positive rate [95% CI] |
|---|---|---|---|---|---|---|---|
| all_enforced | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| all_computed | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| builtin_enforced | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |
| builtin_computed | 70 | 0 | 60 | 0 | 1.000 | 70/70 = 100.0% [94.8, 100.0] | 0/60 = 0.0% [0.0, 6.0] |

Detection delay (event -> first PEP refusal), detected attacks: mean 1252 ms [1074, 1429], p50 965, p95 2959 ms (n=70).

### Enforcement consistency, reported separately from scoring accuracy (R1.3)

| check | result [95% CI] |
|---|---|
| computed level == enforced level (active_authorizations) | 180/180 = 100.0% [97.9, 100.0] |
| PEP answer (re-authenticated token) == enforced level | 180/180 = 100.0% [97.9, 100.0] |
| PEP answer (token from before the scenario) == expected | 180/180 = 100.0% [97.9, 100.0] |
| old token refused after revocation | 40/40 |
| trials not settled within timeout | 0 |
| scoring accuracy: evaluations equal to reference model | 1612/1612 = 100.0% [99.8, 100.0] |

Ledger anchoring: 140/140 = 100.0% [97.3, 100.0] decisions COMMITTED; status counts {'COMMITTED': 140}; decision -> anchored observed p50 979 ms, p95 2002 ms (poll 50 ms). COMMITTED_MOCK = connector unreachable / in-memory fallback; counted as NOT anchored.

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
| L1_TEMP_REVOCATION_RECOVERY | 9/9 | 964 | 121454 | [120.0] |
| L2_IMMEDIATE_REVOCATION_MANUAL_UNBLOCK | 9/9 | 105 | – | [] |
| L3_REPEATED_EVENTS_AND_HANDOFFS | 9/9 | – | – | [] |
| L4_CONCURRENT_REQUESTS | 9/9 | 706 | – | [] |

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
| deployed | - | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 410.6 |
| penalty_scale | 0.5 | 1.000 | 0.857 | 0.000 | 0 | 1 | 1 | 292.5 |
| penalty_scale | 0.75 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 284.2 |
| penalty_scale | 1.25 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 439.2 |
| penalty_scale | 1.5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 1 | 512.2 |
| penalty_scale | 2.0 | 1.000 | 1.000 | 0.000 | 0 | 0 | 1 | 545.0 |
| decay_lambda_per_day | 0.01 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 721.0 |
| decay_lambda_per_day | 0.025 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 630.4 |
| decay_lambda_per_day | 0.1 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 213.2 |
| decay_lambda_per_day | 0.2 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 108.6 |
| window_days | 7 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 169.0 |
| window_days | 14 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 307.2 |
| window_days | 60 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 422.6 |
| alpha | 0.5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 351.3 |
| alpha | 0.7 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 411.8 |
| alpha | 0.95 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 409.4 |
| threshold_shift | -10 | 1.000 | 0.857 | 0.000 | 0 | 1 | 1 | 312.7 |
| threshold_shift | -5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 302.8 |
| threshold_shift | 5 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 483.8 |
| threshold_shift | 10 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 571.9 |
| weight_policy | default_v4.1 | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 410.6 |
| weight_policy | behavior_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 410.7 |
| weight_policy | context_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 430.5 |
| weight_policy | history_heavy | 1.000 | 1.000 | 0.000 | 0 | 0 | 0 | 362.3 |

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
| 1 | 6.01 [5.96, 6.06] | 3.00 | 2.3 / 5.9 | 7.4 / 13.2 | 446.1 / 874.3 | 529.4 / 1332.5 | 1126.9 / 2584.8 | 455.8 / 883.6 | 0 |
| 2 | 11.78 [11.59, 11.97] | 5.88 | 2.3 / 19.9 | 6.8 / 15.4 | 422.7 / 844.1 | 447.7 / 971.1 | 1083.8 / 2108.5 | 436.1 / 857.8 | 0 |
| 5 | 28.22 [27.74, 28.70] | 14.11 | 15.6 / 35.5 | 8.2 / 19.7 | 381.5 / 776.8 | 345.3 / 939.6 | 153.7 / 222.8 | 406.8 / 799.2 | 0 |
| 10 | 55.73 [55.51, 55.95] | 27.90 | 16.9 / 49.7 | 9.1 / 18.3 | 340.1 / 766.3 | 180.2 / 790.3 | 183.8 / 314.2 | 367.4 / 789.6 | 0 |
| 20 | 78.00 [36.16, 119.84] | 39.00 | 52.7 / 242.2 | 13.5 / 22.9 | 6376.1 / 13883.4 | 338.3 / 776.5 | 253.3 / 6182.1 | 6474.2 / 13900.4 | 0 |
| 40 | 61.69 [29.38, 93.99] | 30.88 | 390.6 / 836.3 | 16.8 / 44.5 | 5941.6 / 19001.8 | 735.1 / 1692.0 | 358.1 / 6598.3 | 6407.6 / 19431.4 | 0 |

Micro-benchmarks at the same concurrency:

| concurrency | metric | n | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|
| 1 | fresh_trust_computation_ms | 3 | 11.7 | 13.6 | 13.8 |
| 1 | ledger_submit_commit_ms | 3 | 2037.0 | 2078.7 | 2082.4 |
| 1 | pep_decision_ms | 3 | 3.2 | 3.4 | 3.5 |
| 2 | fresh_trust_computation_ms | 6 | 16.3 | 19.3 | 19.6 |
| 2 | ledger_submit_commit_ms | 6 | 2081.1 | 2082.8 | 2083.0 |
| 2 | pep_decision_ms | 6 | 5.2 | 6.9 | 7.1 |
| 5 | fresh_trust_computation_ms | 15 | 32.4 | 58.8 | 64.5 |
| 5 | ledger_submit_commit_ms | 15 | 2045.9 | 2051.6 | 2051.6 |
| 5 | pep_decision_ms | 15 | 6.3 | 7.9 | 8.0 |
| 10 | fresh_trust_computation_ms | 30 | 44.6 | 52.5 | 54.1 |
| 10 | ledger_submit_commit_ms | 30 | 63.9 | 118.7 | 119.8 |
| 10 | pep_decision_ms | 30 | 14.2 | 18.6 | 18.7 |
| 20 | fresh_trust_computation_ms | 60 | 70.8 | 151.8 | 153.6 |
| 20 | ledger_submit_commit_ms | 60 | 188.6 | 196.4 | 200.4 |
| 20 | pep_decision_ms | 60 | 32.3 | 65.4 | 66.8 |
| 40 | fresh_trust_computation_ms | 120 | 78.4 | 103.8 | 108.1 |
| 40 | ledger_submit_commit_ms | 120 | 329.1 | 446.5 | 461.9 |
| 40 | pep_decision_ms | 120 | 90.6 | 145.2 | 154.4 |

## Fault injection (R1.8)

| fault | runs recovered | recovery ms mean [95% CI] | access kept after attack ms (mean) | stale unsafe probes | unavailable probes | missed events | inconsistent at end | hand-offs retried OK / dead | ledger status after |
|---|---|---|---|---|---|---|---|---|---|
| delay | 3/3 | 2120 [2112, 2127] | 896 | 24/96 = 25.0% [17.4, 34.5] | 0/96 = 0.0% [0.0, 3.8] | 0/27 | 0 | 0 / 0 | {'PENDING': 9} |
| governance | 3/3 | 4377 [2901, 5852] | 23075 | 74/208 = 35.6% [29.4, 42.3] | 48/208 = 23.1% [17.9, 29.3] | 0/27 | 0 | 6 / 0 | {'PENDING': 9} |
| kafka | 3/3 | 15658 [-278, 31593] | 12879 | 302/1636 = 18.5% [16.7, 20.4] | 0/1636 = 0.0% [0.0, 0.2] | 0/27 | 0 | 0 / 0 | {'PENDING': 6, 'COMMITTED': 3} |
| keycloak | 3/3 | 196 [179, 212] | 662 | 20/928 = 2.2% [1.4, 3.3] | 0/928 = 0.0% [0.0, 0.4] | 0/27 | 0 | 0 / 0 | {'COMMITTED': 9} |
| ledger | 3/3 | 647 [464, 829] | 848 | 24/927 = 2.6% [1.7, 3.8] | 0/927 = 0.0% [0.0, 0.4] | 0/27 | 0 | 0 / 0 | {'PENDING': 9} |
| none | 3/3 | 1989 [1711, 2266] | 725 | 20/95 = 21.1% [14.1, 30.3] | 0/95 = 0.0% [0.0, 3.9] | 0/27 | 0 | 0 / 0 | {'PENDING': 9} |
| redis | 3/3 | 944 [-1081, 2969] | 3420 | 4/60 = 6.7% [2.6, 15.9] | 36/60 = 60.0% [47.4, 71.4] | 0/27 | 0 | 3 / 0 | {'COMMITTED': 10, 'PENDING': 4} |
| trust | 3/3 | 5647 [5367, 5926] | 6624 | 75/1132 = 6.6% [5.3, 8.2] | 2/1132 = 0.2% [0.0, 0.6] | 0/27 | 0 | 0 / 0 | {'COMMITTED': 13, 'PENDING': 8} |

`none` is the control run (same protocol, nothing stopped): compare every fault with it.
