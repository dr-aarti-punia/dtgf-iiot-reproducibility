"""Statistics helpers."""
import math
import random
from typing import Iterable, Optional, Sequence

# two-sided 95 % Student t critical values, df = 1..30
_T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
        2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
        2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042]


def t95(df: int) -> float:
    if df <= 0:
        return float("nan")
    if df <= 30:
        return _T95[df - 1]
    if df <= 60:
        return 2.000
    if df <= 120:
        return 1.980
    return 1.960


def percentile(xs: Sequence[float], p: float) -> Optional[float]:
    """Linear interpolation (numpy default), p in [0, 100]."""
    v = sorted(x for x in xs if x is not None)
    if not v:
        return None
    if len(v) == 1:
        return v[0]
    k = (len(v) - 1) * p / 100.0
    lo, hi = math.floor(k), math.ceil(k)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def mean_ci(xs: Sequence[float]) -> dict:
    v = [x for x in xs if x is not None]
    n = len(v)
    if n == 0:
        return {"n": 0, "mean": None, "sd": None, "ci95_low": None, "ci95_high": None}
    m = sum(v) / n
    if n == 1:
        return {"n": 1, "mean": m, "sd": None, "ci95_low": None, "ci95_high": None}
    sd = math.sqrt(sum((x - m) ** 2 for x in v) / (n - 1))
    h = t95(n - 1) * sd / math.sqrt(n)
    return {"n": n, "mean": m, "sd": sd, "ci95_low": m - h, "ci95_high": m + h}


def bootstrap_ci(xs: Sequence[float], stat, iters: int = 2000, seed: int = 1) -> tuple:
    v = [x for x in xs if x is not None]
    if len(v) < 2:
        return (None, None)
    rnd = random.Random(seed)
    vals = []
    for _ in range(iters):
        s = [v[rnd.randrange(len(v))] for _ in v]
        vals.append(stat(s))
    vals.sort()
    return (vals[int(0.025 * iters)], vals[int(0.975 * iters) - 1])


def wilson(k: int, n: int) -> dict:
    """Proportion with Wilson 95 % interval."""
    if n == 0:
        return {"k": k, "n": n, "p": None, "ci95_low": None, "ci95_high": None}
    z = 1.96
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return {"k": k, "n": n, "p": p, "ci95_low": max(0.0, c - h), "ci95_high": min(1.0, c + h)}


def summarize(xs: Iterable[float], seed: int = 1) -> dict:
    """Latency-style summary: n, mean (t-CI), p50, p95, p99 (+ bootstrap CI of p95), min, max."""
    v = [x for x in xs if x is not None]
    out = mean_ci(v)
    out.update({
        "p50": percentile(v, 50),
        "p95": percentile(v, 95),
        "p99": percentile(v, 99),
        "min": min(v) if v else None,
        "max": max(v) if v else None,
    })
    lo, hi = bootstrap_ci(v, lambda s: percentile(s, 95), seed=seed) if len(v) >= 10 else (None, None)
    out["p95_ci95_low"], out["p95_ci95_high"] = lo, hi
    return out


def classification(tp: int, fp: int, tn: int, fn: int) -> dict:
    def div(a, b):
        return a / b if b else None
    prec = div(tp, tp + fp)
    rec = div(tp, tp + fn)
    f1 = (2 * prec * rec / (prec + rec)) if prec is not None and rec is not None and (prec + rec) > 0 else None
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": prec,
        "recall_detection_rate": rec,
        "false_positive_rate": div(fp, fp + tn),
        "f1": f1,
        "recall_ci": wilson(tp, tp + fn),
        "fpr_ci": wilson(fp, fp + tn),
    }
