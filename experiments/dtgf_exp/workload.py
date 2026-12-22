"""Trial schedule: scenario x repetition, shuffled with a fixed seed."""
from __future__ import annotations

import random
from collections import Counter


def schedule(scenarios: list[dict], repetitions: int, seed: int) -> list[tuple[dict, int]]:
    cells = [(s, r) for s in scenarios for r in range(1, repetitions + 1)]
    random.Random(seed).shuffle(cells)
    return cells


def contingency(trials: list[dict]) -> dict:
    """Rows: scenario; columns: entity type / org; values: number of trials (and entities)."""
    c = Counter((t["scenario"], t["entity_type"], t["org"]) for t in trials)
    return {"rows": [{"scenario": s, "entity_type": et, "org": o, "trials": n, "distinct_entities": n}
                     for (s, et, o), n in sorted(c.items())],
            "total_trials": len(trials), "total_entities": len({t["entity_id"] for t in trials})}
