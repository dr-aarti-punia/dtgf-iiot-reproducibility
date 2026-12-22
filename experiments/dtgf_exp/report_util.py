import csv
import json
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from uuid import UUID


def _default(o):
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if isinstance(o, (UUID, Path)):
        return str(o)
    if isinstance(o, Decimal):
        return float(o)
    return str(o)


def jdump(o, **kw) -> str:
    return json.dumps(o, default=_default, **kw)


def write_json(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(jdump(obj, indent=2), encoding="utf-8")


def write_csv(path: Path, rows: list[dict]):
    path.parent.mkdir(parents=True, exist_ok=True)
    keys = []
    for r in rows:
        for k in r:
            if k not in keys:
                keys.append(k)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow({k: (jdump(v) if isinstance(v, (dict, list)) else
                            (v.isoformat() if isinstance(v, (datetime, date)) else v)) for k, v in r.items()})
