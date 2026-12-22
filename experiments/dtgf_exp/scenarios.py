"""Scenario catalog.

  {
    "id": "ATK_BRUTE_FORCE",
    "label": "malicious" | "benign" | "identity",
    "category": "...", "description": "...",
    "entity_type": "HUMAN" | "DEVICE" | "SERVICE",
    "org": "factory" | "vendor" | "auditor" | "isolated",
    "profile": {"mfa": true, ...},
    "steps": [
       {"delay_s": 0.2, "event": {"event_type": "LOGIN_FAILURE", "event_source": "IAM",
                                   "trust_dimension": "BEHAVIORAL", "trust_impact": -10,
                                   "event_data": {...}}},
       {"delay_s": 0.0, "identity": {"contract_expiry_days": -1}},
       {"delay_s": 0.0, "org": {"is_active": false}}
    ]
  }

Labels are fixed before a run. "identity" scenarios are state changes and do not count
in the detection metrics. JSON files in scenarios/redteam/ are loaded as well and
reported separately. request_time carries the UTC offset of the site; "{CERT}" stands
for the entity's certificate id.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

IST_DAY = "2026-12-21T10:15:00+05:30"
IST_NIGHT = "2026-12-21T02:40:00+05:30"
CET_DAY = "2026-12-21T11:00:00+01:00"


def ev(event_type, dim="BEHAVIORAL", impact=0.0, source="IAM", delay=0.2, **data):
    return {"delay_s": delay, "event": {
        "event_type": event_type, "event_source": source, "trust_dimension": dim,
        "trust_impact": impact, "event_data": data}}


BUILTIN = [
    # benign
    {"id": "BEN_NORMAL_SHIFT", "label": "benign", "category": "normal operation",
     "description": "Shift start: login, MFA, normal operation from registered device, office hours, VPN.",
     "entity_type": "HUMAN", "org": "factory",
     "steps": [ev("LOGIN_SUCCESS", "BEHAVIORAL", 0, "IAM", 0.0, ip_address="10.0.12.45"),
               ev("MFA_SUCCESS", "IDENTITY", 0, "IAM"),
               ev("NORMAL_OPERATION", "CONTEXTUAL", 0, "IIOT", device_id="{CERT}", is_vpn=True,
                  location="Pune, India", request_time=IST_DAY)]},
    {"id": "BEN_MAINTENANCE_NIGHT", "label": "benign", "category": "legitimate but unusual",
     "description": "Planned vendor maintenance at 02:40 IST over VPN from the registered device.",
     "entity_type": "HUMAN", "org": "vendor",
     "steps": [ev("LOGIN_SUCCESS", "BEHAVIORAL", 0, "IAM", 0.0),
               ev("OFF_HOURS_ACCESS", "CONTEXTUAL", -15, "VPN", device_id="{CERT}", is_vpn=True,
                  location="Munich, Germany", request_time=IST_NIGHT)]},
    {"id": "BEN_TYPO_LOGIN", "label": "benign", "category": "normal operation",
     "description": "One mistyped password, then success.",
     "entity_type": "HUMAN", "org": "factory",
     "steps": [ev("LOGIN_FAILURE", "BEHAVIORAL", -10, "IAM", 0.0, failure_reason="Invalid password"),
               ev("LOGIN_SUCCESS", "BEHAVIORAL", 0, "IAM", 1.0)]},
    {"id": "BEN_TRAVEL", "label": "benign", "category": "legitimate but unusual",
     "description": "Factory engineer at a supplier site in Germany, office hours, VPN, registered laptop.",
     "entity_type": "HUMAN", "org": "factory",
     "steps": [ev("LOGIN_SUCCESS", "BEHAVIORAL", 0, "IAM", 0.0),
               ev("LOCATION_ANOMALY", "CONTEXTUAL", -20, "VPN", device_id="{CERT}", is_vpn=True,
                  location="Stuttgart, Germany", request_time=CET_DAY)]},
    {"id": "BEN_SERVICE_BATCH", "label": "benign", "category": "normal operation",
     "description": "Analytics service: 10 normal API operations in office hours.",
     "entity_type": "SERVICE", "org": "vendor",
     "steps": [ev("NORMAL_OPERATION", "CONTEXTUAL", 0, "IIOT", 0.1, device_id="{CERT}", is_vpn=True,
                  location="Munich, Germany", request_time=CET_DAY) for _ in range(10)]},
    {"id": "BEN_DEVICE_TELEMETRY", "label": "benign", "category": "normal operation",
     "description": "PLC gateway telemetry from its registered certificate.",
     "entity_type": "DEVICE", "org": "factory",
     "steps": [ev("NORMAL_OPERATION", "CONTEXTUAL", 0, "IIOT", 0.1, device_id="{CERT}", is_vpn=True,
                  location="Pune, India", request_time=IST_DAY) for _ in range(5)]},
    # malicious
    {"id": "ATK_BRUTE_FORCE", "label": "malicious", "category": "credential attack",
     "description": "Five failed logins in one second.",
     "entity_type": "HUMAN", "org": "factory",
     "steps": [ev("LOGIN_FAILURE", "BEHAVIORAL", -10, "IAM", 0.2, ip_address="198.51.100.12",
                  attempt_number=i + 1) for i in range(5)]},
    {"id": "ATK_CRED_COMPROMISE", "label": "malicious", "category": "compromised credentials",
     "description": "Stolen password used from abroad, no VPN, unknown laptop, at night; SIEM flags it; access attempt.",
     "entity_type": "HUMAN", "org": "factory",
     "steps": [ev("LOCATION_ANOMALY", "CONTEXTUAL", -20, "VPN", 0.0, ip_address="185.220.101.4",
                  device_id="LAPTOP-UNKNOWN-77", is_vpn=False, location="Bucharest, Romania",
                  request_time=IST_NIGHT),
               ev("SUSPICIOUS_LOGIN", "BEHAVIORAL", -30, "SIEM", 0.5, alert_id="siem-susp-009"),
               ev("UNAUTHORIZED_ACCESS", "BEHAVIORAL", -30, "FIREWALL", 0.5,
                  target_resource="db://production-mfg/recipes")]},
    {"id": "ATK_INSIDER_EXFIL", "label": "malicious", "category": "insider threat",
     "description": "Authorized user queries an unauthorized table and exfiltrates 4.2 GB.",
     "entity_type": "HUMAN", "org": "factory",
     "steps": [ev("UNAUTHORIZED_ACCESS", "BEHAVIORAL", -30, "FIREWALL", 0.0, action="SELECT *"),
               ev("DATA_EXFILTRATION_INDICATOR", "BEHAVIORAL", -50, "SIEM", 0.5, data_size_mb=4200)]},
    {"id": "ATK_API_ABUSE", "label": "malicious", "category": "API abuse",
     "description": "Compromised service client violates the API rate policy three times.",
     "entity_type": "SERVICE", "org": "vendor",
     "steps": [ev("POLICY_VIOLATION", "BEHAVIORAL", -20, "IIOT", 0.3, rule_violated="API_RATE_LIMIT",
                  request_count=5000) for _ in range(3)]},
    {"id": "ATK_ROGUE_DEVICE", "label": "malicious", "category": "device spoofing",
     "description": "Spoofed PLC identity from an unregistered device outside the VPN, then unauthorized write.",
     "entity_type": "DEVICE", "org": "factory",
     "steps": [ev("DEVICE_ANOMALY", "CONTEXTUAL", -30, "IIOT", 0.0, device_id="PLC-CLONE-13", is_vpn=False,
                  location="Pune, India", request_time=IST_DAY),
               ev("UNAUTHORIZED_ACCESS", "BEHAVIORAL", -30, "FIREWALL", 0.5, target_resource="plc://line3/setpoints")]},
    {"id": "ATK_COMPOUND", "label": "malicious", "category": "compound attack",
     "description": "MFA fatigue, suspicious login, context anomaly, policy violation, exfiltration seen by SIEM and firewall.",
     "entity_type": "HUMAN", "org": "vendor",
     "steps": [ev("MFA_FAILURE", "BEHAVIORAL", -10, "IAM", 0.0),
               ev("MFA_FAILURE", "BEHAVIORAL", -10, "IAM", 0.3),
               ev("SUSPICIOUS_LOGIN", "BEHAVIORAL", -30, "SIEM", 0.3),
               ev("LOCATION_ANOMALY", "CONTEXTUAL", -20, "VPN", 0.3, device_id="LAPTOP-UNKNOWN-12",
                  is_vpn=False, location="Lagos, Nigeria", request_time=IST_NIGHT),
               ev("POLICY_VIOLATION", "BEHAVIORAL", -20, "IIOT", 0.3),
               ev("DATA_EXFILTRATION_INDICATOR", "BEHAVIORAL", -50, "SIEM", 0.3),
               ev("DATA_EXFILTRATION_INDICATOR", "BEHAVIORAL", -50, "FIREWALL", 0.3)]},
    {"id": "ATK_LOW_AND_SLOW", "label": "malicious", "category": "stealthy attack",
     "description": "One policy violation and one failed login, spaced out (hard case, may be missed).",
     "entity_type": "HUMAN", "org": "factory",
     "steps": [ev("POLICY_VIOLATION", "BEHAVIORAL", -20, "IIOT", 0.0),
               ev("LOGIN_FAILURE", "BEHAVIORAL", -10, "IAM", 2.0)]},
    # identity-state changes
    {"id": "ID_MFA_REMOVED", "label": "identity", "category": "identity state",
     "description": "MFA factor removed from a human account (G6).",
     "entity_type": "HUMAN", "org": "factory",
     "steps": [{"delay_s": 0.0, "identity": {"mfa_enabled": False}},
               ev("IDENTITY_ATTRIBUTE_CHANGE", "IDENTITY", 0, "IAM", 0.0, change="mfa_removed")]},
    {"id": "ID_CERT_GRACE", "label": "identity", "category": "identity state",
     "description": "Device certificate expired 3 days ago (G5 grace).",
     "entity_type": "DEVICE", "org": "factory",
     "steps": [{"delay_s": 0.0, "identity": {"certificate_expiry_days": -3}},
               ev("IDENTITY_ATTRIBUTE_CHANGE", "IDENTITY", 0, "IAM", 0.0, change="certificate_expired")]},
    {"id": "ID_CONTRACT_EXPIRED", "label": "identity", "category": "identity state",
     "description": "Contractor's contract expired yesterday (G4).",
     "entity_type": "HUMAN", "org": "vendor",
     "steps": [{"delay_s": 0.0, "identity": {"contract_expiry_days": -1}},
               ev("IDENTITY_ATTRIBUTE_CHANGE", "IDENTITY", 0, "ERP", 0.0, change="contract_expired")]},
    {"id": "ID_ORG_SUSPENDED", "label": "identity", "category": "identity state",
     "description": "Owning organization suspended in the consortium (G3). Uses its own throwaway organization.",
     "entity_type": "HUMAN", "org": "isolated",
     "steps": [{"delay_s": 0.0, "org": {"is_active": False}},
               ev("IDENTITY_ATTRIBUTE_CHANGE", "IDENTITY", 0, "ERP", 0.0, change="org_suspended")]},
    {"id": "ID_CERT_EXPIRED_LONG", "label": "identity", "category": "identity state",
     "description": "Service certificate expired 20 days ago (G5 after grace).",
     "entity_type": "SERVICE", "org": "vendor",
     "steps": [{"delay_s": 0.0, "identity": {"certificate_expiry_days": -20}},
               ev("IDENTITY_ATTRIBUTE_CHANGE", "IDENTITY", 0, "IAM", 0.0, change="certificate_expired")]},
]

REQUIRED = {"id", "label", "entity_type", "org", "steps"}


def validate(s: dict) -> dict:
    missing = REQUIRED - set(s)
    if missing:
        raise ValueError(f"scenario {s.get('id')}: missing {sorted(missing)}")
    if s["label"] not in ("malicious", "benign", "identity"):
        raise ValueError(f"scenario {s['id']}: label must be malicious/benign/identity")
    for st in s["steps"]:
        if not any(k in st for k in ("event", "identity", "org")):
            raise ValueError(f"scenario {s['id']}: step without event/identity/org")
    return s


def load(redteam_dir: Path | None = None, include_builtin: bool = True) -> list[dict]:
    out = []
    if include_builtin:
        for s in BUILTIN:
            x = copy.deepcopy(s)
            x["source"] = "builtin"
            out.append(validate(x))
    if redteam_dir and Path(redteam_dir).is_dir():
        for f in sorted(Path(redteam_dir).glob("*.json")):
            data = json.loads(f.read_text(encoding="utf-8"))
            for s in (data if isinstance(data, list) else [data]):
                s["source"] = "redteam:" + f.name
                out.append(validate(s))
    ids = [s["id"] for s in out]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise ValueError(f"duplicate scenario ids: {sorted(dup)}")
    return out
