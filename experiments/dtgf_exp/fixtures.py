"""Test entities. Every trial gets a new one.

Entities are enrolled EXP_ENROLLED_HOURS_AGO hours in the past (default 73, to clear
the 72 h onboarding window) and then get EXP_WARMUP_EVALUATIONS + 1 real evaluations.
A trial starts once the enforced level equals the computed one. Rows carry the EXP-
prefix and are deactivated after the trial, not deleted.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import date, timedelta

from .config import CFG
from .infra import Infra, utcnow

ORGS = {
    "factory": ("FACTORY", "Pune, Maharashtra, India", "ExpFactoryMSP"),
    "vendor": ("VENDOR", "Munich, Germany", "ExpVendorMSP"),
    "auditor": ("AUDITOR", "Mumbai, Maharashtra, India", "ExpAuditMSP"),
}


class Population:
    def __init__(self, infra: Infra, run_id: str):
        self.infra, self.run_id = infra, run_id
        self.org_ids: dict[str, uuid.UUID] = {}
        self.approvers: dict[str, uuid.UUID] = {}

    async def ensure_orgs(self):
        """One experiment organization per role (created once, reused across runs)."""
        for key, (otype, loc, msp) in ORGS.items():
            name = f"{CFG.entity_prefix}{key}"
            row = await self.infra.q1("SELECT org_id FROM organizations WHERE org_name=$1", name)
            if row is None:
                oid = uuid.uuid4()
                await self.infra.x(
                    """INSERT INTO organizations (org_id, org_name, org_type, fabric_msp_id, is_active, metadata)
                       VALUES ($1,$2,$3,$4,TRUE,$5::jsonb)""",
                    oid, name, otype, msp, json.dumps({"location": loc, "experiment": True}))
            else:
                oid = row["org_id"]
                await self.infra.x("UPDATE organizations SET is_active=TRUE WHERE org_id=$1", oid)
            self.org_ids[key] = oid
        # approvers for the manual unblock
        for key in ORGS:
            self.approvers[key] = await self._insert_entity(key, "HUMAN", {"mfa": True}, approver=True)

    async def isolated_org(self) -> uuid.UUID:
        oid = uuid.uuid4()
        await self.infra.x(
            """INSERT INTO organizations (org_id, org_name, org_type, fabric_msp_id, is_active, metadata)
               VALUES ($1,$2,'VENDOR','ExpIsolatedMSP',TRUE,$3::jsonb)""",
            oid, f"{CFG.entity_prefix}isolated-{oid.hex[:8]}",
            json.dumps({"location": "Pune, Maharashtra, India", "experiment": True}))
        return oid

    async def _insert_entity(self, org_key: str, etype: str, profile: dict, approver=False,
                             org_id: uuid.UUID | None = None) -> uuid.UUID:
        eid = uuid.uuid4()
        today = date.today()
        cert = f"CERT-{eid.hex[:10]}"
        enrolled = utcnow() - timedelta(hours=CFG.enrolled_hours_ago)
        mfa = profile.get("mfa", etype == "HUMAN")
        if org_key == "vendor" and etype == "HUMAN":
            cstart, cexp = today - timedelta(days=100), today + timedelta(days=200)
        else:
            cstart, cexp = None, None
        await self.infra.x(
            """INSERT INTO entities (entity_id, org_id, entity_type, entity_name, designation,
                    contract_start, contract_expiry, certificate_id, certificate_expiry, mfa_enabled,
                    is_active, is_blocked, created_at, updated_at, onboarded_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,TRUE,FALSE,$11,NOW(),$11)""",
            eid, org_id or self.org_ids[org_key], etype,
            f"{CFG.entity_prefix}{'approver-' if approver else ''}{etype.lower()}-{eid.hex[:8]}",
            f"run {self.run_id}", cstart, cexp, cert, today + timedelta(days=365), mfa, enrolled)
        return eid

    async def new_subject(self, scenario: dict) -> dict:
        org_key = scenario["org"]
        org_id = None
        if org_key == "isolated":
            org_id = await self.isolated_org()
        eid = await self._insert_entity("factory" if org_key == "isolated" else org_key,
                                        scenario["entity_type"], scenario.get("profile", {}), org_id=org_id)
        cert = (await self.infra.q1("SELECT certificate_id FROM entities WHERE entity_id=$1", eid))["certificate_id"]
        return {"entity_id": eid, "certificate_id": cert,
                "org_id": org_id or self.org_ids[org_key], "org_key": org_key}

    async def warm_up(self, eid, timeout_s: float = 30.0) -> dict:
        """Real evaluations until the onboarding gate is passed, then wait for enforcement."""
        last = None
        for _ in range(CFG.warmup_evaluations + 1):
            st, ms, body = await self.infra.recalc(eid)
            if st != 200:
                raise RuntimeError(f"warm-up evaluation failed for {eid}: HTTP {st}")
            last = body
        computed = last["authorization_level"]
        t0 = asyncio.get_event_loop().time()
        while asyncio.get_event_loop().time() - t0 < timeout_s:
            row = await self.infra.q1(
                "SELECT authorization_level FROM active_authorizations WHERE entity_id=$1", eid)
            if row and row["authorization_level"] == computed:
                return {"baseline_level": computed, "baseline_score": last["trust_scores"]["overall_trust"],
                        "warmup_evaluations": CFG.warmup_evaluations + 1}
            await asyncio.sleep(0.05)
        row = await self.infra.q1("SELECT authorization_level FROM active_authorizations WHERE entity_id=$1", eid)
        raise RuntimeError(f"warm-up of {eid}: enforced {row and row['authorization_level']} != computed {computed} "
                           f"after {timeout_s}s (is the governance engine / outbox relay running?)")

    async def apply_identity(self, eid, change: dict):
        today = date.today()
        for k, v in change.items():
            if k == "mfa_enabled":
                await self.infra.x("UPDATE entities SET mfa_enabled=$2 WHERE entity_id=$1", eid, bool(v))
            elif k == "certificate_expiry_days":
                await self.infra.x("UPDATE entities SET certificate_expiry=$2 WHERE entity_id=$1",
                                   eid, today + timedelta(days=int(v)))
            elif k == "contract_expiry_days":
                await self.infra.x("UPDATE entities SET contract_start=COALESCE(contract_start,$3), "
                                   "contract_expiry=$2 WHERE entity_id=$1",
                                   eid, today + timedelta(days=int(v)), today - timedelta(days=200))
            elif k == "certificate_id":
                await self.infra.x("UPDATE entities SET certificate_id=$2 WHERE entity_id=$1", eid, v)
            else:
                raise ValueError(f"unknown identity change {k}")

    async def apply_org(self, org_id, change: dict):
        if "is_active" in change:
            await self.infra.x("UPDATE organizations SET is_active=$2 WHERE org_id=$1", org_id, bool(change["is_active"]))

    async def retire(self, eid):
        await self.infra.x("UPDATE entities SET is_active=FALSE WHERE entity_id=$1", eid)
