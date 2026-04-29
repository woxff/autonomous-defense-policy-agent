from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Finding:
    id: str
    asset_id: str
    asset: str
    finding_type: str
    severity: str            # critical | high | medium | low
    owner: str
    environment: str         # prod | staging | dev
    data_classification: str # restricted | confidential | internal | public
    internet_exposed: bool
    exploitability: str      # high | medium | low
    blast_radius: str        # high | medium | low
    description: str = ""
    secret_scope: str = ""   # single_service | multi_service | global


@dataclass
class Asset:
    id: str
    name: str
    environment: str
    criticality: str         # critical | high | medium | low
    data_classification: str
    owner_team: str
    internet_facing: bool


@dataclass
class RiskScore:
    finding_id: str
    total: float             # 0–10
    label: str               # critical | high | medium | low
    breakdown: dict = field(default_factory=dict)


@dataclass
class RemediationPlan:
    finding_id: str
    action: str              # human-readable description
    action_type: str         # machine-readable action key
    risk_level: str          # high | medium | low
    confidence: str          # high | medium | low
    requires_human_approval: bool
    rollback_plan: str
    verification_check: str
    rollback_available: bool
    blast_radius: str        # high | medium | low
    environment: str = ""
    secret_scope: str = ""
    owner_notified: bool = False


@dataclass
class PolicyDecision:
    decision: str            # allow | requires_approval | deny
    reason: str
    policy_version: str = "2026-04-01"


@dataclass
class ExecutionResult:
    success: bool
    action_type: str
    resource: str
    credential_scope: str
    dry_run: bool
    details: dict = field(default_factory=dict)


@dataclass
class VerificationResult:
    verified: bool
    check: str
    passed: bool
    rollback_required: bool
    details: str = ""
