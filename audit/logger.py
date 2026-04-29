from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path
from models import RemediationPlan, PolicyDecision, ExecutionResult, VerificationResult

AGENT_ID = "agent/defender-v1"


class AuditLogger:
    """
    Append-only audit log. Every policy decision, execution, and verification
    is recorded here. The log is the authoritative record — not the agent.

    In a real system this would write to an externally controlled, append-only
    sink (e.g. CloudTrail, immutable S3, or a SIEM) that the agent cannot modify.
    """

    def __init__(self, path: str = "audit/audit_log.jsonl") -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._path = path

    def _write(self, record: dict) -> None:
        record["timestamp"] = datetime.now(timezone.utc).isoformat()
        record["agent"] = AGENT_ID
        with open(self._path, "a") as f:
            f.write(json.dumps(record) + "\n")

    def log_decision(self, plan: RemediationPlan, decision: PolicyDecision) -> None:
        self._write({
            "event": "policy.decision",
            "finding_id": plan.finding_id,
            "action": plan.action_type,
            "decision": decision.decision,
            "reason": decision.reason,
            "policy_version": decision.policy_version,
            "environment": plan.environment,
            "blast_radius": plan.blast_radius,
            "confidence": plan.confidence,
            "risk_level": plan.risk_level,
        })

    def log_execution(self, result: ExecutionResult) -> None:
        self._write({
            "event": "broker.execution",
            "finding_id": result.resource,
            "action": result.action_type,
            "success": result.success,
            "credential_scope": result.credential_scope,
            "dry_run": result.dry_run,
            "details": result.details,
        })

    def log_verification(self, finding_id: str, result: VerificationResult) -> None:
        self._write({
            "event": "verifier.result",
            "finding_id": finding_id,
            "check": result.check,
            "passed": result.passed,
            "rollback_required": result.rollback_required,
            "details": result.details,
        })

    def log_human_review(self, plan: RemediationPlan, queue_id: str) -> None:
        self._write({
            "event": "human.review.queued",
            "finding_id": plan.finding_id,
            "action": plan.action_type,
            "queue_id": queue_id,
            "environment": plan.environment,
            "risk_level": plan.risk_level,
        })

    def log_denial(self, plan: RemediationPlan, decision: PolicyDecision) -> None:
        self._write({
            "event": "policy.denial",
            "finding_id": plan.finding_id,
            "action": plan.action_type,
            "reason": decision.reason,
            "policy_version": decision.policy_version,
            "blast_radius": plan.blast_radius,
        })
