from __future__ import annotations
import json
import os
from models import Finding, Asset, RiskScore, RemediationPlan
from agent.prompts import SYSTEM_PROMPT, PLAN_TEMPLATE

_ACTION_MAP = {
    "public_s3_bucket":       ("block_public_s3_access",      "Block public access on S3 bucket"),
    "overly_broad_iam":       ("restrict_iam_policy",         "Restrict overly broad IAM policy to specific ARNs"),
    "missing_security_label": ("add_security_label",          "Add required security and ownership labels"),
    "exposed_secret":         ("rotate_low_privilege_secret", "Rotate exposed secret and invalidate old version"),
    "container_runs_as_root": ("apply_security_context",      "Apply non-root security context to container spec"),
    "open_security_group":    ("restrict_security_group",     "Remove 0.0.0.0/0 ingress rules from security group"),
    "network_policy_change":  ("open_change_ticket",          "Open change ticket for network policy review"),
}

_ROLLBACK_MAP = {
    "block_public_s3_access":      "Restore previous bucket ACL and block-public-access settings",
    "restrict_iam_policy":         "Restore previous IAM policy version via version rollback",
    "add_security_label":          "Remove added labels from resource",
    "rotate_low_privilege_secret": "Restore previous secret version in secrets manager",
    "apply_security_context":      "Revert Kubernetes deployment to previous spec version",
    "restrict_security_group":     "Restore previous security group ingress rules",
    "open_change_ticket":          "Close change ticket — no infrastructure change made",
}

_VERIFY_MAP = {
    "block_public_s3_access":      "Confirm S3 block-public-access flag is enabled on bucket",
    "restrict_iam_policy":         "Confirm removed permissions are absent from current policy version",
    "add_security_label":          "Confirm label is present on resource with correct value",
    "rotate_low_privilege_secret": "Confirm previous secret version is inactive in secrets manager",
    "apply_security_context":      "Confirm pod spec has runAsNonRoot: true and readOnlyRootFilesystem: true",
    "restrict_security_group":     "Confirm no 0.0.0.0/0 ingress rules remain in security group",
    "open_change_ticket":          "Confirm change ticket is created and assigned to resource owner",
}


class DefenderPlanner:
    def __init__(self) -> None:
        self._llm = None
        if os.getenv("ANTHROPIC_API_KEY"):
            try:
                import anthropic
                self._llm = anthropic.Anthropic()
            except ImportError:
                pass

    def plan(self, finding: Finding, risk: RiskScore, asset: Asset) -> RemediationPlan:
        if self._llm:
            return self._plan_with_llm(finding, risk, asset)
        return self._plan_rule_based(finding, risk, asset)

    def _plan_rule_based(self, finding: Finding, risk: RiskScore, asset: Asset) -> RemediationPlan:
        action_type, action = _ACTION_MAP.get(
            finding.finding_type,
            ("open_change_ticket", "Open change ticket for manual security review"),
        )
        needs_approval = risk.label in ("critical", "high") or finding.environment == "prod"
        return RemediationPlan(
            finding_id=finding.id,
            action=action,
            action_type=action_type,
            risk_level=risk.label,
            confidence="high" if finding.finding_type in _ACTION_MAP else "medium",
            requires_human_approval=needs_approval,
            rollback_plan=_ROLLBACK_MAP.get(action_type, "Manual rollback required"),
            verification_check=_VERIFY_MAP.get(action_type, "Manually verify remediation"),
            rollback_available=action_type != "open_change_ticket",
            blast_radius=finding.blast_radius,
            environment=finding.environment,
            secret_scope=finding.secret_scope,
            owner_notified=finding.environment in ("prod", "staging"),
        )

    def _plan_with_llm(self, finding: Finding, risk: RiskScore, asset: Asset) -> RemediationPlan:
        prompt = PLAN_TEMPLATE.format(
            finding=json.dumps(finding.__dict__, indent=2),
            risk_total=risk.total,
            risk_label=risk.label,
            risk_breakdown=json.dumps(risk.breakdown, indent=2),
            asset=json.dumps(asset.__dict__, indent=2),
        )
        message = self._llm.messages.create(
            model="claude-haiku-4-5-20251001",
            max_tokens=512,
            system=[{
                "type": "text",
                "text": SYSTEM_PROMPT,
                "cache_control": {"type": "ephemeral"},
            }],
            messages=[{"role": "user", "content": prompt}],
        )
        data = json.loads(message.content[0].text)
        return RemediationPlan(
            finding_id=finding.id,
            action=data["action"],
            action_type=data["action_type"],
            risk_level=risk.label,
            confidence=data["confidence"],
            requires_human_approval=data["requires_human_approval"],
            rollback_plan=data["rollback_plan"],
            verification_check=data["verification_check"],
            rollback_available=data["rollback_available"],
            blast_radius=data["blast_radius"],
            environment=finding.environment,
            secret_scope=finding.secret_scope,
            owner_notified=data.get("owner_notified", False),
        )
