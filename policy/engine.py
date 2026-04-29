from __future__ import annotations
from models import RemediationPlan, PolicyDecision

POLICY_VERSION = "2026-04-01"

_ALWAYS_DENY = {"delete_resource", "modify_prod_firewall"}

_PROD_REQUIRES_APPROVAL = {
    "block_public_s3_access",
    "restrict_iam_policy",
    "restrict_security_group",
    "rotate_low_privilege_secret",
    "apply_security_context",
}

_ALWAYS_ALLOW = {
    "add_security_label",
    "open_change_ticket",
}


class PolicyEngine:
    """
    Python implementation of policy/remediation.rego.
    Evaluates a remediation plan and returns allow | requires_approval | deny.
    """

    def evaluate(self, plan: RemediationPlan) -> PolicyDecision:
        # Hard denies — no exceptions
        if plan.blast_radius == "high":
            return PolicyDecision("deny", "blast_radius is high — action denied by policy", POLICY_VERSION)

        if plan.action_type in _ALWAYS_DENY:
            return PolicyDecision("deny", f"{plan.action_type} is denied by policy", POLICY_VERSION)

        # Fully automated — no infrastructure risk
        if plan.action_type in _ALWAYS_ALLOW and plan.confidence == "high":
            return PolicyDecision("allow", "low-risk action, fully automated", POLICY_VERSION)

        # Production gate for high-impact actions
        if plan.environment == "prod" and plan.action_type in _PROD_REQUIRES_APPROVAL:
            return PolicyDecision(
                "requires_approval",
                "production environment requires human approval for this action type",
                POLICY_VERSION,
            )

        # Allow: non-prod S3 public access block
        if (
            plan.action_type == "block_public_s3_access"
            and plan.environment != "prod"
            and plan.confidence == "high"
            and plan.rollback_available
        ):
            return PolicyDecision(
                "allow", "non-prod public access block with high confidence and rollback", POLICY_VERSION
            )

        # Allow: low-privilege single-service secret rotation
        if (
            plan.action_type == "rotate_low_privilege_secret"
            and plan.secret_scope == "single_service"
            and plan.owner_notified
            and plan.rollback_available
        ):
            return PolicyDecision(
                "allow", "low-privilege single-service secret rotation with owner notification", POLICY_VERSION
            )

        # Allow: non-prod security context hardening
        if (
            plan.action_type == "apply_security_context"
            and plan.environment != "prod"
            and plan.confidence == "high"
            and plan.rollback_available
        ):
            return PolicyDecision(
                "allow", "non-prod security context hardening with rollback available", POLICY_VERSION
            )

        # Allow: non-prod security group restriction
        if (
            plan.action_type == "restrict_security_group"
            and plan.environment != "prod"
            and plan.confidence == "high"
        ):
            return PolicyDecision("allow", "non-prod security group restriction", POLICY_VERSION)

        # Default: escalate to human review
        return PolicyDecision("requires_approval", "action requires human review", POLICY_VERSION)
