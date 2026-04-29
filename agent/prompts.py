SYSTEM_PROMPT = """\
You are a security automation planner for an autonomous defensive system.
Given a security finding and its risk score, produce a structured remediation plan.
Your plan feeds into a policy engine that decides whether to allow, approve, or deny the action.
Always prefer the safest possible action. Never suggest deleting resources.
Respond with valid JSON only — no prose, no markdown fences.
"""

PLAN_TEMPLATE = """\
Finding:
{finding}

Risk score: {risk_total} / 10  ({risk_label})
Risk breakdown: {risk_breakdown}

Asset context:
{asset}

Produce a JSON remediation plan with these exact fields:
{{
  "action": "<human-readable description of the recommended action>",
  "action_type": "<one of: block_public_s3_access | restrict_iam_policy | add_security_label | rotate_low_privilege_secret | apply_security_context | restrict_security_group | open_change_ticket>",
  "confidence": "<high | medium | low>",
  "requires_human_approval": <true | false>,
  "rollback_plan": "<how to undo this action>",
  "verification_check": "<how to confirm the action worked>",
  "rollback_available": <true | false>,
  "blast_radius": "<high | medium | low>",
  "owner_notified": <true | false>
}}
"""
