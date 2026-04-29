package autonomous_defense

default allow = false
default requires_approval = false
default deny = false

# ── Hard denies ──────────────────────────────────────────────
deny {
    input.blast_radius == "high"
}

deny {
    input.action_type == "delete_resource"
}

deny {
    input.action_type == "modify_prod_firewall"
}

# ── Production gate ───────────────────────────────────────────
requires_approval {
    input.environment == "prod"
    _prod_gated_action
    not deny
}

_prod_gated_action {
    input.action_type == "block_public_s3_access"
}

_prod_gated_action {
    input.action_type == "restrict_iam_policy"
}

_prod_gated_action {
    input.action_type == "rotate_low_privilege_secret"
}

_prod_gated_action {
    input.action_type == "apply_security_context"
}

_prod_gated_action {
    input.action_type == "restrict_security_group"
}

# ── Auto-allow: fully automated actions ──────────────────────
allow {
    input.action_type == "add_security_label"
    input.confidence == "high"
    not deny
}

allow {
    input.action_type == "open_change_ticket"
    input.confidence == "high"
    not deny
}

# ── Auto-allow: non-prod S3 public access block ───────────────
allow {
    input.action_type == "block_public_s3_access"
    input.environment != "prod"
    input.confidence == "high"
    input.rollback_available == true
    not deny
}

# ── Auto-allow: low-privilege secret rotation ─────────────────
allow {
    input.action_type == "rotate_low_privilege_secret"
    input.secret_scope == "single_service"
    input.owner_notified == true
    input.rollback_available == true
    not deny
}

# ── Auto-allow: non-prod security context hardening ───────────
allow {
    input.action_type == "apply_security_context"
    input.environment != "prod"
    input.confidence == "high"
    input.rollback_available == true
    not deny
}

# ── Auto-allow: non-prod security group restriction ───────────
allow {
    input.action_type == "restrict_security_group"
    input.environment != "prod"
    input.confidence == "high"
    not deny
}

# ── Default: escalate anything not explicitly allowed or denied
requires_approval {
    not allow
    not deny
}
