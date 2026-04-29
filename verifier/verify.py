from __future__ import annotations
from models import ExecutionResult, VerificationResult

_CHECKS = {
    "block_public_s3_access":      "S3 block-public-access flag is enabled on bucket",
    "restrict_iam_policy":         "Removed permissions are absent from current policy version",
    "add_security_label":          "Label is present on resource with correct value",
    "rotate_low_privilege_secret": "Previous secret version is inactive in secrets manager",
    "apply_security_context":      "Pod spec has runAsNonRoot: true and readOnlyRootFilesystem: true",
    "restrict_security_group":     "No 0.0.0.0/0 ingress rules remain in security group",
    "open_change_ticket":          "Change ticket is created and assigned to resource owner",
}


class Verifier:
    """
    Simulates post-execution verification.

    In a real system each check would call the relevant API to confirm
    the expected state — not just trust that the execution succeeded.
    """

    def verify(self, result: ExecutionResult) -> VerificationResult:
        check = _CHECKS.get(result.action_type, "Verify remediation manually")

        if not result.success:
            return VerificationResult(
                verified=False,
                check=check,
                passed=False,
                rollback_required=True,
                details="Execution did not succeed — automatic rollback triggered",
            )

        return VerificationResult(
            verified=True,
            check=check,
            passed=True,
            rollback_required=False,
            details="Verification passed — expected state confirmed",
        )
