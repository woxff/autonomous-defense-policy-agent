from __future__ import annotations
from models import Finding, Asset, RiskScore

_SEVERITY      = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5}
_CLASSIFICATION = {"restricted": 10.0, "confidential": 7.5, "internal": 5.0, "public": 2.0}
_EXPLOITABILITY = {"high": 10.0, "medium": 5.0, "low": 2.0}
_BLAST_RADIUS  = {"high": 10.0, "medium": 5.0, "low": 2.0}
_CRITICALITY   = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5}

_WEIGHTS = {
    "severity":          0.25,
    "exposure":          0.20,
    "asset_criticality": 0.20,
    "data_sensitivity":  0.15,
    "exploitability":    0.10,
    "blast_radius":      0.10,
}


def _label(score: float) -> str:
    if score >= 8.0:
        return "critical"
    if score >= 6.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


class RiskScorer:
    def score(self, finding: Finding, asset: Asset) -> RiskScore:
        breakdown = {
            "severity":          _SEVERITY.get(finding.severity, 5.0),
            "exposure":          10.0 if finding.internet_exposed else 3.0,
            "asset_criticality": _CRITICALITY.get(asset.criticality, 5.0),
            "data_sensitivity":  _CLASSIFICATION.get(finding.data_classification, 5.0),
            "exploitability":    _EXPLOITABILITY.get(finding.exploitability, 5.0),
            "blast_radius":      _BLAST_RADIUS.get(finding.blast_radius, 5.0),
        }
        total = sum(breakdown[k] * _WEIGHTS[k] for k in breakdown)
        return RiskScore(
            finding_id=finding.id,
            total=round(total, 2),
            label=_label(total),
            breakdown=breakdown,
        )
