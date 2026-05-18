"""
modules/prioritizer.py — Recon Copilot v3
Delegates scoring to MLScorer for consistent, explainable results.
"""

import logging
from typing import List
from ml.scorer import MLScorer
from ml.knowledge_base import get_vulns_for_asset, VULN_PATTERNS
from core.config import ReconConfig
from core.models import ReconAsset, RiskLevel

logger = logging.getLogger(__name__)

BOUNTY_MAP = {
    RiskLevel.CRITICAL: "$1,000–$15,000+",
    RiskLevel.HIGH:     "$500–$5,000",
    RiskLevel.MEDIUM:   "$100–$500",
    RiskLevel.LOW:      "$50–$200",
    RiskLevel.INFO:     "N/A",
}

HIGH_VALUE_VULNS = {"RCE", "Account Takeover", "Auth Bypass", "Privilege Escalation",
                    "Data Breach", "Credential Exposure", "Source Code Disclosure"}
MED_VALUE_VULNS  = {"IDOR", "SQLi", "SSRF", "Path Traversal", "File Upload",
                    "Business Logic", "CORS Misconfiguration"}


class Prioritizer:
    def __init__(self, config: ReconConfig):
        self.config = config
        self.scorer = MLScorer()

    def run(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        logger.info(f"ML scoring {len(assets)} assets")
        scored = self.scorer.batch_score(assets)

        # Post-score enrichment
        for asset in scored:
            self._enrich_vulns_and_bounty(asset)

        if scored:
            top = scored[0]
            logger.info(f"Top: {top.value} → {top.score:.1f} ({top.risk_level.value})")

        return scored

    def _enrich_vulns_and_bounty(self, asset: ReconAsset):
        """Add vuln patterns and bounty estimates after ML scoring."""
        patterns = get_vulns_for_asset(
            url=asset.value,
            params=asset.parameters or [],
            tech=asset.tech_names or [],
            tags=asset.tags or [],
        )

        # Merge vuln names
        kb_vulns = [p.name for p in patterns]
        existing = asset.likely_vulns or []
        merged = list(dict.fromkeys(kb_vulns + existing))[:8]
        asset.likely_vulns = merged

        # Compute bounty estimate
        vuln_set = set(merged)
        if asset.risk_level == RiskLevel.CRITICAL:
            if vuln_set & HIGH_VALUE_VULNS:
                asset.bounty_potential = "$2,000–$25,000+"
            else:
                asset.bounty_potential = "$500–$5,000"
        elif asset.risk_level == RiskLevel.HIGH:
            if vuln_set & HIGH_VALUE_VULNS:
                asset.bounty_potential = "$1,000–$10,000"
            elif vuln_set & MED_VALUE_VULNS:
                asset.bounty_potential = "$300–$3,000"
            else:
                asset.bounty_potential = "$200–$1,000"
        else:
            asset.bounty_potential = BOUNTY_MAP.get(asset.risk_level, "N/A")
