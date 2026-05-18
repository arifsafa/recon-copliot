"""
core/models.py — Recon Copilot v2 Data Models
Richer models designed for real bug bounty workflows.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from enum import Enum
from datetime import datetime


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

    @property
    def emoji(self) -> str:
        return {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}[self.value]

    @property
    def color_code(self) -> str:
        return {"CRITICAL": "#ff4444", "HIGH": "#ff8800", "MEDIUM": "#ffcc00",
                "LOW": "#44aaff", "INFO": "#888888"}[self.value]


class AssetType(str, Enum):
    SUBDOMAIN  = "subdomain"
    URL        = "url"
    ENDPOINT   = "endpoint"
    JS_FILE    = "js_file"
    API_ROUTE  = "api_route"
    PARAMETER  = "parameter"


class VulnCategory(str, Enum):
    """Real bug bounty vuln categories mapped to endpoints."""
    IDOR         = "IDOR"
    AUTH_BYPASS  = "Auth Bypass"
    XSS          = "XSS"
    SQLI         = "SQLi"
    SSRF         = "SSRF"
    RCE          = "RCE"
    LFI          = "LFI"
    UPLOAD       = "File Upload"
    INFO_DISC    = "Info Disclosure"
    MISCONFIG    = "Misconfiguration"
    CSRF         = "CSRF"
    REDIRECT     = "Open Redirect"
    TAKEOVER     = "Subdomain Takeover"


@dataclass
class TechFingerprint:
    """Technology detection result with CVE awareness."""
    name: str
    version: Optional[str] = None
    cves: List[str] = field(default_factory=list)
    eol: bool = False  # End of Life
    risk_note: str = ""


@dataclass
class ReconAsset:
    """
    A discovered asset with full context for bug bounty work.
    This is the atomic unit of the entire pipeline.
    """
    # Identity
    asset_type: AssetType
    value: str
    domain: str
    source: str = "unknown"
    discovered_at: str = field(default_factory=lambda: datetime.now().isoformat())

    # HTTP info
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    response_size: Optional[int] = None
    response_time_ms: Optional[int] = None
    redirect_chain: List[str] = field(default_factory=list)
    server_header: Optional[str] = None
    security_headers: Dict[str, bool] = field(default_factory=dict)  # csp, hsts, etc.

    # Tech stack
    tech_stack: List[TechFingerprint] = field(default_factory=list)
    raw_tech_names: List[str] = field(default_factory=list)  # Simple names for display

    # Endpoint data
    parameters: List[str] = field(default_factory=list)
    parameter_types: Dict[str, str] = field(default_factory=dict)  # param → likely_type
    http_methods: List[str] = field(default_factory=list)
    js_endpoints: List[str] = field(default_factory=list)
    forms: List[Dict] = field(default_factory=list)

    # Scoring
    score: float = 0.0
    risk_level: RiskLevel = RiskLevel.INFO
    score_breakdown: Dict[str, float] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    likely_vulns: List[str] = field(default_factory=list)  # e.g. ["IDOR", "SQLi"]

    # Flags
    is_login_page: bool = False
    has_forms: bool = False
    has_file_upload: bool = False
    requires_auth: bool = False
    is_api: bool = False
    cors_misconfigured: bool = False
    missing_security_headers: List[str] = field(default_factory=list)

    # AI output
    ai_summary: Optional[str] = None
    ai_suggestions: List[str] = field(default_factory=list)
    ai_payloads: List[str] = field(default_factory=list)

    # Workflow
    tested: bool = False
    notes: str = ""
    bounty_potential: str = ""  # "$500-$2000 (IDOR on user objects)"

    def __hash__(self):
        return hash(self.value.lower().rstrip("/"))

    def __eq__(self, other):
        if not isinstance(other, ReconAsset):
            return False
        return self.value.lower().rstrip("/") == other.value.lower().rstrip("/")

    @property
    def display_url(self) -> str:
        """Truncated URL for display."""
        if len(self.value) > 80:
            return self.value[:77] + "..."
        return self.value

    @property
    def tech_names(self) -> List[str]:
        return self.raw_tech_names or [t.name for t in self.tech_stack]


@dataclass
class ScanSession:
    """A complete recon session with full metadata."""
    session_id: str
    targets: List[str]
    started_at: str = field(default_factory=lambda: datetime.now().isoformat())
    finished_at: Optional[str] = None
    scope_patterns: List[str] = field(default_factory=list)
    demo_mode: bool = False

    # Results
    assets: List[ReconAsset] = field(default_factory=list)
    prioritized: List[ReconAsset] = field(default_factory=list)

    # Stats
    total_subdomains: int = 0
    total_urls: int = 0
    total_js_files: int = 0
    total_endpoints: int = 0
    risk_counts: Dict[str, int] = field(default_factory=dict)
    avg_score: float = 0.0
    max_score: float = 0.0

    # AI
    ai_summary: Optional[str] = None
    ai_attack_surface: Optional[str] = None
    ai_recommendations: List[str] = field(default_factory=list)
    ai_quick_wins: List[str] = field(default_factory=list)

    # Program context
    program_name: Optional[str] = None
    program_url: Optional[str] = None
    max_severity: Optional[str] = None

    @property
    def duration_seconds(self) -> Optional[float]:
        if self.finished_at:
            start = datetime.fromisoformat(self.started_at)
            end = datetime.fromisoformat(self.finished_at)
            return (end - start).total_seconds()
        return None

    @property
    def critical_assets(self) -> List[ReconAsset]:
        return [a for a in self.prioritized if a.risk_level == RiskLevel.CRITICAL]

    @property
    def high_assets(self) -> List[ReconAsset]:
        return [a for a in self.prioritized if a.risk_level == RiskLevel.HIGH]

    def compute_stats(self):
        """Recompute stats from current assets list."""
        from core.models import AssetType
        self.total_subdomains = sum(1 for a in self.assets if a.asset_type == AssetType.SUBDOMAIN)
        self.total_urls = sum(1 for a in self.assets if a.asset_type in (AssetType.URL, AssetType.API_ROUTE))
        self.total_js_files = sum(1 for a in self.assets if a.asset_type == AssetType.JS_FILE)
        self.total_endpoints = sum(1 for a in self.assets if a.asset_type == AssetType.ENDPOINT)
        self.risk_counts = {r.value: 0 for r in RiskLevel}
        for a in self.prioritized:
            self.risk_counts[a.risk_level.value] += 1
        if self.prioritized:
            self.avg_score = round(sum(a.score for a in self.prioritized) / len(self.prioritized), 1)
            self.max_score = round(max(a.score for a in self.prioritized), 1)
        self.finished_at = datetime.now().isoformat()
