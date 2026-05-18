"""
core/config.py — Recon Copilot v3 Configuration
.env dosyasından otomatik okur — her taramada key yazmana gerek yok.
"""

from dataclasses import dataclass, field
from typing import List, Optional
import os
import uuid
from pathlib import Path


def _load_env():
    """recon_v3 klasöründeki .env dosyasını yükle."""
    env_path = Path(__file__).parent.parent / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if val and key not in os.environ:
            os.environ[key] = val

_load_env()


def _env(key: str, default: str = None) -> Optional[str]:
    val = os.environ.get(key, default)
    return val if val else None


@dataclass
class ReconConfig:
    targets: List[str]         = field(default_factory=list)
    scope_patterns: List[str]  = field(default_factory=list)
    out_of_scope: List[str]    = field(default_factory=list)

    skip_subdomains:  bool = False
    skip_urls:        bool = False
    skip_js:          bool = False
    skip_ai:          bool = False
    skip_probing:     bool = False
    skip_js_secrets:  bool = False
    skip_permutation: bool = False
    demo_mode:        bool = False

    output_dir: str = "./recon_sessions"
    top_n: int      = int(_env("TOP_N", "25"))
    session_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])

    # AI
    api_key:  Optional[str] = field(default_factory=lambda: _env("ANTHROPIC_API_KEY"))
    ai_model: str = "claude-opus-4-5"

    # HTTP
    timeout:        int   = int(_env("TIMEOUT", "12"))
    max_concurrent: int   = int(_env("MAX_CONCURRENT", "30"))
    user_agent:     str   = "Mozilla/5.0 (compatible; ReconCopilot/3.0)"
    verify_ssl:     bool  = False

    # Program context
    program_name: Optional[str] = None
    program_url:  Optional[str] = None

    # Bildirimler (.env'den otomatik okunur)
    telegram_token: Optional[str] = field(default_factory=lambda: _env("TELEGRAM_TOKEN"))
    telegram_chat:  Optional[str] = field(default_factory=lambda: _env("TELEGRAM_CHAT"))
    slack_webhook:  Optional[str] = field(default_factory=lambda: _env("SLACK_WEBHOOK"))
    mail_to:        Optional[str] = field(default_factory=lambda: _env("MAIL_TO"))
    mail_from:      Optional[str] = field(default_factory=lambda: _env("MAIL_FROM"))
    mail_password:  Optional[str] = field(default_factory=lambda: _env("MAIL_APP_PASSWORD"))

    # API Key'ler (.env'den otomatik okunur)
    virustotal_key:    Optional[str] = field(default_factory=lambda: _env("VIRUSTOTAL_KEY"))
    shodan_key:        Optional[str] = field(default_factory=lambda: _env("SHODAN_KEY"))
    securitytrails_key:Optional[str] = field(default_factory=lambda: _env("SECURITYTRAILS_KEY"))
    github_token:      Optional[str] = field(default_factory=lambda: _env("GITHUB_TOKEN"))
    chaos_key:         Optional[str] = field(default_factory=lambda: _env("CHAOS_KEY"))
    censys_id:         Optional[str] = field(default_factory=lambda: _env("CENSYS_ID"))
    censys_secret:     Optional[str] = field(default_factory=lambda: _env("CENSYS_SECRET"))
    urlscan_key:       Optional[str] = field(default_factory=lambda: _env("URLSCAN_KEY"))
    bevigil_key:       Optional[str] = field(default_factory=lambda: _env("BEVIGIL_KEY"))
    gemini_key:        Optional[str] = field(default_factory=lambda: _env("GEMINI_KEY"))

    verbose: bool = False

    def __post_init__(self):
        if not self.scope_patterns and self.targets:
            self.scope_patterns = [f"*.{t}" for t in self.targets] + self.targets

    @property
    def has_api_key(self) -> bool:
        return bool(self.api_key)

    @property
    def has_mail(self) -> bool:
        return bool(self.mail_to and self.mail_password)

    @property
    def has_telegram(self) -> bool:
        return bool(self.telegram_token and self.telegram_chat)

    @property
    def output_path(self):
        from pathlib import Path
        return Path(self.output_dir) / self.session_id

    def active_apis(self) -> List[str]:
        """Hangi API'ler aktif — terminal'de göster."""
        active = []
        if self.virustotal_key:    active.append("VirusTotal")
        if self.shodan_key:        active.append("Shodan")
        if self.github_token:      active.append("GitHub")
        if self.chaos_key:         active.append("Chaos")
        if self.censys_id:         active.append("Censys")
        if self.bevigil_key:       active.append("BeVigil")
        if self.securitytrails_key:active.append("SecurityTrails")
        if self.telegram_token:    active.append("Telegram")
        if self.slack_webhook:     active.append("Slack")
        if self.mail_to:           active.append("Mail")
        if self.api_key:           active.append("Claude AI")
        if getattr(self,'gemini_key',None): active.append("Gemini AI")
        return active
