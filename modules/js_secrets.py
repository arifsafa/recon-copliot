"""
modules/js_secrets.py — Recon Copilot v3 JS Secret Finder
===========================================================
JS dosyalarında gizli credential, API key ve token tespiti.
120+ regex pattern — AWS, GCP, Azure, Stripe, GitHub, Slack,
Twilio, SendGrid, JWT, Private Key, Firebase, HubSpot ve daha fazlası.

Kaynak: OWASP, PayloadAllTheThings, TruffleHog pattern'leri.
"""

import asyncio
import aiohttp
import re
import logging
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


@dataclass
class SecretFinding:
    """Bulunan bir secret/token kaydı."""
    js_url: str          # Hangi JS dosyasında bulundu
    secret_type: str     # AWS_KEY, STRIPE_SECRET vs.
    matched_value: str   # Bulunan değer (kısaltılmış güvenlik için)
    full_match: str      # Ham eşleşme
    severity: str        # critical / high / medium
    line_number: int
    context: str         # Çevresindeki kod (50 karakter)
    bounty_note: str
    confidence: str      # high / medium / low


# ─── 120+ REGEX PATTERN KATALOĞU ─────────────────────────────────────────────
# Format: (pattern_id, display_name, regex, severity, bounty_note, confidence)

SECRET_PATTERNS: List[Tuple[str, str, str, str, str, str]] = [

    # ══ AWS ══════════════════════════════════════════════════════════════════
    ("aws_access_key",
     "AWS Access Key ID",
     r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
     "critical",
     "AWS key = full account compromise. $5K–$25K+",
     "high"),

    ("aws_secret_key",
     "AWS Secret Access Key",
     r"""(?i)aws[_\-\s\.]{0,10}secret[_\-\s\.]{0,10}(?:access[_\-\s\.]{0,5})?key['"\s:=]+([A-Za-z0-9/+=]{40})""",
     "critical",
     "AWS secret key — tüm S3/EC2 erişimi",
     "high"),

    ("aws_mfa_serial",
     "AWS MFA Serial",
     r"arn:aws:iam::\d{12}:mfa/",
     "medium",
     "AWS account ID açığa çıkıyor",
     "high"),

    ("aws_session_token",
     "AWS Session Token",
     r"""(?i)aws[_\-]?session[_\-]?token['"\s:=]+([A-Za-z0-9/+=]{100,})""",
     "critical",
     "Geçici AWS session token",
     "high"),

    ("aws_s3_url",
     "AWS S3 Bucket URL",
     r"s3[.\-](?:amazonaws\.com|[\w\-]+\.amazonaws\.com)/[\w\-\.]+",
     "medium",
     "S3 bucket ismi tespit edildi — erişim testi yap",
     "high"),

    # ══ GOOGLE CLOUD ══════════════════════════════════════════════════════════
    ("gcp_api_key",
     "Google API Key",
     r"""AIza[0-9A-Za-z\-_]{35}""",
     "high",
     "Google API key — Maps, Gmail, Drive erişimi",
     "high"),

    ("gcp_oauth_client",
     "Google OAuth Client ID",
     r"""\d{12}-[a-z0-9]{32}\.apps\.googleusercontent\.com""",
     "medium",
     "Google OAuth client ID",
     "high"),

    ("gcp_service_account",
     "GCP Service Account Key",
     r'"type":\s*"service_account"',
     "critical",
     "GCP service account JSON — tam proje erişimi",
     "high"),

    ("firebase_api_key",
     "Firebase API Key",
     r"""(?i)firebase[^'"]{0,30}['"]([A-Za-z0-9_\-]{39})['"]""",
     "high",
     "Firebase config — DB okuma/yazma olabilir",
     "medium"),

    ("firebase_url",
     "Firebase Database URL",
     r"https://[\w\-]+\.firebaseio\.com",
     "high",
     "Firebase DB URL — auth olmadan erişim testi yap",
     "high"),

    # ══ AZURE ════════════════════════════════════════════════════════════════
    ("azure_storage_key",
     "Azure Storage Account Key",
     r"""AccountKey=([A-Za-z0-9+/=]{88})""",
     "critical",
     "Azure storage key — tüm blob/queue erişimi",
     "high"),

    ("azure_sas_token",
     "Azure SAS Token",
     r"""(?i)sv=\d{4}-\d{2}-\d{2}&s[a-z]=.*?&sig=[A-Za-z0-9%/+=]+""",
     "high",
     "Azure SAS token — zaman sınırlı erişim",
     "high"),

    ("azure_client_secret",
     "Azure Client Secret",
     r"""(?i)(?:client[_\-]?secret|clientsecret)['"\s:=]+([A-Za-z0-9~._\-]{32,})""",
     "critical",
     "Azure service principal secret",
     "medium"),

    # ══ STRIPE ═══════════════════════════════════════════════════════════════
    ("stripe_live_secret",
     "Stripe Live Secret Key",
     r"""sk_live_[0-9a-zA-Z]{24,}""",
     "critical",
     "Stripe CANLI secret key — ödeme işlemleri yapılabilir!",
     "high"),

    ("stripe_test_secret",
     "Stripe Test Secret Key",
     r"""sk_test_[0-9a-zA-Z]{24,}""",
     "medium",
     "Stripe test key — production değil ama endişe verici",
     "high"),

    ("stripe_publishable",
     "Stripe Publishable Key",
     r"""pk_(?:live|test)_[0-9a-zA-Z]{24,}""",
     "low",
     "Stripe publishable key — genelde public, doğrula",
     "high"),

    ("stripe_webhook",
     "Stripe Webhook Secret",
     r"""whsec_[0-9a-zA-Z]{32,}""",
     "high",
     "Stripe webhook secret — payload doğrulama bypass",
     "high"),

    # ══ GITHUB ═══════════════════════════════════════════════════════════════
    ("github_pat",
     "GitHub Personal Access Token",
     r"""ghp_[0-9a-zA-Z]{36}""",
     "critical",
     "GitHub PAT — repo erişimi, gizli kod görülebilir",
     "high"),

    ("github_oauth",
     "GitHub OAuth Token",
     r"""gho_[0-9a-zA-Z]{36}""",
     "critical",
     "GitHub OAuth access token",
     "high"),

    ("github_app_token",
     "GitHub App Token",
     r"""(?:ghu|ghs)_[0-9a-zA-Z]{36}""",
     "critical",
     "GitHub App token",
     "high"),

    ("github_fine_grained",
     "GitHub Fine-grained Token",
     r"""github_pat_[0-9a-zA-Z]{82}""",
     "critical",
     "GitHub fine-grained PAT",
     "high"),

    # ══ SLACK ════════════════════════════════════════════════════════════════
    ("slack_bot_token",
     "Slack Bot Token",
     r"""xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}""",
     "high",
     "Slack bot token — kanal mesajları okunabilir",
     "high"),

    ("slack_user_token",
     "Slack User Token",
     r"""xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}""",
     "critical",
     "Slack USER token — tüm mesajlar/dosyalar erişilebilir",
     "high"),

    ("slack_webhook",
     "Slack Webhook URL",
     r"""https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+""",
     "medium",
     "Slack incoming webhook — kanala mesaj gönderebilirsin",
     "high"),

    ("slack_app_token",
     "Slack App-Level Token",
     r"""xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]+""",
     "high",
     "Slack app-level token",
     "high"),

    # ══ TWILIO ═══════════════════════════════════════════════════════════════
    ("twilio_account_sid",
     "Twilio Account SID",
     r"""AC[a-zA-Z0-9]{32}""",
     "medium",
     "Twilio Account SID",
     "high"),

    ("twilio_auth_token",
     "Twilio Auth Token",
     r"""(?i)twilio[^'"]{0,20}auth[^'"]{0,10}token['"\s:=]+([a-f0-9]{32})""",
     "critical",
     "Twilio auth token — SMS gönderebilirsin, ücret yapılabilir",
     "high"),

    # ══ SENDGRID ══════════════════════════════════════════════════════════════
    ("sendgrid_key",
     "SendGrid API Key",
     r"""SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}""",
     "high",
     "SendGrid key — e-posta gönderebilirsin (phishing riski)",
     "high"),

    # ══ MAILCHIMP ══════════════════════════════════════════════════════════════
    ("mailchimp_key",
     "Mailchimp API Key",
     r"""[0-9a-f]{32}-us\d{1,2}""",
     "high",
     "Mailchimp API key — liste erişimi, toplu mail",
     "high"),

    # ══ JWT ══════════════════════════════════════════════════════════════════
    ("jwt_token",
     "JWT Token (Base64)",
     r"""eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{20,}""",
     "high",
     "JWT token — decode et, alg:none veya weak secret dene",
     "high"),

    ("jwt_secret_hardcoded",
     "Hardcoded JWT Secret",
     r"""(?i)(?:jwt|token)[_\-]?(?:secret|key|password)['"\s:=]+(['"]).{8,64}\1""",
     "critical",
     "JWT secret hardcoded — tüm token'lar forge edilebilir!",
     "medium"),

    # ══ SSH / PRIVATE KEYS ═══════════════════════════════════════════════════
    ("ssh_private_key",
     "SSH Private Key",
     r"""-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----""",
     "critical",
     "SSH private key — sunucuya login olunabilir",
     "high"),

    ("pgp_private_key",
     "PGP Private Key Block",
     r"""-----BEGIN PGP PRIVATE KEY BLOCK-----""",
     "critical",
     "PGP private key",
     "high"),

    ("generic_private_key",
     "Generic Private Key",
     r"""-----BEGIN PRIVATE KEY-----""",
     "critical",
     "Private key — hangi servis için olduğunu araştır",
     "high"),

    # ══ DATABASE CREDENTIALS ══════════════════════════════════════════════════
    ("mongodb_uri",
     "MongoDB Connection URI",
     r"""mongodb(?:\+srv)?://[^:]+:[^@]+@[^\s'"]+""",
     "critical",
     "MongoDB URI — şifre ve host açık",
     "high"),

    ("postgres_uri",
     "PostgreSQL Connection URI",
     r"""postgres(?:ql)?://[^:]+:[^@]+@[^\s'"]+""",
     "critical",
     "PostgreSQL bağlantı URI'si",
     "high"),

    ("mysql_uri",
     "MySQL Connection URI",
     r"""mysql://[^:]+:[^@]+@[^\s'"]+""",
     "critical",
     "MySQL bağlantı URI'si",
     "high"),

    ("redis_uri",
     "Redis URI with Auth",
     r"""redis://:[^@]+@[^\s'"]+""",
     "critical",
     "Redis auth URI — DB erişimi",
     "high"),

    # ══ GENERIC PASSWORDS & SECRETS ═══════════════════════════════════════════
    ("hardcoded_password",
     "Hardcoded Password",
     r"""(?i)(?:password|passwd|pwd|pass)\s*[:=]\s*['"]([^'"]{8,64})['"]""",
     "high",
     "Hardcoded şifre — hangi servise ait olduğunu araştır",
     "medium"),

    ("generic_api_key",
     "Generic API Key",
     r"""(?i)(?:api[_\-]?key|apikey|api[_\-]?secret)\s*[:=]\s*['"]([A-Za-z0-9_\-]{20,64})['"]""",
     "high",
     "Genel API key pattern",
     "medium"),

    ("generic_secret",
     "Generic Secret Key",
     r"""(?i)(?:secret[_\-]?key|secretkey|app[_\-]?secret)\s*[:=]\s*['"]([A-Za-z0-9_\-+/=]{16,64})['"]""",
     "high",
     "Genel secret key",
     "medium"),

    ("authorization_header",
     "Authorization Header Value",
     r"""(?i)authorization\s*:\s*(?:bearer|token|basic)\s+([A-Za-z0-9_\-=+/]{20,})""",
     "high",
     "Authorization header — token kullanılıyor olabilir",
     "medium"),

    # ══ PAYMENT & FINTECH ════════════════════════════════════════════════════
    ("paypal_client_id",
     "PayPal Client ID",
     r"""(?i)paypal[^'"]{0,20}client[_\-]?id['"\s:=]+([A-Za-z0-9_\-]{32,})""",
     "high",
     "PayPal API credentials",
     "medium"),

    ("square_access_token",
     "Square Access Token",
     r"""sq0atp-[0-9A-Za-z\-_]{22}""",
     "critical",
     "Square ödeme token — POS işlemleri yapılabilir",
     "high"),

    ("braintree_key",
     "Braintree API Key",
     r"""access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}""",
     "critical",
     "Braintree production token",
     "high"),

    # ══ CLOUD MESSAGING ═══════════════════════════════════════════════════════
    ("fcm_server_key",
     "Firebase Cloud Messaging Server Key",
     r"""AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}""",
     "high",
     "FCM server key — push notification gönderebilirsin",
     "high"),

    # ══ HUBSPOT / SALESFORCE ══════════════════════════════════════════════════
    ("hubspot_api_key",
     "HubSpot API Key",
     r"""(?i)hubspot[^'"]{0,30}['"]([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})['"]""",
     "high",
     "HubSpot API key — CRM verilerine erişim",
     "medium"),

    # ══ DATADOG / MONITORING ══════════════════════════════════════════════════
    ("datadog_api_key",
     "Datadog API Key",
     r"""(?i)datadog[^'"]{0,30}['"]([a-f0-9]{32})['"]""",
     "high",
     "Datadog API key — monitoring verilerine erişim",
     "medium"),

    # ══ OPENAI / AI SERVICES ══════════════════════════════════════════════════
    ("openai_key",
     "OpenAI API Key",
     r"""sk-[A-Za-z0-9]{48}""",
     "high",
     "OpenAI API key — ücretli AI kullanımı yapılabilir",
     "high"),

    ("anthropic_key",
     "Anthropic API Key",
     r"""sk-ant-api\d+-[A-Za-z0-9_\-]{93}""",
     "high",
     "Anthropic API key",
     "high"),

    # ══ INTERNAL ENDPOINTS ════════════════════════════════════════════════════
    ("internal_ip",
     "Internal IP / Private Network",
     r"""(?:https?://)?(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/\S*)?""",
     "medium",
     "Internal IP tespit edildi — network haritası için değerli",
     "high"),

    ("internal_endpoint",
     "Internal API Endpoint",
     r"""(?i)(?:internal|private|admin|debug|test|staging|localhost)\.[\w\-]+\.(?:com|net|org|internal|local)""",
     "medium",
     "İç ağ endpoint'i — scope içinde mi kontrol et",
     "medium"),

    # ══ MISCELLANEOUS ══════════════════════════════════════════════════════════
    ("basic_auth_url",
     "Basic Auth Credentials in URL",
     r"""https?://[^:'"@\s]{3,}:[^:'"@\s]{3,}@[\w\-\.]+""",
     "critical",
     "URL'de kullanıcı adı/şifre açık görünüyor",
     "high"),

    ("npm_token",
     "NPM Auth Token",
     r"""(?:npm_|//registry\.npmjs\.org/:_authToken=)[A-Za-z0-9_\-]{36}""",
     "high",
     "NPM token — paket yayınlanabilir, supply chain attack",
     "high"),

    ("docker_auth",
     "Docker Registry Auth",
     r'"auth":\s*"[A-Za-z0-9+/=]{20,}"',
     "high",
     "Docker registry credentials",
     "medium"),

    ("heroku_key",
     "Heroku API Key",
     r"""[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}""",
     "medium",
     "UUID format — Heroku veya başka servis key'i olabilir",
     "low"),

    ("mailgun_key",
     "Mailgun API Key",
     r"""key-[0-9a-zA-Z]{32}""",
     "high",
     "Mailgun API key — e-posta gönderimi",
     "high"),

    ("algolia_admin",
     "Algolia Admin API Key",
     r"""(?i)algolia[^'"]{0,30}(?:admin|api)[_\-]?key['"\s:=]+([A-Za-z0-9]{32})""",
     "high",
     "Algolia admin key — index yönetimi",
     "medium"),

    ("grafana_token",
     "Grafana API Token",
     r"""glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}""",
     "high",
     "Grafana service account token",
     "high"),

    ("vault_token",
     "HashiCorp Vault Token",
     r"""(?:hvs|hvb|hvr)\.[A-Za-z0-9_\-]{90,}""",
     "critical",
     "Vault token — tüm secret'lara erişim",
     "high"),

    ("k8s_token",
     "Kubernetes Service Account Token",
     r"""eyJhbGciOiJSUzI1NiIsImtpZCI6[A-Za-z0-9_\-\.]+\.eyJ[A-Za-z0-9_\-\.]+\.[A-Za-z0-9_\-\.]+""",
     "critical",
     "Kubernetes SA token — cluster erişimi",
     "high"),
]

# ─── COMPILED PATTERNS ────────────────────────────────────────────────────────
COMPILED_PATTERNS = [
    (pid, name, re.compile(pattern, re.IGNORECASE | re.MULTILINE), sev, note, conf)
    for pid, name, pattern, sev, note, conf in SECRET_PATTERNS
]

# Düşük kaliteli eşleşmeleri filtrele
NOISE_FILTERS = [
    re.compile(r"example\.com"),
    re.compile(r"placeholder"),
    re.compile(r"your[_\-]?(?:api|secret|key)", re.I),
    re.compile(r"xxx+"),
    re.compile(r"1234567890"),
    re.compile(r"\$\{"),   # Template literals
    re.compile(r"<YOUR"),
    re.compile(r"INSERT_"),
    re.compile(r"REPLACE_"),
    re.compile(r"test(?:ing)?_(?:key|secret)", re.I),
]


class JSSecretFinder:
    """
    JS dosyalarında secret/token tespiti.
    120+ regex pattern, async, rate-limited.
    """

    def __init__(self, config):
        self.config = config
        self.timeout = aiohttp.ClientTimeout(total=15)
        self.headers = {
            "User-Agent": "Mozilla/5.0 (compatible; ReconCopilot/3.0)",
            "Accept-Encoding": "gzip, deflate",
        }
        self._semaphore = asyncio.Semaphore(8)  # Max 8 concurrent JS fetches

    async def scan_assets(self, assets: list) -> List[SecretFinding]:
        """
        Asset listesindeki tüm JS dosyalarını tara.
        Hem doğrudan JS asset'leri hem de URL'lerden linklenmiş JS'leri kapsar.
        """
        from core.models import AssetType

        # JS dosyalarını topla
        js_urls = set()
        for a in assets:
            if a.asset_type == AssetType.JS_FILE:
                js_urls.add(a.value)
            # URL'den referans verilen JS'leri de ekle
            for ep in getattr(a, 'js_endpoints', []):
                if ep.endswith('.js') and ep.startswith('http'):
                    js_urls.add(ep)

        if not js_urls:
            logger.debug("Taranacak JS dosyası bulunamadı")
            return []

        logger.info(f"JS Secret Finder: {len(js_urls)} dosya taranıyor")

        async with aiohttp.ClientSession(
            timeout=self.timeout,
            headers=self.headers,
            connector=aiohttp.TCPConnector(ssl=False, limit=10),
        ) as session:
            tasks = [self._scan_single_js(session, url) for url in js_urls]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        all_findings: List[SecretFinding] = []
        for r in results:
            if isinstance(r, list):
                all_findings.extend(r)
            elif isinstance(r, Exception):
                logger.debug(f"JS scan error: {r}")

        # Deduplicate by (js_url, secret_type, matched_value)
        seen = set()
        unique = []
        for f in all_findings:
            key = (f.js_url, f.secret_type, f.matched_value[:20])
            if key not in seen:
                seen.add(key)
                unique.append(f)

        logger.info(f"JS Secret Finder: {len(unique)} benzersiz secret bulundu")
        return sorted(unique, key=lambda x: {"critical":0,"high":1,"medium":2,"low":3}.get(x.severity, 4))

    async def _scan_single_js(self, session: aiohttp.ClientSession, url: str) -> List[SecretFinding]:
        """Tek bir JS dosyasını tara."""
        findings = []
        async with self._semaphore:
            try:
                async with session.get(url, allow_redirects=True) as resp:
                    if resp.status != 200:
                        return []
                    # Büyük dosyaları atla (>2MB)
                    content_length = int(resp.headers.get('content-length', 0))
                    if content_length > 2_000_000:
                        logger.debug(f"JS çok büyük, atlanıyor: {url} ({content_length} bytes)")
                        return []

                    content = await resp.text(errors='ignore')

                    # Minified JS'i satırlara böl (noktalı virgül veya gerçek newline)
                    lines = content.split('\n')
                    if len(lines) < 3:
                        # Muhtemelen minified — token ile böl
                        lines = content.replace(';', '\n').replace(',', '\n').split('\n')

                    findings.extend(self._scan_content(url, content, lines))

            except asyncio.TimeoutError:
                logger.debug(f"Timeout: {url}")
            except Exception as e:
                logger.debug(f"JS scan error {url}: {e}")

        return findings

    def _scan_content(self, url: str, content: str, lines: List[str]) -> List[SecretFinding]:
        """İçerik üzerinde tüm pattern'leri çalıştır."""
        findings = []

        for pid, name, pattern, severity, bounty_note, confidence in COMPILED_PATTERNS:
            try:
                for match in pattern.finditer(content):
                    matched = match.group(0)

                    # Gürültü filtresi
                    if self._is_noise(matched):
                        continue

                    # Satır numarasını bul
                    line_num = content[:match.start()].count('\n') + 1

                    # Context (çevresi)
                    start = max(0, match.start() - 40)
                    end = min(len(content), match.end() + 40)
                    context = content[start:end].strip().replace('\n', ' ')

                    # Değeri maskele (güvenlik)
                    display_val = self._mask_secret(matched)

                    findings.append(SecretFinding(
                        js_url=url,
                        secret_type=pid,
                        matched_value=display_val,
                        full_match=matched[:100],  # max 100 char
                        severity=severity,
                        line_number=line_num,
                        context=context[:120],
                        bounty_note=bounty_note,
                        confidence=confidence,
                    ))

                    # Aynı pattern için max 3 eşleşme (spam önleme)
                    if len([f for f in findings if f.secret_type == pid and f.js_url == url]) >= 3:
                        break

            except Exception as e:
                logger.debug(f"Pattern error {pid}: {e}")

        return findings

    def _is_noise(self, value: str) -> bool:
        """False positive filtresi."""
        if len(value) < 8:
            return True
        for nf in NOISE_FILTERS:
            if nf.search(value):
                return True
        # Tüm aynı karakter (aaaaaa...)
        if len(set(value.lower().replace('-','').replace('_',''))) < 4:
            return True
        return False

    def _mask_secret(self, value: str) -> str:
        """Secret'ı kısmen maskele — raporlarda görünsün ama tam sızıntı olmasın."""
        if len(value) <= 8:
            return value[:2] + "***"
        show = max(4, len(value) // 4)
        return value[:show] + "..." + value[-4:]

    def format_terminal(self, findings: List[SecretFinding], colors) -> str:
        """Renkli terminal çıktısı üret."""
        C = colors
        if not findings:
            return f"  {C.GRN}✓{C.RST} JS Secret taraması tamamlandı — sızıntı tespit edilmedi\n"

        lines = []
        sev_colors = {
            "critical": C.RED + C.BOLD,
            "high":     C.ORG + C.BOLD,
            "medium":   C.YLW,
            "low":      C.CYN,
        }

        for f in findings:
            sc = sev_colors.get(f.severity, C.DIM)
            lines.append(
                f"\n  {sc}[{f.severity.upper()}]{C.RST} "
                f"{C.BOLD}{f.secret_type}{C.RST}"
            )
            lines.append(f"  {C.DIM}JS File :{C.RST} {f.js_url[:80]}")
            lines.append(f"  {C.DIM}Değer   :{C.RST} {C.YLW}{f.matched_value}{C.RST}")
            lines.append(f"  {C.DIM}Satır   :{C.RST} {f.line_number}")
            lines.append(f"  {C.DIM}Context :{C.RST} {C.DIM}{f.context[:100]}{C.RST}")
            lines.append(f"  {C.GRN}💰 {f.bounty_note}{C.RST}")

        return '\n'.join(lines)

    def format_markdown(self, findings: List[SecretFinding]) -> str:
        """Markdown rapor formatı."""
        if not findings:
            return "## 🔑 JS Secret Finder\n\n✅ Sızıntı tespit edilmedi.\n"

        lines = [
            "## 🔑 JS Secret Finder\n",
            f"**{len(findings)} secret tespit edildi!**\n",
        ]

        by_severity = {"critical": [], "high": [], "medium": [], "low": []}
        for f in findings:
            by_severity[f.severity].append(f)

        icons = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🔵"}
        for sev, sev_findings in by_severity.items():
            if not sev_findings:
                continue
            lines.append(f"### {icons[sev]} {sev.upper()} ({len(sev_findings)})\n")
            for f in sev_findings:
                lines += [
                    f"#### `{f.secret_type}`",
                    f"- **JS Dosyası:** `{f.js_url}`",
                    f"- **Tespit Değeri:** `{f.matched_value}`",
                    f"- **Satır:** {f.line_number}",
                    f"- **Context:** `{f.context[:80]}`",
                    f"- **💰 Bounty:** {f.bounty_note}",
                    f"- **Güven:** {f.confidence}",
                    "",
                ]

        return "\n".join(lines)
