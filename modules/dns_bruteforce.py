"""
modules/dns_bruteforce.py — Recon Copilot v3 DNS Brute Force
==============================================================
Pasif kaynaklar yetersizse — aktif kelime listesiyle subdomain keşfet.
Amass/Subfinder mantığı, Python'da.
"""

import asyncio
import socket
import logging
from typing import List, Set, Optional
from core.models import ReconAsset, AssetType

logger = logging.getLogger(__name__)

# ─── CURATED WORDLIST ─────────────────────────────────────────────────────────
# En yaygın 300 subdomain — gerçek bug bounty programlarından derlenmiş
SUBDOMAIN_WORDLIST = [
    # Kritik — hemen bul
    "api", "dev", "staging", "stage", "admin", "test", "beta", "alpha",
    "internal", "private", "vpn", "remote", "gateway", "proxy", "app",
    # API versiyonları
    "api2", "api3", "apiv2", "apiv3", "api-v2", "api-v3",
    "api-dev", "api-staging", "api-test", "api-prod", "api-internal",
    "dev-api", "test-api", "stage-api", "sandbox-api", "mobile-api",
    # Mobil
    "mobile", "m", "ios", "android", "mobileapi", "mob",
    # Auth
    "auth", "login", "sso", "oauth", "id", "identity", "accounts", "account",
    # Admin & yönetim
    "admin", "administrator", "manage", "management", "dashboard", "portal",
    "console", "panel", "cp", "control", "backoffice", "back", "cms",
    # Altyapı
    "cdn", "static", "assets", "media", "images", "img", "files", "upload",
    "download", "storage", "s3", "bucket", "data", "db", "database",
    # Mail
    "mail", "email", "smtp", "imap", "pop", "mx", "webmail", "exchange",
    # CI/CD & DevOps
    "jenkins", "ci", "cd", "build", "deploy", "gitlab", "git",
    "github", "bitbucket", "bamboo", "drone", "circleci", "travis",
    "docker", "k8s", "kubernetes", "registry", "harbor",
    # Monitoring
    "grafana", "prometheus", "monitor", "monitoring", "metrics",
    "kibana", "elastic", "elasticsearch", "logstash", "logs", "log",
    "status", "health", "uptime", "nagios", "zabbix", "datadog",
    "sentry", "newrelic", "apm",
    # Belgeler
    "docs", "doc", "documentation", "wiki", "help", "support", "kb",
    "faq", "blog", "www", "web", "site",
    # Network
    "ns1", "ns2", "ns3", "dns", "dns1", "dns2", "ftp", "sftp", "ssh",
    "bastion", "jump", "relay",
    # Bölge
    "us", "eu", "asia", "us-east", "us-west", "eu-west", "ap",
    "us1", "us2", "eu1", "eu2", "ap1",
    # Eski / yedek
    "old", "legacy", "v1", "v2", "new", "next", "preview",
    "backup", "bak", "archive", "temp", "tmp",
    # Sandbox / test
    "sandbox", "sb", "demo", "qa", "uat", "preprod", "pre-prod",
    "acceptance", "integration", "perf", "performance", "load",
    # Ödeme / finans
    "pay", "payment", "billing", "invoice", "checkout", "shop", "store",
    # İletişim
    "chat", "slack", "teams", "meet", "zoom", "video", "call",
    # Güvenlik
    "secure", "security", "waf", "firewall", "ids", "ssl", "tls", "cert",
    # GraphQL & modern
    "graphql", "gql", "ws", "websocket", "socket", "realtime", "stream",
    "webhook", "hooks", "events", "notify", "push",
    # Diğer yaygınlar
    "www2", "www3", "web2", "intranet", "extranet", "partner", "vendor",
    "client", "customer", "user", "member", "employee", "staff",
    "crm", "erp", "hr", "finance", "legal", "marketing", "sales",
    "analytics", "bi", "report", "reports", "redash",
    "jira", "confluence", "trello", "asana",
    "aws", "azure", "gcp", "cloud",
    "redis", "memcached", "rabbitmq", "kafka", "queue",
    "postgres", "mysql", "mongo", "mongodb", "cassandra", "couchdb",
    "oracle", "mssql", "mariadb",
    "nginx", "apache", "tomcat", "iis",
    "node", "flask", "django", "rails", "spring", "laravel",
]


class DNSBruteForcer:
    """
    Aktif DNS brute force — kelime listesiyle subdomain keşfet.
    """

    def __init__(self, config, max_concurrent: int = 80):
        self.config = config
        self._sem   = asyncio.Semaphore(max_concurrent)

    async def run(self, domain: str, existing: Set[str] = None) -> List[ReconAsset]:
        """
        Brute force çalıştır.
        existing: zaten bulunan subdomain'ler (tekrar deneme)
        """
        existing_lower = {s.lower() for s in (existing or set())}

        # Kandidat oluştur
        candidates = []
        for word in SUBDOMAIN_WORDLIST:
            candidate = f"{word}.{domain}"
            if candidate.lower() not in existing_lower:
                candidates.append(candidate)

        if not candidates:
            return []

        logger.info(f"DNS brute force: {len(candidates)} aday — {domain}")

        # Resolve
        tasks = [self._resolve(c, domain) for c in candidates]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        assets = [r for r in results if isinstance(r, ReconAsset)]

        logger.info(f"DNS brute force: {len(assets)} yeni subdomain bulundu")
        return assets

    async def _resolve(self, subdomain: str, domain: str) -> Optional[ReconAsset]:
        async with self._sem:
            try:
                loop = asyncio.get_event_loop()
                infos = await asyncio.wait_for(
                    loop.run_in_executor(
                        None,
                        lambda: socket.getaddrinfo(subdomain, None, socket.AF_INET)
                    ),
                    timeout=3.0,
                )
                if infos:
                    ip = infos[0][4][0]
                    return ReconAsset(
                        asset_type=AssetType.SUBDOMAIN,
                        value=f"https://{subdomain}",
                        domain=domain,
                        source="dns_bruteforce",
                        tags=[f"ip:{ip}", "bruteforce-found"],
                    )
            except (socket.gaierror, OSError, asyncio.TimeoutError):
                pass
            return None

    def format_terminal(self, assets: List[ReconAsset], colors) -> str:
        C = colors
        if not assets:
            return f"  {C.GRN}✓{C.RST} DNS brute force tamamlandı — yeni subdomain bulunamadı\n"
        lines = [f"  {C.GRN}{C.BOLD}✓ {len(assets)} yeni subdomain bulundu!{C.RST}\n"]
        for a in assets[:15]:
            ip = next((t.split(':')[1] for t in a.tags if t.startswith('ip:')), '?')
            lines.append(f"  {C.CYN}{a.value:<50}{C.RST} → {C.DIM}{ip}{C.RST}")
        if len(assets) > 15:
            lines.append(f"  {C.DIM}... ve {len(assets)-15} tane daha{C.RST}")
        return '\n'.join(lines)
