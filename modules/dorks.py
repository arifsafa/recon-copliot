"""
modules/dorks.py — Recon Copilot v3 Google Dork Engine
=======================================================
Ücretsiz kaynak. API key gerektirmez.
Google, Bing, DuckDuckGo ve GitHub'da otomatik dork araması yapar.

Gerçek bug bounty'de kullanılan dork kategorileri:
- Exposed files (.env, .git, config)
- Login/admin panels
- Error messages (SQL, stack trace)
- GitHub code leaks
- Cloud storage misconfigs
"""

import asyncio
import aiohttp
import logging
import re
import urllib.parse
from typing import List, Dict, Set
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class DorkResult:
    """Tek bir dork aramasının sonucu."""
    dork: str
    query: str
    source: str          # google / bing / github / shodan
    url: str
    title: str = ""
    snippet: str = ""
    category: str = ""   # exposure / login / error / leak / cloud
    risk: str = "medium"
    explanation: str = ""


# ─── DORK KATEGORİLERİ ────────────────────────────────────────────────────────
# Her kategori: (dork_template, açıklama, risk_seviyesi, kategori)

DORK_TEMPLATES = {

    # ══ DOSYA AÇIKLIKLARI ══════════════════════════════════════════════════════
    "exposed_env": (
        'site:{domain} ext:env "DB_PASSWORD"',
        ".env dosyası açık — DB şifreleri, API key'ler içeriyor",
        "critical", "exposure"
    ),
    "exposed_git": (
        'site:{domain} inurl:".git" intitle:"Index of"',
        "Git repo açık — kaynak kod indirilebilir",
        "critical", "exposure"
    ),
    "exposed_config": (
        'site:{domain} ext:xml | ext:conf | ext:cnf | ext:reg | ext:inf | ext:rdp | ext:cfg | ext:txt | ext:ora | ext:ini "password"',
        "Config dosyaları açık — şifre içerebilir",
        "high", "exposure"
    ),
    "exposed_backup": (
        'site:{domain} ext:bak | ext:backup | ext:old | ext:sql | ext:dump',
        "Backup ve dump dosyaları — veritabanı/kaynak kod",
        "critical", "exposure"
    ),
    "exposed_log": (
        'site:{domain} ext:log "error" | "exception" | "stack trace"',
        "Log dosyaları açık — stack trace, internal path",
        "medium", "exposure"
    ),
    "exposed_swagger": (
        'site:{domain} inurl:"swagger" | inurl:"api-docs" | inurl:"openapi"',
        "Swagger/OpenAPI spec açık — tüm API endpoint'leri",
        "medium", "exposure"
    ),
    "exposed_phpinfo": (
        'site:{domain} ext:php intitle:"phpinfo()"',
        "phpinfo sayfası — PHP konfigürasyonu, yollar açık",
        "high", "exposure"
    ),
    "exposed_wp_config": (
        'site:{domain} inurl:"wp-config.php" | inurl:"wp-config.php.bak"',
        "WordPress config açık — DB şifresi",
        "critical", "exposure"
    ),
    "exposed_htaccess": (
        'site:{domain} intitle:"Index of" ".htaccess"',
        ".htaccess dosyası erişilebilir",
        "medium", "exposure"
    ),
    "exposed_ds_store": (
        'site:{domain} intitle:"Index of" ".DS_Store"',
        "macOS .DS_Store — klasör yapısı açığa çıkıyor",
        "low", "exposure"
    ),

    # ══ ADMIN / GİRİŞ PANELLERİ ════════════════════════════════════════════════
    "admin_panel": (
        'site:{domain} inurl:admin | inurl:administrator | inurl:login | inurl:wp-admin',
        "Admin paneli bulundu — brute force, SQLi, auth bypass testi",
        "high", "login"
    ),
    "login_panel": (
        'site:{domain} intitle:"Login" | intitle:"Sign In" | intitle:"Admin"',
        "Giriş sayfası — credential stuffing, default pass dene",
        "medium", "login"
    ),
    "cpanel": (
        'site:{domain} inurl:cpanel | inurl:whm | inurl:plesk | inurl:directadmin',
        "Hosting control panel — brute force hedefi",
        "high", "login"
    ),
    "jenkins": (
        'site:{domain} intitle:"Dashboard [Jenkins]" | inurl:"jenkins"',
        "Jenkins CI/CD paneli — RCE riski çok yüksek",
        "critical", "login"
    ),
    "grafana": (
        'site:{domain} intitle:"Grafana" | inurl:":3000"',
        "Grafana dashboard — default admin:admin şifresi dene",
        "high", "login"
    ),
    "kibana": (
        'site:{domain} intitle:"Kibana" | inurl:":5601"',
        "Kibana/Elasticsearch — genellikle auth yok",
        "critical", "login"
    ),

    # ══ HATA MESAJLARI (bilgi sızdırma) ════════════════════════════════════════
    "sql_error": (
        'site:{domain} "sql syntax" | "mysql_fetch" | "ORA-01756" | "SQLite3::query" | "pg_query"',
        "SQL hata mesajı — SQLi zafiyeti mevcut olabilir",
        "high", "error"
    ),
    "php_error": (
        'site:{domain} "Warning: " "php" | "Fatal error:" | "Parse error:"',
        "PHP hata mesajı — path, versiyon bilgisi",
        "medium", "error"
    ),
    "stack_trace": (
        'site:{domain} "at sun.reflect" | "at com.sun" | "NullPointerException" | "Traceback (most recent"',
        "Stack trace — teknoloji ve path bilgisi",
        "medium", "error"
    ),
    "debug_page": (
        'site:{domain} intitle:"Debug" | inurl:"debug" | "DEBUG = True"',
        "Debug modu açık — tam konfigürasyon görünebilir",
        "high", "error"
    ),

    # ══ CLOUD DEPOLAMA AÇIKLIKLARI ══════════════════════════════════════════════
    "s3_bucket": (
        '"{domain}" site:s3.amazonaws.com | site:storage.googleapis.com | site:blob.core.windows.net',
        "Cloud storage bucket — public erişim mümkün olabilir",
        "high", "cloud"
    ),
    "s3_bucket_name": (
        'site:s3.amazonaws.com "{domain}"',
        "S3 bucket adı — erişim testi yap",
        "high", "cloud"
    ),
    "firebase": (
        'site:{domain} | "{domain}" site:firebaseio.com',
        "Firebase DB — public read/write olabilir",
        "high", "cloud"
    ),

    # ══ KAYNAK KOD AÇIKLIKLARI ══════════════════════════════════════════════════
    "exposed_credentials_inurl": (
        'site:{domain} inurl:ftp | inurl:sftp "ftp://" password',
        "FTP kimlik bilgileri URL'de",
        "critical", "leak"
    ),
    "api_key_in_url": (
        'site:{domain} inurl:"api_key" | inurl:"apikey" | inurl:"api_token" | inurl:"access_token"',
        "API key URL'de görünüyor",
        "critical", "leak"
    ),
    "exposed_directory": (
        'site:{domain} intitle:"Index of /" | intitle:"Directory Listing"',
        "Dizin listeleme açık — dosyalara direkt erişim",
        "high", "exposure"
    ),
    "google_analytics": (
        '"UA-" | "G-" "{domain}" site:pastebin.com | site:paste.ee | site:ghostbin.com',
        "Pastebin'de domain bilgisi — credential leak olabilir",
        "medium", "leak"
    ),
}

# ─── GITHUB DORK ŞABLONLARI ───────────────────────────────────────────────────
GITHUB_DORKS = [
    # Credential leaks
    ('"{domain}" password',           "Şifre içeren GitHub kod",     "critical", "leak"),
    ('"{domain}" api_key',            "API key leak",                 "critical", "leak"),
    ('"{domain}" secret_key',         "Secret key leak",              "critical", "leak"),
    ('"{domain}" aws_access_key',     "AWS credential leak",          "critical", "leak"),
    ('"{domain}" "smtp_password"',    "Email şifresi leak",           "high",     "leak"),
    ('"{domain}" private_key',        "Private key leak",             "critical", "leak"),
    ('"{domain}" "DB_PASSWORD"',      "DB şifresi GitHub'da",         "critical", "leak"),
    ('"{domain}" "api.key"',          "API key leak",                 "critical", "leak"),
    # Config files
    ('"{domain}" filename:.env',      ".env dosyası commit edilmiş",  "critical", "exposure"),
    ('"{domain}" filename:config.yml',"Config dosyası commit",        "high",     "exposure"),
    ('"{domain}" filename:.htpasswd', ".htpasswd leak",               "critical", "exposure"),
    # Internal info
    ('"{domain}" "internal"',         "Internal endpoint bilgisi",    "medium",   "exposure"),
    ('"{domain}" "staging"',          "Staging ortamı bilgisi",       "medium",   "exposure"),
    ('"{domain}" "TODO" password',    "TODO yorum içinde şifre",      "high",     "leak"),
]

# ─── SHODAN DORKS ─────────────────────────────────────────────────────────────
SHODAN_DORKS = [
    ('hostname:"{domain}" port:22',    "SSH açık",          "medium", "cloud"),
    ('hostname:"{domain}" port:3306',  "MySQL açık internete", "critical", "cloud"),
    ('hostname:"{domain}" port:6379',  "Redis açık (auth yok genelde)", "critical", "cloud"),
    ('hostname:"{domain}" port:27017', "MongoDB açık",      "critical", "cloud"),
    ('hostname:"{domain}" port:9200',  "Elasticsearch açık","critical", "cloud"),
    ('hostname:"{domain}" port:5432',  "PostgreSQL açık",   "high",     "cloud"),
    ('hostname:"{domain}" port:8080',  "HTTP alt port açık","medium",   "cloud"),
    ('hostname:"{domain}" port:2375',  "Docker API açık",   "critical", "cloud"),
    ('hostname:"{domain}" port:4243',  "Docker API açık",   "critical", "cloud"),
]


class DorkEngine:
    """
    Google Dorks, GitHub Code Search ve Shodan sorguları üretir ve çalıştırır.
    Ücretsiz API'lerle çalışır.
    """

    def __init__(self, config):
        self.config = config
        self.results: List[DorkResult] = []

    async def run(self, domain: str) -> List[DorkResult]:
        """Tüm dork kategorilerini çalıştır."""
        logger.info(f"Dork engine başlatılıyor: {domain}")
        results = []

        tasks = [
            self._run_github_search(domain),
            self._run_wayback_dorks(domain),
        ]

        gathered = await asyncio.gather(*tasks, return_exceptions=True)
        # _generate_dork_urls sync fonksiyon - ayrı çağır
        gathered = list(gathered) + [self._generate_dork_urls(domain)]
        for r in gathered:
            if isinstance(r, list):
                results.extend(r)
            elif isinstance(r, Exception):
                logger.debug(f"Dork task error: {r}")

        # Deduplicate
        seen = set()
        unique = []
        for r in results:
            key = r.url.lower()
            if key not in seen:
                seen.add(key)
                unique.append(r)

        logger.info(f"Dork: {len(unique)} benzersiz sonuç")
        return unique

    async def _run_github_search(self, domain: str) -> List[DorkResult]:
        """GitHub Code Search API (ücretsiz, auth opsiyonel)."""
        results = []
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "ReconCopilot/3.0",
        }
        # GitHub token varsa ekle (rate limit artırır)
        gh_token = getattr(self.config, 'github_token', None)
        if gh_token:
            headers["Authorization"] = f"token {gh_token}"

        async with aiohttp.ClientSession(headers=headers) as session:
            for dork_tmpl, explanation, risk, category in GITHUB_DORKS[:8]:
                query = dork_tmpl.format(domain=domain)
                try:
                    url = f"https://api.github.com/search/code?q={urllib.parse.quote(query)}&per_page=5"
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as r:
                        if r.status == 200:
                            data = await r.json()
                            for item in data.get("items", []):
                                results.append(DorkResult(
                                    dork=query,
                                    query=query,
                                    source="github",
                                    url=item.get("html_url", ""),
                                    title=item.get("name", ""),
                                    snippet=item.get("path", ""),
                                    category=category,
                                    risk=risk,
                                    explanation=explanation,
                                ))
                        elif r.status == 403:
                            logger.debug("GitHub rate limit — yavaşlatılıyor")
                            await asyncio.sleep(2)
                        elif r.status == 422:
                            pass  # Query too complex
                except Exception as e:
                    logger.debug(f"GitHub dork error: {e}")
                await asyncio.sleep(0.5)  # Rate limit

        return results

    async def _run_wayback_dorks(self, domain: str) -> List[DorkResult]:
        """Wayback Machine'den hassas dosya path'lerini çek."""
        results = []
        # Hassas uzantılar
        sensitive_exts = [
            "env", "config", "bak", "backup", "sql", "log",
            "xml", "yml", "yaml", "conf", "ini", "key", "pem"
        ]

        try:
            filters = "|".join(f"original:.{e}" for e in sensitive_exts)
            cdx_url = (
                f"https://web.archive.org/cdx/search/cdx"
                f"?url=*.{domain}/*&output=json&fl=original,statuscode"
                f"&collapse=urlkey&limit=200"
                f"&filter=statuscode:200"
                f"&matchType=domain"
            )
            async with aiohttp.ClientSession() as session:
                async with session.get(cdx_url, timeout=aiohttp.ClientTimeout(total=20)) as r:
                    if r.status == 200:
                        rows = await r.json(content_type=None)
                        for row in rows[1:]:
                            if not row:
                                continue
                            url = row[0]
                            ext = url.split(".")[-1].lower().split("?")[0]
                            if ext in sensitive_exts:
                                category = "exposure"
                                risk = "critical" if ext in ("env", "sql", "key", "pem", "bak") else "high"
                                explanation = f"Wayback: .{ext} dosyası bulundu — erişilebilir olabilir"
                                results.append(DorkResult(
                                    dork=f"wayback:{ext}",
                                    query=f"Wayback sensitive file: .{ext}",
                                    source="wayback_dork",
                                    url=url,
                                    title=url.split("/")[-1],
                                    snippet=url,
                                    category=category,
                                    risk=risk,
                                    explanation=explanation,
                                ))
        except Exception as e:
            logger.debug(f"Wayback dork error: {e}")

        return results

    def _generate_dork_urls(self, domain: str) -> List[DorkResult]:
        """
        Gerçek arama yapmak yerine, dork URL'lerini üret.
        Kullanıcı bunlara tıklayarak Google/Bing'de arama yapabilir.
        """
        generated = []
        for dork_id, (template, explanation, risk, category) in DORK_TEMPLATES.items():
            query = template.format(domain=domain)
            # Google search URL
            google_url = f"https://www.google.com/search?q={urllib.parse.quote(query)}"
            # Bing search URL
            bing_url = f"https://www.bing.com/search?q={urllib.parse.quote(query)}"

            generated.append(DorkResult(
                dork=dork_id,
                query=query,
                source="google_dork",
                url=google_url,
                title=f"Google Dork: {dork_id}",
                snippet=explanation,
                category=category,
                risk=risk,
                explanation=explanation,
            ))

        return generated

    def generate_shodan_queries(self, domain: str) -> List[str]:
        """Shodan için arama query'leri üret (kullanıcı manuel açar)."""
        queries = []
        for tmpl, explanation, risk, category in SHODAN_DORKS:
            query = tmpl.format(domain=domain)
            queries.append(f"{query}  # {explanation} [{risk.upper()}]")
        return queries

    def format_report(self, domain: str, results: List[DorkResult]) -> str:
        """Dork sonuçlarını Markdown rapor olarak formatla."""
        lines = [
            f"# 🔍 Dork Raporu — {domain}",
            f"\n**Toplam:** {len(results)} sonuç\n",
            "---\n",
        ]

        # Kategorilere göre grupla
        categories = {
            "exposure": ("💥 Dosya ve Dizin Açıklıkları", []),
            "login":    ("🔑 Admin/Login Panelleri", []),
            "error":    ("⚠️  Hata Mesajları", []),
            "cloud":    ("☁️  Cloud Açıklıkları", []),
            "leak":     ("🚨 Kaynak Kod / Credential Leak", []),
        }

        for r in results:
            cat = categories.get(r.category)
            if cat:
                cat[1].append(r)

        for cat_id, (cat_title, cat_results) in categories.items():
            if not cat_results:
                continue
            lines.append(f"## {cat_title}\n")

            for r in cat_results:
                risk_emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}.get(r.risk, "⚪")
                lines.append(f"### {risk_emoji} {r.title or r.query}")
                lines.append(f"- **Kaynak:** {r.source}")
                lines.append(f"- **Risk:** {r.risk.upper()}")
                lines.append(f"- **Açıklama:** {r.explanation}")
                lines.append(f"- **URL:** [{r.url[:80]}]({r.url})")
                if r.snippet and r.snippet != r.url:
                    lines.append(f"- **Detay:** `{r.snippet[:100]}`")
                lines.append("")

        # Shodan bölümü
        lines.append("## 🌐 Shodan Aramaları\n")
        lines.append("Bu sorguları https://shodan.io/search adresinde çalıştır:\n")
        for tmpl, explanation, risk, _ in SHODAN_DORKS:
            query = tmpl.format(domain=domain)
            risk_emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡"}.get(risk, "⚪")
            lines.append(f"- {risk_emoji} `{query}` — {explanation}")
        lines.append("")

        return "\n".join(lines)
