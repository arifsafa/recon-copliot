"""
modules/free_apis.py — Recon Copilot v3 Ücretsiz API Entegrasyonları
======================================================================
Tümü ücretsiz. Çoğu API key gerektirmez.
Key gereken servisler işaretli — ücretsiz kayıt ile alınıyor.

Kaynaklar:
  ✅ HackerTarget API     — subdomain, port scan (ücretsiz)
  ✅ CertSpotter API      — certificate transparency (ücretsiz)
  ✅ RapidDNS             — subdomain (ücretsiz)
  ✅ URLScan.io API       — URL/screenshot/tech (ücretsiz, key opsiyonel)
  ✅ CommonCrawl          — geçmiş URL'ler (ücretsiz)
  ✅ DNSDumpster          — DNS kayıtları (ücretsiz)
  ✅ VirusTotal API       — subdomain/URL (ücretsiz 500 req/gün, key lazım)
  ✅ Shodan API           — port/servis (ücretsiz key, 1 req/sn)
  ✅ LeakIX               — açık servisler (ücretsiz key)
  ✅ SecurityTrails       — DNS geçmişi (ücretsiz 50 req/ay)
  ✅ WhoIs XML API        — domain bilgisi (ücretsiz 500 req/ay)
  ✅ GitHub Code Search   — credential leak (ücretsiz, key opsiyonel)
"""

import asyncio
import aiohttp
import logging
import json
import urllib.parse
from typing import List, Set, Optional, Dict
from core.models import ReconAsset, AssetType
from core.config import ReconConfig

logger = logging.getLogger(__name__)


class FreeAPICollector:
    """
    Tüm ücretsiz servisleri paralel çalıştıran ana collector.
    Her servis bağımsız — biri hata verirse diğerleri devam eder.
    """

    def __init__(self, config: ReconConfig):
        self.config = config
        self.timeout = aiohttp.ClientTimeout(total=15)
        self.headers = {
            "User-Agent": "ReconCopilot/3.0 (Security Research)",
            "Accept": "application/json",
        }

    async def run(self, domain: str) -> List[ReconAsset]:
        """Tüm ücretsiz API'leri paralel çalıştır."""
        logger.info(f"Ücretsiz API'ler başlatılıyor: {domain}")

        tasks = [
            self._hackertarget_subdomains(domain),
            self._certspotter_subdomains(domain),
            self._rapiddns_subdomains(domain),
            self._urlscan_search(domain),
            self._commoncrawl_urls(domain),
            self._hackertarget_ports(domain),
            self._dnsbufferover(domain),
            self._threatcrowd(domain),
        ]

        # Opsiyonel: API key varsa bunları da ekle
        if getattr(self.config, 'virustotal_key', None):
            tasks.append(self._virustotal_subdomains(domain))
        if getattr(self.config, 'shodan_key', None):
            tasks.append(self._shodan_search(domain))
        if getattr(self.config, 'securitytrails_key', None):
            tasks.append(self._securitytrails_subdomains(domain))
        if getattr(self.config, 'urlscan_key', None):
            tasks.append(self._urlscan_search(domain, use_key=True))

        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_assets: List[ReconAsset] = []
        seen: Set[str] = set()

        for r in results:
            if isinstance(r, list):
                for asset in r:
                    key = asset.value.lower().rstrip("/")
                    if key not in seen:
                        seen.add(key)
                        all_assets.append(asset)
            elif isinstance(r, Exception):
                logger.debug(f"API task error: {type(r).__name__}: {r}")

        logger.info(f"Ücretsiz API'ler: {len(all_assets)} benzersiz asset toplandı")
        return all_assets

    # ─── HackerTarget ──────────────────────────────────────────────────────────
    async def _hackertarget_subdomains(self, domain: str) -> List[ReconAsset]:
        """HackerTarget Subdomain Finder — ücretsiz, 100 req/gün."""
        assets = []
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=self.headers) as r:
                    if r.status == 200:
                        text = await r.text()
                        if "error" not in text.lower() and "API" not in text:
                            for line in text.strip().splitlines():
                                parts = line.split(",")
                                if parts:
                                    subdomain = parts[0].strip()
                                    ip = parts[1].strip() if len(parts) > 1 else None
                                    if subdomain.endswith(domain):
                                        asset = ReconAsset(
                                            asset_type=AssetType.SUBDOMAIN,
                                            value=f"https://{subdomain}",
                                            domain=domain,
                                            source="hackertarget",
                                        )
                                        if ip:
                                            asset.tags = [f"ip:{ip}"]
                                        assets.append(asset)
            logger.info(f"HackerTarget: {len(assets)} subdomain")
        except Exception as e:
            logger.debug(f"HackerTarget error: {e}")
        return assets

    async def _hackertarget_ports(self, domain: str) -> List[ReconAsset]:
        """HackerTarget Port Scanner — açık portları bul."""
        assets = []
        try:
            url = f"https://api.hackertarget.com/nmap/?q={domain}"
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as s:
                async with s.get(url, headers=self.headers) as r:
                    if r.status == 200:
                        text = await r.text()
                        # Parse nmap output
                        for line in text.splitlines():
                            if "/tcp" in line and "open" in line:
                                parts = line.split()
                                if len(parts) >= 3:
                                    port_proto = parts[0]
                                    port = port_proto.split("/")[0]
                                    service = parts[2] if len(parts) > 2 else "unknown"

                                    # Riskli portları asset olarak ekle
                                    risky_ports = {
                                        "22": "SSH", "21": "FTP", "23": "Telnet",
                                        "3306": "MySQL", "5432": "PostgreSQL",
                                        "6379": "Redis", "27017": "MongoDB",
                                        "9200": "Elasticsearch", "8080": "HTTP-Alt",
                                        "8443": "HTTPS-Alt", "2375": "Docker-API",
                                        "5000": "Dev-Server", "3000": "Dev-Server",
                                        "4000": "Dev-Server", "8000": "Dev-Server",
                                        "9090": "Prometheus", "3100": "Grafana",
                                    }
                                    if port in risky_ports:
                                        schema = "https" if port in ("443", "8443") else "http"
                                        asset = ReconAsset(
                                            asset_type=AssetType.URL,
                                            value=f"{schema}://{domain}:{port}",
                                            domain=domain,
                                            source="hackertarget_ports",
                                            tags=[f"port:{port}", f"service:{risky_ports[port]}"],
                                        )
                                        assets.append(asset)
        except Exception as e:
            logger.debug(f"HackerTarget ports error: {e}")
        return assets

    # ─── CertSpotter ───────────────────────────────────────────────────────────
    async def _certspotter_subdomains(self, domain: str) -> List[ReconAsset]:
        """CertSpotter CT log API — ücretsiz, 100 req/saat."""
        assets = []
        try:
            url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=self.headers) as r:
                    if r.status == 200:
                        data = await r.json()
                        seen = set()
                        for cert in data:
                            for dns_name in cert.get("dns_names", []):
                                name = dns_name.lstrip("*.")
                                if name.endswith(domain) and name not in seen:
                                    seen.add(name)
                                    assets.append(ReconAsset(
                                        asset_type=AssetType.SUBDOMAIN,
                                        value=f"https://{name}",
                                        domain=domain,
                                        source="certspotter",
                                    ))
            logger.info(f"CertSpotter: {len(assets)} subdomain")
        except Exception as e:
            logger.debug(f"CertSpotter error: {e}")
        return assets

    # ─── RapidDNS ──────────────────────────────────────────────────────────────
    async def _rapiddns_subdomains(self, domain: str) -> List[ReconAsset]:
        """RapidDNS — ücretsiz subdomain API."""
        assets = []
        try:
            url = f"https://rapiddns.io/subdomain/{domain}?full=1&down=1#result"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers={
                    "User-Agent": "Mozilla/5.0 (compatible; ReconCopilot/3.0)",
                    "Accept": "text/html",
                }) as r:
                    if r.status == 200:
                        text = await r.text()
                        import re
                        # Parse subdomain list from HTML
                        pattern = re.compile(r'<td>([a-zA-Z0-9._-]+\.' + re.escape(domain) + r')</td>')
                        found = set(pattern.findall(text))
                        for sub in found:
                            if sub != domain:
                                assets.append(ReconAsset(
                                    asset_type=AssetType.SUBDOMAIN,
                                    value=f"https://{sub}",
                                    domain=domain,
                                    source="rapiddns",
                                ))
            logger.info(f"RapidDNS: {len(assets)} subdomain")
        except Exception as e:
            logger.debug(f"RapidDNS error: {e}")
        return assets

    # ─── URLScan.io ────────────────────────────────────────────────────────────
    async def _urlscan_search(self, domain: str, use_key: bool = False) -> List[ReconAsset]:
        """
        URLScan.io — URL, tech stack, screenshot (ücretsiz).
        Ücretsiz: 100 submission/gün, 10000 search/gün.
        """
        assets = []
        try:
            headers = dict(self.headers)
            key = getattr(self.config, 'urlscan_key', None)
            if key and use_key:
                headers["API-Key"] = key

            url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=headers) as r:
                    if r.status == 200:
                        data = await r.json()
                        for result in data.get("results", []):
                            page = result.get("page", {})
                            page_url = page.get("url", "")
                            tech_list = []

                            # Tech bilgisi
                            meta = result.get("meta", {})
                            processors = meta.get("processors", {})
                            tech_data = processors.get("wappa", {}).get("data", [])
                            for t in tech_data:
                                tech_list.append(t.get("app", ""))

                            if page_url:
                                from urllib.parse import urlparse as _up
                                parsed = _up(page_url)
                                atype = (
                                    AssetType.SUBDOMAIN if parsed.path in ("", "/")
                                    else AssetType.URL
                                )
                                asset = ReconAsset(
                                    asset_type=atype,
                                    value=page_url.rstrip("/"),
                                    domain=domain,
                                    source="urlscan",
                                    status_code=page.get("status"),
                                    raw_tech_names=[t for t in tech_list if t],
                                )
                                assets.append(asset)
            logger.info(f"URLScan: {len(assets)} URL")
        except Exception as e:
            logger.debug(f"URLScan error: {e}")
        return assets

    # ─── CommonCrawl ───────────────────────────────────────────────────────────
    async def _commoncrawl_urls(self, domain: str) -> List[ReconAsset]:
        """CommonCrawl CDX API — milyarlarca URL arşivi, ücretsiz."""
        assets = []
        try:
            # Son CommonCrawl index'ini al
            index_url = "https://index.commoncrawl.org/collinfo.json"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(index_url) as r:
                    if r.status == 200:
                        indexes = await r.json()
                        # En yeni 3 index'i kullan
                        recent = [idx["cdx-api"] for idx in indexes[:3]]
                    else:
                        recent = ["https://index.commoncrawl.org/CC-MAIN-2024-10-index"]

            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as s:
                for cdx_api in recent[:2]:  # İlk 2 index yeterli
                    cdx_url = (
                        f"{cdx_api}?url=*.{domain}/*&output=json"
                        f"&fl=url,status&collapse=urlkey&limit=300"
                        f"&filter=status:200"
                    )
                    try:
                        async with s.get(cdx_url) as r:
                            if r.status == 200:
                                text = await r.text()
                                seen = set()
                                for line in text.strip().splitlines():
                                    try:
                                        item = json.loads(line)
                                        url = item.get("url", "")
                                        if url and url not in seen:
                                            seen.add(url)
                                            atype = AssetType.JS_FILE if url.endswith(".js") else AssetType.URL
                                            assets.append(ReconAsset(
                                                asset_type=atype,
                                                value=url,
                                                domain=domain,
                                                source="commoncrawl",
                                                status_code=int(item.get("status", 0)) or None,
                                            ))
                                    except json.JSONDecodeError:
                                        continue
                    except Exception:
                        continue

            logger.info(f"CommonCrawl: {len(assets)} URL")
        except Exception as e:
            logger.debug(f"CommonCrawl error: {e}")
        return assets

    # ─── DNS Bufferover ────────────────────────────────────────────────────────
    async def _dnsbufferover(self, domain: str) -> List[ReconAsset]:
        """DNSBufferover — ücretsiz passive DNS."""
        assets = []
        try:
            url = f"https://dns.bufferover.run/dns?q=.{domain}"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=self.headers) as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        seen = set()
                        for record in data.get("FDNS_A", []) or []:
                            parts = record.split(",")
                            if len(parts) >= 2:
                                subdomain = parts[1].strip().rstrip(".")
                                if subdomain.endswith(domain) and subdomain not in seen:
                                    seen.add(subdomain)
                                    assets.append(ReconAsset(
                                        asset_type=AssetType.SUBDOMAIN,
                                        value=f"https://{subdomain}",
                                        domain=domain,
                                        source="bufferover",
                                    ))
        except Exception as e:
            logger.debug(f"BufferOver error: {e}")
        return assets

    # ─── ThreatCrowd ───────────────────────────────────────────────────────────
    async def _threatcrowd(self, domain: str) -> List[ReconAsset]:
        """ThreatCrowd API — subdomain + email bilgisi."""
        assets = []
        try:
            url = f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={domain}"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=self.headers) as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        for sub in data.get("subdomains", []):
                            if sub.endswith(domain):
                                assets.append(ReconAsset(
                                    asset_type=AssetType.SUBDOMAIN,
                                    value=f"https://{sub}",
                                    domain=domain,
                                    source="threatcrowd",
                                ))
        except Exception as e:
            logger.debug(f"ThreatCrowd error: {e}")
        return assets

    # ─── VirusTotal (ücretsiz key gerekli) ────────────────────────────────────
    async def _virustotal_subdomains(self, domain: str) -> List[ReconAsset]:
        """
        VirusTotal API — ücretsiz key: https://virustotal.com (kayıt yap).
        500 req/gün ücretsiz.
        """
        assets = []
        key = getattr(self.config, 'virustotal_key', None)
        if not key:
            return assets
        try:
            url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40"
            headers = {**self.headers, "x-apikey": key}
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=headers) as r:
                    if r.status == 200:
                        data = await r.json()
                        for item in data.get("data", []):
                            sub = item.get("id", "")
                            if sub.endswith(domain):
                                attrs = item.get("attributes", {})
                                asset = ReconAsset(
                                    asset_type=AssetType.SUBDOMAIN,
                                    value=f"https://{sub}",
                                    domain=domain,
                                    source="virustotal",
                                )
                                # VirusTotal tech bilgisi
                                cats = attrs.get("categories", {})
                                if cats:
                                    asset.tags = list(cats.values())[:3]
                                assets.append(asset)
            logger.info(f"VirusTotal: {len(assets)} subdomain")
        except Exception as e:
            logger.debug(f"VirusTotal error: {e}")
        return assets

    # ─── Shodan (ücretsiz key gerekli) ────────────────────────────────────────
    async def _shodan_search(self, domain: str) -> List[ReconAsset]:
        """
        Shodan API — ücretsiz key: https://account.shodan.io
        1 req/sn limit, 1 credit/search.
        """
        assets = []
        key = getattr(self.config, 'shodan_key', None)
        if not key:
            return assets
        try:
            # Shodan host search for domain
            url = f"https://api.shodan.io/shodan/host/search?key={key}&query=hostname:{domain}&minify=true"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url) as r:
                    if r.status == 200:
                        data = await r.json()
                        for match in data.get("matches", []):
                            ip = match.get("ip_str", "")
                            port = match.get("port", 80)
                            hostnames = match.get("hostnames", [])
                            product = match.get("product", "")
                            version = match.get("version", "")

                            for hostname in hostnames:
                                if hostname.endswith(domain):
                                    schema = "https" if port in (443, 8443) else "http"
                                    port_str = f":{port}" if port not in (80, 443) else ""
                                    asset = ReconAsset(
                                        asset_type=AssetType.URL,
                                        value=f"{schema}://{hostname}{port_str}",
                                        domain=domain,
                                        source="shodan",
                                        tags=[f"port:{port}", f"ip:{ip}"],
                                        raw_tech_names=[product] if product else [],
                                    )
                                    # Riskli port tespiti
                                    risky = {
                                        6379: "Redis açık internete — CRITICAL",
                                        27017: "MongoDB açık — CRITICAL",
                                        9200: "Elasticsearch açık — CRITICAL",
                                        2375: "Docker API açık — CRITICAL",
                                        3306: "MySQL açık — HIGH",
                                    }
                                    if port in risky:
                                        asset.tags.append(f"warning:{risky[port]}")
                                    assets.append(asset)
            logger.info(f"Shodan: {len(assets)} host")
        except Exception as e:
            logger.debug(f"Shodan error: {e}")
        return assets

    # ─── SecurityTrails (ücretsiz key gerekli) ────────────────────────────────
    async def _securitytrails_subdomains(self, domain: str) -> List[ReconAsset]:
        """
        SecurityTrails — ücretsiz key: https://securitytrails.com
        50 req/ay ücretsiz.
        """
        assets = []
        key = getattr(self.config, 'securitytrails_key', None)
        if not key:
            return assets
        try:
            url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
            headers = {**self.headers, "APIKEY": key}
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=headers) as r:
                    if r.status == 200:
                        data = await r.json()
                        for sub_prefix in data.get("subdomains", []):
                            full = f"{sub_prefix}.{domain}"
                            assets.append(ReconAsset(
                                asset_type=AssetType.SUBDOMAIN,
                                value=f"https://{full}",
                                domain=domain,
                                source="securitytrails",
                            ))
            logger.info(f"SecurityTrails: {len(assets)} subdomain")
        except Exception as e:
            logger.debug(f"SecurityTrails error: {e}")
        return assets
