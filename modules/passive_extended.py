"""
modules/passive_extended.py — Recon Copilot v3 Gelişmiş Pasif Kaynaklar
=========================================================================
Chaos (ProjectDiscovery), AlienVault OTX, Censys, BeVigil, Anubis-DB.
Tümü pasif — hedefe doğrudan istek atmaz.

API Key'ler (hepsi ücretsiz kayıt):
  --chaos-key    : chaos.projectdiscovery.io → "Get Access" 
  --censys-id    : search.censys.io → ücretsiz 120/ay
  --bevigil-key  : bevigil.com → ücretsiz 50/gün
"""

import asyncio
import aiohttp
import logging
from typing import List, Set
from core.models import ReconAsset, AssetType
from core.config import ReconConfig

logger = logging.getLogger(__name__)


class ExtendedPassiveCollector:
    """
    Ana free_apis.py'ye ek olarak çalışır.
    Daha fazla kaynak = daha fazla subdomain = daha geniş saldırı yüzeyi.
    """

    def __init__(self, config: ReconConfig):
        self.config  = config
        self.timeout = aiohttp.ClientTimeout(total=15)
        self.headers = {
            "User-Agent":  "ReconCopilot/3.0 (Security Research)",
            "Accept":      "application/json",
        }

    async def run(self, domain: str) -> List[ReconAsset]:
        tasks = [
            self._anubis(domain),
            self._dnsbufferover_v2(domain),
            self._urlscan_passive(domain),
            self._github_subdomain_search(domain),
        ]

        if getattr(self.config, 'chaos_key', None):
            tasks.append(self._chaos(domain))
        if getattr(self.config, 'censys_id', None) and getattr(self.config, 'censys_secret', None):
            tasks.append(self._censys(domain))
        if getattr(self.config, 'bevigil_key', None):
            tasks.append(self._bevigil(domain))

        results = await asyncio.gather(*tasks, return_exceptions=True)

        seen: Set[str] = set()
        assets = []
        for r in results:
            if isinstance(r, list):
                for a in r:
                    key = a.value.lower().rstrip("/")
                    if key not in seen:
                        seen.add(key)
                        assets.append(a)

        logger.info(f"Extended passive: {len(assets)} benzersiz subdomain")
        return assets

    # ─── ANUBIS-DB ──────────────────────────────────────────────────────────
    async def _anubis(self, domain: str) -> List[ReconAsset]:
        """Anubis-DB — ücretsiz, auth gerektirmez."""
        assets = []
        try:
            url = f"https://jldc.me/anubis/subdomains/{domain}"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=self.headers) as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        for sub in data:
                            if isinstance(sub, str) and sub.endswith(domain):
                                assets.append(ReconAsset(
                                    asset_type=AssetType.SUBDOMAIN,
                                    value=f"https://{sub}",
                                    domain=domain,
                                    source="anubis-db",
                                ))
        except Exception as e:
            logger.debug(f"Anubis error: {e}")
        return assets

    # ─── DNS Bufferover v2 ──────────────────────────────────────────────────
    async def _dnsbufferover_v2(self, domain: str) -> List[ReconAsset]:
        """DNS bufferover.run — ücretsiz."""
        assets = []
        try:
            url = f"https://dns.bufferover.run/dns?q=.{domain}"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url) as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        seen: Set[str] = set()
                        for rec in (data.get("FDNS_A") or []):
                            parts = rec.split(",")
                            if len(parts) >= 2:
                                sub = parts[1].strip().rstrip(".")
                                if sub.endswith(domain) and sub not in seen:
                                    seen.add(sub)
                                    assets.append(ReconAsset(
                                        asset_type=AssetType.SUBDOMAIN,
                                        value=f"https://{sub}",
                                        domain=domain,
                                        source="bufferover",
                                    ))
        except Exception as e:
            logger.debug(f"Bufferover error: {e}")
        return assets

    # ─── URLScan passive ────────────────────────────────────────────────────
    async def _urlscan_passive(self, domain: str) -> List[ReconAsset]:
        """URLScan.io pasif subdomain araması (API key gerektirmez)."""
        assets = []
        try:
            url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=200&fields=page.domain"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=self.headers) as r:
                    if r.status == 200:
                        data = await r.json()
                        seen: Set[str] = set()
                        for result in data.get("results", []):
                            sub = result.get("page", {}).get("domain", "")
                            if sub and sub.endswith(domain) and sub not in seen:
                                seen.add(sub)
                                assets.append(ReconAsset(
                                    asset_type=AssetType.SUBDOMAIN,
                                    value=f"https://{sub}",
                                    domain=domain,
                                    source="urlscan_passive",
                                ))
        except Exception as e:
            logger.debug(f"URLScan passive error: {e}")
        return assets

    # ─── GitHub subdomain search ────────────────────────────────────────────
    async def _github_subdomain_search(self, domain: str) -> List[ReconAsset]:
        """GitHub code search'ten subdomain leak'leri ara."""
        assets = []
        try:
            headers = dict(self.headers)
            headers["Accept"] = "application/vnd.github.v3+json"
            gh_token = getattr(self.config, 'github_token', None)
            if gh_token:
                headers["Authorization"] = f"token {gh_token}"

            import re
            subdomain_pattern = re.compile(
                r'([a-zA-Z0-9][a-zA-Z0-9\-]*\.' + re.escape(domain) + r')',
                re.IGNORECASE
            )

            url = f"https://api.github.com/search/code?q=%22{domain}%22&per_page=10"
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=headers) as r:
                    if r.status == 200:
                        data = await r.json()
                        seen: Set[str] = set()
                        for item in data.get("items", []):
                            # Dosya adından subdomain ipucu
                            path = item.get("path", "")
                            matches = subdomain_pattern.findall(path)
                            for m in matches:
                                if m not in seen:
                                    seen.add(m)
                                    assets.append(ReconAsset(
                                        asset_type=AssetType.SUBDOMAIN,
                                        value=f"https://{m}",
                                        domain=domain,
                                        source="github_code_search",
                                        tags=["github-leaked"],
                                    ))
        except Exception as e:
            logger.debug(f"GitHub subdomain search error: {e}")
        return assets

    # ─── Chaos (ProjectDiscovery) ───────────────────────────────────────────
    async def _chaos(self, domain: str) -> List[ReconAsset]:
        """
        Chaos ProjectDiscovery — 1.5M+ subdomain arşivi.
        Key: chaos.projectdiscovery.io → "Get Access" (ücretsiz)
        """
        assets = []
        key = getattr(self.config, 'chaos_key', None)
        if not key:
            return assets
        try:
            url = f"https://dns.projectdiscovery.io/dns/{domain}/subdomains"
            headers = {**self.headers, "Authorization": key}
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=headers) as r:
                    if r.status == 200:
                        data = await r.json()
                        for sub in data.get("subdomains", []):
                            full = f"{sub}.{domain}" if not sub.endswith(domain) else sub
                            assets.append(ReconAsset(
                                asset_type=AssetType.SUBDOMAIN,
                                value=f"https://{full}",
                                domain=domain,
                                source="chaos",
                            ))
            logger.info(f"Chaos: {len(assets)} subdomain")
        except Exception as e:
            logger.debug(f"Chaos error: {e}")
        return assets

    # ─── Censys ─────────────────────────────────────────────────────────────
    async def _censys(self, domain: str) -> List[ReconAsset]:
        """
        Censys Search API — ücretsiz: search.censys.io
        120 sorgu/ay ücretsiz.
        """
        assets = []
        app_id     = getattr(self.config, 'censys_id',     None)
        app_secret = getattr(self.config, 'censys_secret', None)
        if not app_id or not app_secret:
            return assets
        try:
            import base64
            creds = base64.b64encode(f"{app_id}:{app_secret}".encode()).decode()
            headers = {**self.headers, "Authorization": f"Basic {creds}"}
            url = "https://search.censys.io/api/v2/hosts/search"
            params = {
                "q": f"parsed.subject_dn: {domain}",
                "per_page": 100,
            }
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=headers, params=params) as r:
                    if r.status == 200:
                        data = await r.json()
                        seen: Set[str] = set()
                        for result in data.get("result", {}).get("hits", []):
                            for name in result.get("parsed", {}).get("names", []):
                                if name.endswith(domain) and name not in seen:
                                    seen.add(name)
                                    assets.append(ReconAsset(
                                        asset_type=AssetType.SUBDOMAIN,
                                        value=f"https://{name.lstrip('*.')}",
                                        domain=domain,
                                        source="censys",
                                        tags=[f"ip:{result.get('ip','')}"],
                                    ))
            logger.info(f"Censys: {len(assets)} subdomain")
        except Exception as e:
            logger.debug(f"Censys error: {e}")
        return assets

    # ─── BeVigil ────────────────────────────────────────────────────────────
    async def _bevigil(self, domain: str) -> List[ReconAsset]:
        """
        BeVigil — mobil uygulamalardan API endpoint keşfi.
        Ücretsiz: bevigil.com → 50 sorgu/gün
        """
        assets = []
        key = getattr(self.config, 'bevigil_key', None)
        if not key:
            return assets
        try:
            url = f"https://osint.bevigil.com/api/{domain}/subdomains/"
            headers = {**self.headers, "X-Access-Token": key}
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(url, headers=headers) as r:
                    if r.status == 200:
                        data = await r.json()
                        for sub in data.get("subdomains", []):
                            assets.append(ReconAsset(
                                asset_type=AssetType.SUBDOMAIN,
                                value=f"https://{sub}",
                                domain=domain,
                                source="bevigil",
                                tags=["mobile-app-leak"],
                            ))
            logger.info(f"BeVigil: {len(assets)} subdomain (mobil app)")
        except Exception as e:
            logger.debug(f"BeVigil error: {e}")
        return assets
