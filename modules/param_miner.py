"""
modules/param_miner.py — Recon Copilot v3 Parametre Madencisi
===============================================================
Wayback Machine + mevcut URL'lerden tüm parametreleri çıkar.
Hangi parametreler IDOR, SSRF, SQLi adayı olduğunu sınıflar.
"""

import asyncio
import aiohttp
import logging
import re
from typing import List, Dict, Set, Tuple
from urllib.parse import urlparse, parse_qs, urlencode
from collections import Counter

from core.models import ReconAsset

logger = logging.getLogger(__name__)

# Parametre → potansiyel zafiyet eşlemesi
PARAM_VULN_MAP = {
    # IDOR
    "id": "IDOR", "user_id": "IDOR", "uid": "IDOR", "account_id": "IDOR",
    "order_id": "IDOR", "invoice_id": "IDOR", "doc_id": "IDOR",
    "profile_id": "IDOR", "record_id": "IDOR", "item_id": "IDOR",
    # SSRF
    "url": "SSRF", "callback": "SSRF", "redirect": "SSRF", "next": "SSRF",
    "webhook": "SSRF", "proxy": "SSRF", "dest": "SSRF", "fetch": "SSRF",
    "return_url": "SSRF", "returnUrl": "SSRF",
    # SQLi
    "search": "SQLi", "q": "SQLi", "query": "SQLi", "filter": "SQLi",
    "sort": "SQLi", "order": "SQLi", "where": "SQLi", "select": "SQLi",
    # LFI
    "file": "LFI", "path": "LFI", "page": "LFI", "include": "LFI",
    "template": "LFI", "dir": "LFI", "folder": "LFI", "load": "LFI",
    # XSS
    "name": "XSS", "message": "XSS", "title": "XSS", "content": "XSS",
    "comment": "XSS", "body": "XSS", "description": "XSS", "error": "XSS",
    # Auth
    "token": "Auth Bypass", "api_key": "Auth Bypass", "password": "Auth Bypass",
    "secret": "Auth Bypass", "auth": "Auth Bypass",
    # Open Redirect
    "redirect_uri": "Open Redirect", "return": "Open Redirect",
    "goto": "Open Redirect", "continue": "Open Redirect",
    # Privilege
    "role": "Privilege Escalation", "admin": "Privilege Escalation",
    "is_admin": "Privilege Escalation", "permission": "Privilege Escalation",
    "access_level": "Privilege Escalation",
    # Business Logic
    "price": "Business Logic", "amount": "Business Logic",
    "quantity": "Business Logic", "discount": "Business Logic",
    # Debug
    "debug": "Info Disclosure", "trace": "Info Disclosure",
    "verbose": "Info Disclosure", "test": "Info Disclosure",
}


class ParamMiner:
    """
    URL'lerdeki parametreleri topla, sınıfla, test öneri ver.
    """

    def __init__(self, config):
        self.config  = config
        self.timeout = aiohttp.ClientTimeout(total=15)

    async def mine(self, domain: str, assets: List[ReconAsset]) -> Dict:
        """
        Tüm asset'lerden parametreleri çıkar + Wayback'ten ek parametre bul.
        Returns: {param_name: {vuln_type, urls_seen_in, count}}
        """
        all_params: Dict[str, Dict] = {}

        # 1. Mevcut asset'lerden parametre çıkar
        for asset in assets:
            try:
                parsed = urlparse(asset.value)
                qs = parse_qs(parsed.query, keep_blank_values=True)
                base_path = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

                for param in qs:
                    self._register_param(all_params, param, base_path)

                for param in (asset.parameters or []):
                    self._register_param(all_params, param, asset.value)
            except Exception:
                pass

        # 2. Wayback'ten ek parametre çıkar
        wb_params = await self._mine_wayback(domain)
        for param, url in wb_params:
            self._register_param(all_params, param, url)

        logger.info(f"Param miner: {len(all_params)} benzersiz parametre, "
                    f"{sum(1 for p in all_params.values() if p.get('vuln_type'))} tehlikeli")

        return all_params

    def _register_param(self, store: Dict, param: str, url: str):
        param_lower = param.lower()
        if param_lower not in store:
            vuln = PARAM_VULN_MAP.get(param_lower, "")
            store[param_lower] = {
                "name":      param,
                "vuln_type": vuln,
                "urls":      set(),
                "count":     0,
            }
        store[param_lower]["urls"].add(url.split('?')[0])  # Base URL
        store[param_lower]["count"] += 1

    async def _mine_wayback(self, domain: str) -> List[Tuple[str, str]]:
        """Wayback Machine'den tüm URL parametrelerini çıkar."""
        params = []
        try:
            cdx = (
                f"https://web.archive.org/cdx/search/cdx"
                f"?url=*.{domain}/*&output=json&fl=original"
                f"&collapse=urlkey&limit=2000"
                f"&filter=statuscode:200"
            )
            async with aiohttp.ClientSession(timeout=self.timeout) as s:
                async with s.get(cdx, ssl=False) as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        for row in data[1:]:
                            if not row:
                                continue
                            url = row[0]
                            try:
                                qs = parse_qs(urlparse(url).query, keep_blank_values=True)
                                for param in qs:
                                    params.append((param, url))
                            except Exception:
                                pass
        except Exception as e:
            logger.debug(f"Wayback param mining error: {e}")

        logger.info(f"Wayback param mining: {len(params)} parametre-URL çifti")
        return params

    def get_dangerous_params(self, all_params: Dict) -> List[Dict]:
        """Tehlikeli parametreleri severity'e göre sıralı döndür."""
        dangerous = []
        sev_order = {
            "SSRF": 0, "SQLi": 0, "LFI": 0, "Auth Bypass": 0,
            "IDOR": 1, "Privilege Escalation": 1, "Business Logic": 1,
            "Open Redirect": 2, "XSS": 2,
            "Info Disclosure": 3,
        }

        for param_lower, info in all_params.items():
            if info["vuln_type"]:
                dangerous.append({
                    "param":     info["name"],
                    "vuln_type": info["vuln_type"],
                    "url_count": len(info["urls"]),
                    "example_url": next(iter(info["urls"])),
                    "severity_order": sev_order.get(info["vuln_type"], 5),
                })

        return sorted(dangerous, key=lambda x: (x["severity_order"], -x["url_count"]))

    def format_terminal(self, all_params: Dict, colors) -> str:
        C = colors
        dangerous = self.get_dangerous_params(all_params)
        total     = len(all_params)

        if not dangerous:
            return f"  {C.GRN}✓{C.RST} {total} parametre tarandı — tehlikeli parametre bulunamadı\n"

        vuln_colors = {
            "SSRF": C.RED+C.BOLD, "SQLi": C.RED+C.BOLD, "LFI": C.RED+C.BOLD,
            "Auth Bypass": C.RED+C.BOLD, "IDOR": C.ORG+C.BOLD,
            "Privilege Escalation": C.ORG+C.BOLD, "Business Logic": C.ORG+C.BOLD,
            "Open Redirect": C.YLW, "XSS": C.YLW, "Info Disclosure": C.CYN,
        }

        lines = [
            f"  {C.BOLD}{total} parametre tarandı — {len(dangerous)} tehlikeli!{C.RST}\n",
            f"  {'PARAM':<20} {'ZAFİYET':<22} {'URL SAYISI':<10} ÖRNEK URL",
            f"  {C.DIM}{'─'*80}{C.RST}",
        ]
        for d in dangerous[:15]:
            vc = vuln_colors.get(d["vuln_type"], C.DIM)
            lines.append(
                f"  {C.YLW}?{d['param']:<19}{C.RST} "
                f"{vc}{d['vuln_type']:<22}{C.RST} "
                f"{d['url_count']:<10} "
                f"{C.DIM}{d['example_url'][:40]}{C.RST}"
            )
        if len(dangerous) > 15:
            lines.append(f"  {C.DIM}... ve {len(dangerous)-15} tane daha{C.RST}")
        return '\n'.join(lines)

    def format_markdown(self, all_params: Dict) -> str:
        dangerous = self.get_dangerous_params(all_params)
        total     = len(all_params)

        lines = [
            "## 🔎 Parametre Madenciliği\n",
            f"**{total} benzersiz parametre** tarandı, **{len(dangerous)} tehlikeli**\n",
        ]
        if dangerous:
            lines += [
                "| Parametre | Zafiyet | Görülme | Örnek URL |",
                "|-----------|---------|---------|-----------|",
            ]
            for d in dangerous:
                icon = {"SSRF":"🔴","SQLi":"🔴","LFI":"🔴","IDOR":"🟠",
                        "Auth Bypass":"🔴","XSS":"🟡"}.get(d["vuln_type"],"🔵")
                lines.append(
                    f"| {icon} `?{d['param']}` | {d['vuln_type']} | {d['url_count']} | `{d['example_url'][:50]}` |"
                )
        return "\n".join(lines)
