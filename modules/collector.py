"""
modules/collector.py — Recon Copilot v2 Collector
Real sources: crt.sh, Wayback Machine, AlienVault OTX, CommonCrawl
Demo mode: Hyper-realistic simulated data based on real bug bounty findings
"""

import asyncio
import aiohttp
import logging
import re
import json
import random
from typing import List, Set, Tuple, Optional
from urllib.parse import urlparse, urljoin

from core.config import ReconConfig
from core.models import ReconAsset, AssetType, TechFingerprint

logger = logging.getLogger(__name__)

# ─── Tech detection signatures ────────────────────────────────────────────────
TECH_FINGERPRINTS = {
    "WordPress":   {"headers": ["x-powered-by: php"], "body": ["wp-content", "wp-login", "wp-json", "wordpress"]},
    "Drupal":      {"headers": [], "body": ["drupal", "sites/all", "sites/default"]},
    "Laravel":     {"headers": ["set-cookie: laravel_session"], "body": ["laravel", "_token"]},
    "Django":      {"headers": [], "body": ["csrfmiddlewaretoken", "__admin/", "Django"]},
    "Rails":       {"headers": ["x-powered-by: phusion passenger"], "body": ["_rails_session", "authenticity_token"]},
    "Express.js":  {"headers": ["x-powered-by: express"], "body": []},
    "Next.js":     {"headers": [], "body": ["__NEXT_DATA__", "_next/static", "_next/chunks"]},
    "React":       {"headers": [], "body": ["__REACT_", "react-root", "data-reactroot"]},
    "Angular":     {"headers": [], "body": ["ng-version", "ng-app", "_angular"]},
    "Spring Boot": {"headers": ["x-application-context"], "body": ["whitelabel error page", "spring"]},
    "ASP.NET":     {"headers": ["x-aspnet-version", "x-aspnetmvc-version", "x-powered-by: asp.net"], "body": ["__viewstate", "asp.net"]},
    "Flask":       {"headers": ["set-cookie: session=ey"], "body": ["werkzeug", "jinja2"]},
    "FastAPI":     {"headers": [], "body": ["openapi", "fastapi"]},
    "GraphQL":     {"headers": [], "body": ["__schema", "introspectionQuery", "graphql"]},
    "Swagger":     {"headers": [], "body": ["swagger-ui", "swagger.json", "swagger.yaml", "openapi.json"]},
    "Nginx":       {"headers": ["server: nginx"], "body": []},
    "Apache":      {"headers": ["server: apache"], "body": []},
    "IIS":         {"headers": ["server: microsoft-iis", "x-powered-by: asp.net"], "body": []},
    "Cloudflare":  {"headers": ["cf-ray", "server: cloudflare"], "body": []},
    "AWS":         {"headers": ["x-amz-", "x-amz-request-id"], "body": ["s3.amazonaws.com", "amazonaws.com"]},
    "Kubernetes":  {"headers": [], "body": ["kubernetes", "k8s", "/api/v1/namespaces"]},
    "Jenkins":     {"headers": ["x-jenkins"], "body": ["jenkins", "hudson"]},
    "Grafana":     {"headers": [], "body": ["grafana", "GrafanaVersion"]},
    "Prometheus":  {"headers": [], "body": ["prometheus", "# HELP", "# TYPE"]},
    "Elasticsearch": {"headers": [], "body": ["\"cluster_name\"", "\"number_of_nodes\"", "elasticsearch"]},
    "Redis":       {"headers": [], "body": ["redis_version", "connected_clients"]},
    "PHP":         {"headers": ["x-powered-by: php"], "body": ["<?php", ".php"]},
    "Java":        {"headers": ["x-powered-by: servlet", "jsessionid"], "body": []},
    "Node.js":     {"headers": ["x-powered-by: express"], "body": []},
    "Tomcat":      {"headers": ["server: apache-coyote"], "body": ["apache tomcat", "tomcat"]},
}

# Security headers to check
SECURITY_HEADERS = [
    "content-security-policy", "x-frame-options", "x-xss-protection",
    "strict-transport-security", "x-content-type-options", "referrer-policy",
    "permissions-policy", "access-control-allow-origin",
]

# JS endpoint extraction patterns
JS_PATTERNS = [
    re.compile(r'''['"]((?:/[a-zA-Z0-9_\-./]+(?:\?[a-zA-Z0-9_=&%+.]+)?)|(?:https?://[^\s'"<>]+))['"]'''),
    re.compile(r'''(?:url|path|endpoint|route|api)[:\s=]+['"]([^'"]{3,100})['"]''', re.I),
    re.compile(r'''fetch\(['"]([^'"]+)['"]'''),
    re.compile(r'''axios\.[a-z]+\(['"]([^'"]+)['"]'''),
    re.compile(r'''(?:get|post|put|delete|patch)\(['"]([^'"]{3,100})['"]''', re.I),
]

# ─── DEMO DATA ─────────────────────────────────────────────────────────────────
# Based on real bug bounty programs (anonymized). Reflects what you actually find.

DEMO_PROGRAMS = {
    "techcorp.com": {
        "description": "SaaS Platform (HackerOne - $200-$5000)",
        "subdomains": [
            # The classics that almost always have something
            ("api.techcorp.com",       200, ["Express.js", "Nginx"],       ["application/json"], True),
            ("admin.techcorp.com",     200, ["React", "Nginx"],            ["text/html"], True),
            ("dev.techcorp.com",       200, ["Next.js", "Node.js"],        ["text/html"], False),
            ("staging.techcorp.com",   200, ["Laravel", "Apache"],         ["text/html"], False),
            ("app.techcorp.com",       200, ["React", "Cloudflare"],       ["text/html"], True),
            ("internal.techcorp.com",  200, ["Django", "Nginx"],           ["text/html"], False),
            # These are gold mines for takeover checks
            ("old.techcorp.com",       200, ["Apache"],                    ["text/html"], False),
            ("legacy.techcorp.com",    200, ["PHP", "Apache"],             ["text/html"], False),
            # Infrastructure
            ("jenkins.techcorp.com",   200, ["Jenkins"],                   ["text/html"], False),
            ("grafana.techcorp.com",   200, ["Grafana"],                   ["text/html"], False),
            ("vpn.techcorp.com",       200, [],                            ["text/html"], False),
            ("mail.techcorp.com",      200, [],                            ["text/html"], True),
            ("cdn.techcorp.com",       200, ["AWS", "Cloudflare"],         ["text/html"], True),
            ("static.techcorp.com",    200, ["AWS"],                       ["text/html"], True),
        ],
        "urls": [
            # Auth & account - always test these first
            ("/api/v1/login",                200, ["Express.js"], ["username", "password", "remember_me"]),
            ("/api/v1/register",             200, ["Express.js"], ["email", "password", "username"]),
            ("/api/v1/forgot-password",      200, ["Express.js"], ["email"]),
            ("/api/v1/reset-password",       200, ["Express.js"], ["token", "password", "confirm_password"]),
            ("/api/v1/logout",               200, ["Express.js"], []),
            # Users - prime IDOR territory
            ("/api/v1/users",                200, ["Express.js"], ["page", "limit", "sort", "filter"]),
            ("/api/v1/users/me",             200, ["Express.js"], []),
            ("/api/v1/users/1",              200, ["Express.js"], []),
            ("/api/v1/users/1/profile",      200, ["Express.js"], []),
            ("/api/v1/users/1/avatar",       200, ["Express.js"], ["size", "format"]),
            # Admin - forbidden but worth checking
            ("/api/v2/admin/users",          403, ["Express.js"], ["role", "status", "token"]),
            ("/api/v2/admin/settings",       403, ["Express.js"], []),
            ("/api/v2/admin/logs",           403, ["Express.js"], ["from", "to", "level"]),
            ("/api/v2/admin/export",         403, ["Express.js"], ["format", "include"]),
            # Files - upload vulns live here
            ("/api/v1/upload",               200, ["Express.js"], ["file", "type", "folder"]),
            ("/api/v1/files",                200, ["Express.js"], ["path", "id"]),
            ("/api/v1/files/download",       200, ["Express.js"], ["file", "token"]),
            # Data export - IDOR + info disclosure
            ("/api/v1/export",               200, ["Express.js"], ["format", "from", "to", "user_id"]),
            ("/api/v1/reports",              200, ["Express.js"], ["id", "type", "period"]),
            # GraphQL - introspection baby
            ("/graphql",                     200, ["GraphQL", "Express.js"], ["query", "variables", "operationName"]),
            # Misc API
            ("/api/v1/search",               200, ["Express.js"], ["q", "type", "limit"]),
            ("/api/v1/webhooks",             200, ["Express.js"], ["url", "events", "secret"]),
            ("/api/v1/oauth/authorize",      200, ["Express.js"], ["client_id", "redirect_uri", "scope", "state"]),
            ("/api/v1/oauth/token",          200, ["Express.js"], ["code", "grant_type", "redirect_uri"]),
            # Admin panel paths
            ("/admin",                       200, ["React"],      ["redirect"]),
            ("/admin/login",                 200, ["React"],      ["username", "password", "next"]),
            ("/admin/dashboard",             200, ["React"],      []),
            ("/admin/users",                 403, ["React"],      ["search", "page"]),
            # Dev/staging exposed
            ("/debug",                       200, ["Next.js"],    []),
            ("/api/internal/health",         200, ["Express.js"], []),
            ("/api/internal/metrics",        200, ["Express.js"], []),
            ("/api/internal/config",         200, ["Express.js"], ["key"]),
            # Classic exposures
            ("/.env",                        200, [],             []),
            ("/.git/config",                 200, [],             []),
            ("/swagger.json",                200, ["Swagger"],    []),
            ("/openapi.json",                200, ["Swagger"],    []),
            ("/actuator",                    200, ["Spring Boot"], []),
            ("/actuator/env",                200, ["Spring Boot"], []),
            ("/actuator/mappings",           200, ["Spring Boot"], []),
            ("/phpinfo.php",                 200, ["PHP"],        []),
            ("/server-status",               200, ["Apache"],     []),
        ],
        "js_files": [
            ("https://app.techcorp.com/static/js/main.chunk.js", [
                "/api/v1/admin/users", "/api/internal/debug", "/api/v2/billing/charge",
                "/api/v1/oauth/introspect", "/api/v1/users/{id}/impersonate",
            ]),
            ("https://app.techcorp.com/static/js/vendor.chunk.js", [
                "/api/v1/payments/webhook", "/internal/admin/create-superuser",
            ]),
            ("https://admin.techcorp.com/assets/app.js", [
                "/api/admin/backdoor", "/api/v1/debug/trace", "/api/v1/users/bulk-delete",
            ]),
        ],
    }
}


class ReconCollector:

    def __init__(self, config: ReconConfig):
        self.config = config

    async def run(self) -> List[ReconAsset]:
        if self.config.demo_mode:
            return self._generate_demo_data()

        assets: List[ReconAsset] = []
        conn = aiohttp.TCPConnector(limit=self.config.max_concurrent, ssl=False)
        timeout = aiohttp.ClientTimeout(total=self.config.timeout)
        headers = {"User-Agent": self.config.user_agent}

        async with aiohttp.ClientSession(timeout=timeout, headers=headers, connector=conn) as session:
            for target in self.config.targets:
                logger.info(f"[+] Collecting: {target}")
                tasks = []

                if not self.config.skip_subdomains:
                    tasks.append(self._collect_subdomains(session, target))
                if not self.config.skip_urls:
                    tasks.append(self._collect_wayback(session, target))
                    tasks.append(self._collect_otx(session, target))

                results = await asyncio.gather(*tasks, return_exceptions=True)
                for r in results:
                    if isinstance(r, list):
                        assets.extend(r)
                    elif isinstance(r, Exception):
                        logger.warning(f"Collector task error: {r}")

        # JS analysis pass
        if not self.config.skip_js:
            js_assets = [a for a in assets if a.asset_type == AssetType.JS_FILE]
            if js_assets:
                new_eps = await self._analyze_js_batch(js_assets[:30])
                assets.extend(new_eps)

        # Probe assets for status/tech if not skipped
        if not self.config.skip_probing and assets:
            assets = await self._probe_batch(assets)

        return assets

    # ─── crt.sh ───────────────────────────────────────────────────────────────
    async def _collect_subdomains(self, session: aiohttp.ClientSession, domain: str) -> List[ReconAsset]:
        assets = []
        seen: Set[str] = set()

        # Source 1: crt.sh
        try:
            async with session.get(f"https://crt.sh/?q=%.{domain}&output=json", ssl=False) as r:
                if r.status == 200:
                    data = await r.json(content_type=None)
                    for entry in data:
                        for name in entry.get("name_value", "").split("\n"):
                            name = name.strip().lower().lstrip("*.")
                            if name and name.endswith(domain) and name not in seen:
                                seen.add(name)
                                assets.append(ReconAsset(
                                    asset_type=AssetType.SUBDOMAIN,
                                    value=f"https://{name}",
                                    domain=domain,
                                    source="crt.sh",
                                ))
        except Exception as e:
            logger.debug(f"crt.sh failed: {e}")

        # Source 2: AlienVault OTX
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
            async with session.get(url, ssl=False) as r:
                if r.status == 200:
                    data = await r.json(content_type=None)
                    for record in data.get("passive_dns", []):
                        hostname = record.get("hostname", "").lower()
                        if hostname and hostname.endswith(domain) and hostname not in seen:
                            seen.add(hostname)
                            assets.append(ReconAsset(
                                asset_type=AssetType.SUBDOMAIN,
                                value=f"https://{hostname}",
                                domain=domain,
                                source="otx",
                            ))
        except Exception as e:
            logger.debug(f"OTX failed: {e}")

        logger.info(f"Subdomains: {len(assets)} found for {domain}")
        return assets

    # ─── Wayback Machine ──────────────────────────────────────────────────────
    async def _collect_wayback(self, session: aiohttp.ClientSession, domain: str) -> List[ReconAsset]:
        assets = []
        try:
            cdx = (f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
                   f"&output=json&fl=original&collapse=urlkey&limit=1000"
                   f"&filter=statuscode:200&filter=!mimetype:image")
            async with session.get(cdx, ssl=False) as r:
                if r.status == 200:
                    rows = await r.json(content_type=None)
                    seen: Set[str] = set()
                    for row in rows[1:]:
                        url = row[0].rstrip("/")
                        if url not in seen:
                            seen.add(url)
                            atype = AssetType.JS_FILE if url.endswith(".js") else AssetType.URL
                            assets.append(ReconAsset(
                                asset_type=atype,
                                value=url,
                                domain=domain,
                                source="wayback",
                            ))
        except Exception as e:
            logger.debug(f"Wayback failed: {e}")

        logger.info(f"Wayback: {len(assets)} URLs for {domain}")
        return assets

    # ─── AlienVault OTX URLs ──────────────────────────────────────────────────
    async def _collect_otx(self, session: aiohttp.ClientSession, domain: str) -> List[ReconAsset]:
        assets = []
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list"
            async with session.get(url, ssl=False) as r:
                if r.status == 200:
                    data = await r.json(content_type=None)
                    seen: Set[str] = set()
                    for item in data.get("url_list", []):
                        u = item.get("url", "").rstrip("/")
                        if u and u not in seen:
                            seen.add(u)
                            assets.append(ReconAsset(
                                asset_type=AssetType.URL,
                                value=u,
                                domain=domain,
                                source="otx_urls",
                            ))
        except Exception as e:
            logger.debug(f"OTX URLs failed: {e}")
        return assets

    # ─── JS Analysis ──────────────────────────────────────────────────────────
    async def _analyze_js_batch(self, js_assets: List[ReconAsset]) -> List[ReconAsset]:
        new_assets = []
        sem = asyncio.Semaphore(8)
        conn = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=10),
            headers={"User-Agent": self.config.user_agent},
            connector=conn,
        ) as session:
            async def fetch_js(asset: ReconAsset):
                async with sem:
                    try:
                        async with session.get(asset.value) as r:
                            if r.status != 200:
                                return
                            text = await r.text(errors="ignore")
                            endpoints = set()
                            for pattern in JS_PATTERNS:
                                for match in pattern.findall(text):
                                    ep = match.strip()
                                    if 3 < len(ep) < 200 and not ep.startswith("//"):
                                        endpoints.add(ep)

                            asset.js_endpoints = list(endpoints)[:50]
                            parsed = urlparse(asset.value)
                            base = f"{parsed.scheme}://{parsed.netloc}"

                            for ep in endpoints:
                                if ep.startswith("/"):
                                    full = base + ep.split("?")[0]
                                elif ep.startswith("http"):
                                    full = ep
                                else:
                                    continue
                                new_assets.append(ReconAsset(
                                    asset_type=AssetType.ENDPOINT,
                                    value=full,
                                    domain=asset.domain,
                                    source=f"js:{asset.value.split('/')[-1]}",
                                ))
                    except Exception as e:
                        logger.debug(f"JS fetch failed {asset.value}: {e}")

            await asyncio.gather(*[fetch_js(a) for a in js_assets])
        logger.info(f"JS analysis: {len(new_assets)} endpoints extracted")
        return new_assets

    # ─── HTTP Probing ──────────────────────────────────────────────────────────
    async def _probe_batch(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        sem = asyncio.Semaphore(self.config.max_concurrent)
        conn = aiohttp.TCPConnector(limit=self.config.max_concurrent, ssl=False)
        timeout = aiohttp.ClientTimeout(total=self.config.timeout)
        probed = []

        async with aiohttp.ClientSession(
            timeout=timeout,
            headers={"User-Agent": self.config.user_agent},
            connector=conn,
        ) as session:
            async def probe(asset: ReconAsset):
                async with sem:
                    try:
                        import time
                        t0 = time.monotonic()
                        async with session.get(
                            asset.value,
                            allow_redirects=True,
                            max_redirects=5,
                        ) as r:
                            asset.status_code = r.status
                            asset.content_type = r.headers.get("content-type", "")
                            asset.server_header = r.headers.get("server", "")
                            asset.response_time_ms = int((time.monotonic() - t0) * 1000)

                            # Security headers check
                            h_lower = {k.lower(): v for k, v in r.headers.items()}
                            for sh in SECURITY_HEADERS:
                                asset.security_headers[sh] = sh in h_lower
                            asset.missing_security_headers = [
                                sh for sh, present in asset.security_headers.items()
                                if not present and sh in ("content-security-policy", "strict-transport-security")
                            ]

                            # CORS check
                            acao = h_lower.get("access-control-allow-origin", "")
                            if acao == "*" or (acao and "null" in acao):
                                asset.cors_misconfigured = True

                            # Tech detection
                            body = ""
                            try:
                                body = (await r.text(errors="ignore"))[:8000]
                            except Exception:
                                pass

                            asset.raw_tech_names = self._detect_tech(h_lower, body)

                        probed.append(asset)
                    except asyncio.TimeoutError:
                        asset.status_code = -1
                        probed.append(asset)
                    except Exception:
                        asset.status_code = -1
                        probed.append(asset)

            await asyncio.gather(*[probe(a) for a in assets])
        return probed

    def _detect_tech(self, headers: dict, body: str) -> List[str]:
        detected = []
        combined = str(headers).lower() + body.lower()
        for tech, sigs in TECH_FINGERPRINTS.items():
            hit = (
                any(s.lower() in combined for s in sigs.get("headers", [])) or
                any(s.lower() in combined for s in sigs.get("body", []))
            )
            if hit:
                detected.append(tech)
        return detected

    # ─── Demo Data ─────────────────────────────────────────────────────────────
    def _generate_demo_data(self) -> List[ReconAsset]:
        """
        Hyper-realistic demo data based on actual bug bounty findings.
        Reflects what you actually encounter on real programs.
        """
        target = self.config.targets[0] if self.config.targets else "techcorp.com"
        program = DEMO_PROGRAMS.get(target, list(DEMO_PROGRAMS.values())[0])
        assets = []

        # ── Subdomains ────────────────────────────────────────────────────────
        for sd, status, tech, ct, is_prod in program["subdomains"]:
            asset = ReconAsset(
                asset_type=AssetType.SUBDOMAIN,
                value=f"https://{sd}",
                domain=target,
                source="crt.sh",
                status_code=status,
                content_type=ct[0] if ct else "text/html",
                raw_tech_names=tech,
                requires_auth=is_prod,
            )
            # Simulate security headers (prod has them, staging/dev often doesn't)
            if is_prod:
                asset.security_headers = {"content-security-policy": True, "strict-transport-security": True}
            else:
                asset.security_headers = {"content-security-policy": False, "strict-transport-security": False}
                asset.missing_security_headers = ["content-security-policy", "strict-transport-security"]
            assets.append(asset)

        # ── URLs ──────────────────────────────────────────────────────────────
        base = f"https://app.{target}"
        for path, status, tech, params in program["urls"]:
            # Choose realistic base URL
            if "/admin" in path:
                url_base = f"https://admin.{target}"
            elif "/api" in path or "/graphql" in path or "/swagger" in path or "/openapi" in path or "/actuator" in path:
                url_base = f"https://api.{target}"
            elif any(x in path for x in ["/.env", "/.git", "/phpinfo", "/server-status"]):
                url_base = f"https://dev.{target}"
            else:
                url_base = base

            atype = AssetType.JS_FILE if path.endswith(".js") else (
                AssetType.API_ROUTE if "/api/" in path or "/graphql" in path else AssetType.URL
            )

            asset = ReconAsset(
                asset_type=atype,
                value=f"{url_base}{path}",
                domain=target,
                source="wayback",
                status_code=status,
                raw_tech_names=tech,
                parameters=params,
            )

            # Realistic flags
            asset.is_login_page = "login" in path.lower()
            asset.is_api = "/api/" in path or "/graphql" in path
            asset.has_file_upload = "upload" in path.lower()

            # Simulate CORS on API endpoints
            if asset.is_api and status == 200:
                asset.cors_misconfigured = random.random() < 0.3

            assets.append(asset)

        # ── JS files with real-looking extracted endpoints ─────────────────────
        for js_url, endpoints in program["js_files"]:
            asset = ReconAsset(
                asset_type=AssetType.JS_FILE,
                value=js_url,
                domain=target,
                source="crawler",
                status_code=200,
                content_type="application/javascript",
                js_endpoints=endpoints,
            )
            assets.append(asset)

            # Add extracted endpoints as separate assets
            parsed = urlparse(js_url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            for ep in endpoints:
                if ep.startswith("/"):
                    full = base_url + ep
                elif ep.startswith("http"):
                    full = ep
                else:
                    continue
                assets.append(ReconAsset(
                    asset_type=AssetType.ENDPOINT,
                    value=full,
                    domain=target,
                    source=f"js_analysis",
                    status_code=200,
                ))

        logger.info(f"Demo: generated {len(assets)} realistic assets for {target}")
        return assets
