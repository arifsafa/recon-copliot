"""
modules/normalizer.py — Recon Copilot v2 Normalizer
Smarter deduplication, scope enforcement, and parameter classification.
"""

import logging
import re
from typing import List, Set
from urllib.parse import urlparse, parse_qs, urlunparse
from fnmatch import fnmatch

from core.config import ReconConfig
from core.models import ReconAsset, AssetType

logger = logging.getLogger(__name__)

# Parameter type classification — tells us what vuln to test
PARAM_TYPES = {
    # IDOR indicators
    "id": "idor", "user_id": "idor", "userid": "idor", "account_id": "idor",
    "account": "idor", "profile_id": "idor", "order_id": "idor", "item_id": "idor",
    "doc_id": "idor", "file_id": "idor", "object_id": "idor", "record_id": "idor",
    # SSRF indicators
    "url": "ssrf", "callback": "ssrf", "redirect": "ssrf", "next": "ssrf",
    "return": "ssrf", "returnurl": "ssrf", "return_url": "ssrf", "goto": "ssrf",
    "dest": "ssrf", "destination": "ssrf", "host": "ssrf", "webhook": "ssrf",
    # Credential indicators
    "password": "credential", "passwd": "credential", "pass": "credential",
    "token": "credential", "secret": "credential", "key": "credential",
    "api_key": "credential", "apikey": "credential", "auth": "credential",
    "bearer": "credential", "access_token": "credential",
    # Path traversal
    "file": "path_traversal", "path": "path_traversal", "dir": "path_traversal",
    "folder": "path_traversal", "directory": "path_traversal", "include": "path_traversal",
    "template": "path_traversal", "page": "path_traversal",
    # SQLi indicators
    "sql": "sqli", "query": "sqli", "where": "sqli", "order": "sqli",
    "sort": "sqli", "filter": "sqli", "search": "sqli", "q": "sqli",
    # RCE indicators
    "cmd": "rce", "command": "rce", "exec": "rce", "run": "rce",
    "eval": "rce", "code": "rce", "execute": "rce", "shell": "rce",
    # XSS indicators
    "name": "xss", "title": "xss", "message": "xss", "content": "xss",
    "body": "xss", "text": "xss", "comment": "xss", "description": "xss",
    # Privilege escalation
    "role": "privilege", "admin": "privilege", "permission": "privilege",
    "group": "privilege", "access": "privilege", "level": "privilege",
    "status": "privilege", "type": "privilege",
    # Debug/info
    "debug": "debug", "test": "debug", "trace": "debug", "verbose": "debug",
    "format": "info", "output": "info", "lang": "info",
}

# Remove obvious noise patterns
NOISE_PATTERNS = [
    re.compile(r"\.(css|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot|mp4|mp3|pdf)$", re.I),
    re.compile(r"/(cdn-cgi|__static__|__pycache__|node_modules)/"),
    re.compile(r"google\.com/(maps|fonts|analytics)"),
    re.compile(r"(facebook|twitter|linkedin|instagram)\.com/"),
    re.compile(r"\?utm_"),
    re.compile(r"#"),  # Fragment-only
]


class Normalizer:

    def __init__(self, config: ReconConfig):
        self.config = config

    def run(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        logger.info(f"Normalizing {len(assets)} raw assets")
        step1 = self._normalize_urls(assets)
        step2 = self._remove_noise(step1)
        step3 = self._deduplicate(step2)
        step4 = self._filter_scope(step3)
        step5 = self._extract_and_classify_params(step4)
        step6 = self._classify_asset_types(step5)
        logger.info(f"Normalized: {len(step6)} clean assets (from {len(assets)} raw)")
        return step6

    def _normalize_urls(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        out = []
        for a in assets:
            try:
                url = a.value.strip()
                if not url.lower().startswith(("http://", "https://")):
                    url = "https://" + url
                parsed = urlparse(url)
                clean = urlunparse((
                    parsed.scheme.lower(),
                    parsed.netloc.lower().split(":")[0],  # strip port for dedup
                    parsed.path.rstrip("/") or "/",
                    "",
                    parsed.query,
                    "",
                ))
                a.value = clean
                out.append(a)
            except Exception:
                pass
        return out

    def _remove_noise(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        clean = []
        for a in assets:
            if any(p.search(a.value) for p in NOISE_PATTERNS):
                continue
            # Skip clearly out-of-scope external URLs
            parsed = urlparse(a.value)
            if parsed.netloc and not any(t in parsed.netloc for t in self.config.targets):
                if not any(fnmatch(parsed.netloc, p) for p in self.config.scope_patterns):
                    continue
            clean.append(a)
        return clean

    def _deduplicate(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        seen: Set[str] = set()
        unique = []
        for a in assets:
            key = a.value.lower()
            if key not in seen:
                seen.add(key)
                unique.append(a)
        return unique

    def _filter_scope(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        if not self.config.scope_patterns:
            return assets
        in_scope = []
        for a in assets:
            try:
                hostname = urlparse(a.value).netloc.lower()
                if self._in_scope(hostname):
                    in_scope.append(a)
            except Exception:
                in_scope.append(a)
        return in_scope

    def _in_scope(self, hostname: str) -> bool:
        for target in self.config.targets:
            if hostname == target or hostname.endswith(f".{target}"):
                return True
        for pattern in self.config.scope_patterns:
            if fnmatch(hostname, pattern.lower()):
                return True
        # Check out-of-scope
        for oos in self.config.out_of_scope:
            if hostname == oos or hostname.endswith(f".{oos}"):
                return False
        return False

    def _extract_and_classify_params(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        for a in assets:
            try:
                parsed = urlparse(a.value)
                if parsed.query:
                    qs = parse_qs(parsed.query, keep_blank_values=True)
                    new_params = list(qs.keys())
                    existing = set(a.parameters)
                    a.parameters = list(existing | set(new_params))

                # Classify parameter types
                for param in a.parameters:
                    ptype = PARAM_TYPES.get(param.lower())
                    if ptype:
                        a.parameter_types[param] = ptype
            except Exception:
                pass
        return assets

    def _classify_asset_types(self, assets: List[ReconAsset]) -> List[ReconAsset]:
        for a in assets:
            try:
                path = urlparse(a.value).path.lower()
                if path.endswith(".js"):
                    a.asset_type = AssetType.JS_FILE
                elif re.match(r"^/api(/|$)", path) or "/graphql" in path or "/v[0-9]" in path:
                    a.asset_type = AssetType.API_ROUTE
                    a.is_api = True
            except Exception:
                pass
        return assets
