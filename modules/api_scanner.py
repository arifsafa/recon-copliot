"""
modules/api_scanner.py — Recon Copilot v3 API Security Scanner
================================================================
1. Postman/OpenAPI Collection Parser — endpoint'leri tarama kuyruğuna ekler
2. Authenticated Scanning — tüm isteklere auth header enjekte eder
3. API Schema Discovery — /swagger.json, /openapi.yaml, /graphql introspection

Fireblocks gibi salt-API hedefler için kritik modül.
"""

import asyncio
import aiohttp
import json
import logging
import re
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from urllib.parse import urlparse, urljoin

from core.models import ReconAsset, AssetType, RiskLevel

logger = logging.getLogger(__name__)


# ─── Schema discovery path'leri ─────────────────────────────────────────────
SCHEMA_PATHS = [
    # OpenAPI / Swagger
    ("/swagger.json",           "Swagger 2.0 JSON",         "critical"),
    ("/swagger.yaml",           "Swagger 2.0 YAML",         "critical"),
    ("/openapi.json",           "OpenAPI 3.0 JSON",         "critical"),
    ("/openapi.yaml",           "OpenAPI 3.0 YAML",         "critical"),
    ("/api/swagger.json",       "API Swagger JSON",         "critical"),
    ("/api/openapi.json",       "API OpenAPI JSON",         "critical"),
    ("/api/docs",               "API Docs",                 "high"),
    ("/api/swagger",            "Swagger UI",               "high"),
    ("/api/swagger-ui",         "Swagger UI",               "high"),
    ("/swagger-ui.html",        "Swagger UI HTML",          "high"),
    ("/swagger-ui/index.html",  "Swagger UI",               "high"),
    ("/v1/swagger.json",        "API v1 Swagger",           "critical"),
    ("/v2/swagger.json",        "API v2 Swagger",           "critical"),
    ("/v3/swagger.json",        "API v3 Swagger",           "critical"),
    ("/api/v1/swagger.json",    "API v1 Swagger",           "critical"),
    ("/api/v2/swagger.json",    "API v2 Swagger",           "critical"),
    ("/api/v1/openapi.json",    "API v1 OpenAPI",           "critical"),
    ("/docs/swagger.json",      "Docs Swagger",             "critical"),
    ("/documentation",          "API Documentation",        "medium"),
    ("/api-docs",               "API Docs",                 "high"),
    ("/api-docs.json",          "API Docs JSON",            "critical"),
    # GraphQL
    ("/graphql",                "GraphQL Endpoint",         "high"),
    ("/graphiql",               "GraphiQL IDE",             "critical"),
    ("/api/graphql",            "API GraphQL",              "high"),
    ("/v1/graphql",             "GraphQL v1",               "high"),
    ("/graph",                  "Graph Endpoint",           "medium"),
    # RAML / API Blueprint
    ("/api.raml",               "RAML Spec",                "high"),
    ("/api.apib",               "API Blueprint",            "high"),
    # Postman
    ("/postman.json",           "Postman Collection",       "critical"),
    # Health & Info
    ("/api/health",             "Health Endpoint",          "low"),
    ("/health",                 "Health Check",             "low"),
    ("/api/info",               "API Info",                 "medium"),
    ("/api/version",            "API Version",              "medium"),
    ("/version",                "Version Info",             "medium"),
    # Debug
    ("/api/debug",              "Debug Endpoint",           "critical"),
    ("/__debug",                "Debug",                    "critical"),
]

# GraphQL introspection query
GQL_INTROSPECTION = '{"query":"{__schema{queryType{name}mutationType{name}types{name kind fields{name args{name type{name kind ofType{name kind}}}type{name kind ofType{name kind}}}}}}"}'


@dataclass
class SchemaFinding:
    """Bulunan API schema/doc endpoint."""
    url: str
    path: str
    schema_type: str        # swagger / openapi / graphql / other
    description: str
    severity: str
    status_code: int
    content_preview: str    # İlk 200 karakter
    endpoints_found: int    # Schema'dan çıkarılan endpoint sayısı
    extracted_assets: List[ReconAsset] = field(default_factory=list)


@dataclass  
class APIEndpoint:
    """Postman/OpenAPI'dan parse edilen endpoint."""
    method: str             # GET POST PUT DELETE PATCH
    path: str               # /api/v1/users
    full_url: str
    params: List[str]       # Query parametreleri
    body_fields: List[str]  # Request body field'ları
    auth_required: bool
    description: str
    tags: List[str]


class PostmanOpenAPIParser:
    """
    Postman Collection v2/v2.1 ve OpenAPI 2.0/3.0 dosyalarını parse eder.
    Çıktı: ReconAsset listesi.
    """

    def parse_file(self, filepath: str, base_url: str = None) -> List[ReconAsset]:
        """Dosyayı otomatik format tespiti ile parse et."""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except json.JSONDecodeError:
            # YAML deneyebiliriz
            try:
                import yaml
                with open(filepath, 'r') as f:
                    data = yaml.safe_load(f)
            except Exception:
                logger.error(f"Dosya parse edilemedi: {filepath}")
                return []
        except FileNotFoundError:
            logger.error(f"Dosya bulunamadı: {filepath}")
            return []

        # Format tespiti
        if self._is_postman(data):
            logger.info(f"Postman Collection tespit edildi: {filepath}")
            return self._parse_postman(data, base_url)
        elif self._is_openapi3(data):
            logger.info(f"OpenAPI 3.0 tespit edildi: {filepath}")
            return self._parse_openapi3(data, base_url)
        elif self._is_swagger2(data):
            logger.info(f"Swagger 2.0 tespit edildi: {filepath}")
            return self._parse_swagger2(data, base_url)
        else:
            logger.error("Bilinmeyen format — Postman veya OpenAPI/Swagger olmalı")
            return []

    def _is_postman(self, data: dict) -> bool:
        return "info" in data and "_postman_id" in data.get("info", {})

    def _is_openapi3(self, data: dict) -> bool:
        return str(data.get("openapi", "")).startswith("3.")

    def _is_swagger2(self, data: dict) -> bool:
        return str(data.get("swagger", "")).startswith("2.")

    # ─── Postman Parser ───────────────────────────────────────────────────
    def _parse_postman(self, data: dict, base_url: str = None) -> List[ReconAsset]:
        assets = []
        items = data.get("item", [])
        
        # Postman variables
        variables = {}
        for var in data.get("variable", []):
            variables[var.get("key", "")] = var.get("value", "")

        def process_item(item, folder=""):
            if "item" in item:
                # Klasör — recursive
                for sub in item["item"]:
                    process_item(sub, folder + "/" + item.get("name", ""))
            elif "request" in item:
                req = item["request"]
                if isinstance(req, str):
                    return
                
                method = req.get("method", "GET").upper()
                url_obj = req.get("url", {})
                
                if isinstance(url_obj, str):
                    raw_url = url_obj
                else:
                    raw_url = url_obj.get("raw", "")
                
                # Variable substitution
                for k, v in variables.items():
                    raw_url = raw_url.replace(f"{{{{{k}}}}}", v or f"<{k}>")
                
                if not raw_url:
                    return
                
                # Base URL override
                if base_url and not raw_url.startswith("http"):
                    raw_url = base_url.rstrip("/") + "/" + raw_url.lstrip("/")
                elif base_url and "{{" in raw_url:
                    parsed = urlparse(raw_url)
                    raw_url = base_url.rstrip("/") + parsed.path
                
                # Parametreler
                params = []
                if isinstance(url_obj, dict):
                    for q in url_obj.get("query", []):
                        if q.get("key"):
                            params.append(q["key"])

                # Body field'ları
                body_fields = []
                body = req.get("body", {})
                if body:
                    if body.get("mode") == "raw" and body.get("raw"):
                        try:
                            bd = json.loads(body["raw"])
                            body_fields = list(bd.keys()) if isinstance(bd, dict) else []
                        except Exception:
                            pass

                asset = self._make_asset(method, raw_url, params, body_fields, 
                                         item.get("name", ""), "postman")
                if asset:
                    assets.append(asset)

        for item in items:
            process_item(item)

        logger.info(f"Postman: {len(assets)} endpoint parse edildi")
        return assets

    # ─── OpenAPI 3.0 Parser ───────────────────────────────────────────────
    def _parse_openapi3(self, data: dict, base_url: str = None) -> List[ReconAsset]:
        assets = []
        
        # Base URL
        if not base_url:
            servers = data.get("servers", [])
            if servers:
                base_url = servers[0].get("url", "")
        
        paths = data.get("paths", {})
        for path, path_data in paths.items():
            for method in ["get", "post", "put", "patch", "delete", "head", "options"]:
                if method not in path_data:
                    continue
                op = path_data[method]
                
                # Parametreler
                params = []
                for p in op.get("parameters", []) + path_data.get("parameters", []):
                    if p.get("name"):
                        params.append(p["name"])
                
                # Request body
                body_fields = []
                rb = op.get("requestBody", {})
                if rb:
                    content = rb.get("content", {})
                    for ct, ct_data in content.items():
                        schema = ct_data.get("schema", {})
                        props = schema.get("properties", {})
                        body_fields.extend(list(props.keys()))

                full_url = (base_url.rstrip("/") + path) if base_url else path
                desc = op.get("summary", op.get("description", ""))
                
                asset = self._make_asset(method.upper(), full_url, params, 
                                          body_fields, desc, "openapi3")
                if asset:
                    assets.append(asset)

        logger.info(f"OpenAPI 3.0: {len(assets)} endpoint parse edildi")
        return assets

    # ─── Swagger 2.0 Parser ──────────────────────────────────────────────
    def _parse_swagger2(self, data: dict, base_url: str = None) -> List[ReconAsset]:
        assets = []
        
        if not base_url:
            host    = data.get("host", "")
            schemes = data.get("schemes", ["https"])
            base    = data.get("basePath", "/")
            if host:
                base_url = f"{schemes[0]}://{host}{base}"

        paths = data.get("paths", {})
        for path, path_data in paths.items():
            for method in ["get", "post", "put", "patch", "delete"]:
                if method not in path_data:
                    continue
                op = path_data[method]
                
                params = []
                body_fields = []
                for p in op.get("parameters", []):
                    if p.get("in") == "body":
                        schema = p.get("schema", {})
                        body_fields.extend(list(schema.get("properties", {}).keys()))
                    elif p.get("name"):
                        params.append(p["name"])

                full_url = (base_url.rstrip("/") + path) if base_url else path
                desc = op.get("summary", "")
                
                asset = self._make_asset(method.upper(), full_url, params,
                                          body_fields, desc, "swagger2")
                if asset:
                    assets.append(asset)

        logger.info(f"Swagger 2.0: {len(assets)} endpoint parse edildi")
        return assets

    def _make_asset(self, method: str, url: str, params: List[str],
                     body_fields: List[str], description: str, 
                     source: str) -> Optional[ReconAsset]:
        """Asset oluştur ve skorla."""
        if not url or url.startswith("{"):
            return None
        
        try:
            parsed = urlparse(url)
            domain = parsed.netloc or "unknown"
        except Exception:
            return None

        asset = ReconAsset(
            asset_type=AssetType.API_ROUTE,
            value=url,
            domain=domain,
            source=f"collection:{source}",
            parameters=params + body_fields,
            http_methods=[method],
            is_api=True,
        )
        
        # Risk tag'leri
        path_lower = url.lower()
        tags = [f"method:{method}", "collection-imported"]
        
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            tags.append("write-operation")
        if any(w in path_lower for w in ["admin", "internal", "debug", "secret"]):
            tags.append("sensitive-path")
        if any(p.lower() in ("token","key","secret","password","auth") for p in params+body_fields):
            tags.append("credential-param")
        
        asset.tags = tags
        return asset


class AuthenticatedScanner:
    """
    API isteklerine auth header otomatik enjekte eder.
    --auth-token veya --header ile verilir.
    """

    def __init__(self, auth_token: str = None, extra_headers: Dict[str, str] = None):
        self.auth_token    = auth_token
        self.extra_headers = extra_headers or {}

    def build_headers(self, base_headers: Dict = None) -> Dict[str, str]:
        headers = dict(base_headers or {})
        
        # Auth token enjeksiyon
        if self.auth_token:
            # JWT mi?
            if self.auth_token.startswith("eyJ"):
                headers["Authorization"] = f"Bearer {self.auth_token}"
            # API key formatı?
            elif ":" in self.auth_token:
                import base64
                encoded = base64.b64encode(self.auth_token.encode()).decode()
                headers["Authorization"] = f"Basic {encoded}"
            else:
                headers["Authorization"] = f"Bearer {self.auth_token}"
                headers["X-API-Key"]     = self.auth_token
                headers["Api-Key"]       = self.auth_token

        headers.update(self.extra_headers)
        return headers

    def session_kwargs(self) -> Dict:
        """aiohttp ClientSession için hazır header dict."""
        return {"headers": self.build_headers({
            "User-Agent":   "ReconCopilot/3.0 (Security Research)",
            "Accept":       "application/json",
            "Content-Type": "application/json",
        })}


class APISchemaDiscovery:
    """
    API schema/doc endpoint'lerini async olarak keşfeder.
    /swagger.json, /openapi.yaml, /graphql introspection vs.
    """

    def __init__(self, auth_scanner: AuthenticatedScanner = None):
        self.auth   = auth_scanner or AuthenticatedScanner()
        self.timeout = aiohttp.ClientTimeout(total=8)

    async def discover(self, base_url: str) -> List[SchemaFinding]:
        """Base URL'deki tüm schema path'lerini tara."""
        base = base_url.rstrip("/")
        
        # URL listesi
        urls_to_check = [(base + path, path, desc, sev) 
                         for path, desc, sev in SCHEMA_PATHS]

        sem = asyncio.Semaphore(15)
        findings = []

        conn = aiohttp.TCPConnector(ssl=False, limit=20)
        async with aiohttp.ClientSession(
            timeout=self.timeout,
            connector=conn,
            **self.auth.session_kwargs()
        ) as session:
            tasks = [
                self._check_path(session, sem, url, path, desc, sev)
                for url, path, desc, sev in urls_to_check
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        for r in results:
            if isinstance(r, SchemaFinding):
                findings.append(r)

        # GraphQL introspection — ayrı
        gql_finding = await self._check_graphql(base)
        if gql_finding:
            findings.append(gql_finding)

        logger.info(f"Schema discovery: {len(findings)} endpoint bulundu")
        return findings

    async def _check_path(self, session, sem, url, path, desc, severity) -> Optional[SchemaFinding]:
        async with sem:
            try:
                async with session.get(url, allow_redirects=True) as r:
                    if r.status not in (200, 201):
                        return None
                    
                    ct = r.headers.get("content-type", "")
                    text = await r.text(errors="ignore")
                    preview = text[:300].strip()

                    # Gerçekten API doc mu?
                    is_doc = any([
                        "swagger" in text[:500].lower(),
                        "openapi" in text[:500].lower(),
                        '"paths"' in text[:500],
                        '"info"' in text[:200],
                        "graphql" in text[:200].lower(),
                    ])

                    if not is_doc and len(text) < 50:
                        return None

                    # Schema'dan endpoint çıkar
                    extracted = []
                    ep_count = 0
                    try:
                        data = json.loads(text)
                        paths = data.get("paths", {})
                        ep_count = len(paths)
                        parser = PostmanOpenAPIParser()
                        base = url.replace(path, "")
                        if data.get("openapi", "").startswith("3."):
                            extracted = parser._parse_openapi3(data, base)
                        elif data.get("swagger", "").startswith("2."):
                            extracted = parser._parse_swagger2(data, base)
                    except Exception:
                        pass

                    schema_type = (
                        "graphql" if "/graphql" in path or "/graphiql" in path
                        else "openapi3" if "openapi" in path
                        else "swagger" if "swagger" in path
                        else "other"
                    )

                    return SchemaFinding(
                        url=url,
                        path=path,
                        schema_type=schema_type,
                        description=desc,
                        severity=severity,
                        status_code=r.status,
                        content_preview=preview[:200],
                        endpoints_found=ep_count or len(extracted),
                        extracted_assets=extracted,
                    )

            except (aiohttp.ClientError, asyncio.TimeoutError):
                return None
            except Exception as e:
                logger.debug(f"Schema check error {url}: {e}")
                return None

    async def _check_graphql(self, base_url: str) -> Optional[SchemaFinding]:
        """GraphQL introspection kontrolü."""
        for path in ["/graphql", "/api/graphql", "/v1/graphql", "/graph"]:
            url = base_url + path
            try:
                headers = self.auth.build_headers({
                    "Content-Type": "application/json",
                    "User-Agent":   "ReconCopilot/3.0",
                })
                async with aiohttp.ClientSession(
                    timeout=self.timeout,
                    connector=aiohttp.TCPConnector(ssl=False),
                    headers=headers,
                ) as session:
                    async with session.post(url, data=GQL_INTROSPECTION) as r:
                        if r.status not in (200, 201):
                            continue
                        data = await r.json(content_type=None)
                        if "data" in data and data["data"] and "__schema" in data["data"]:
                            schema = data["data"]["__schema"]
                            types = schema.get("types", [])
                            user_types = [t for t in types if not t["name"].startswith("__")]
                            return SchemaFinding(
                                url=url,
                                path=path,
                                schema_type="graphql",
                                description="GraphQL Introspection — tüm şema açık",
                                severity="critical",
                                status_code=r.status,
                                content_preview=f"Types: {', '.join(t['name'] for t in user_types[:10])}",
                                endpoints_found=len(user_types),
                            )
            except Exception:
                continue
        return None

    def format_terminal(self, findings: List[SchemaFinding], colors) -> str:
        C = colors
        if not findings:
            return f"  {C.GRN}✓{C.RST} API schema discovery tamamlandı — açık doc bulunamadı\n"

        sev_color = {
            "critical": C.RED + C.BOLD,
            "high":     C.ORG + C.BOLD,
            "medium":   C.YLW,
            "low":      C.CYN,
        }
        lines = [f"\n  {C.RED}{C.BOLD}⚠ CRITICAL INFORMATION DISCLOSURE — {len(findings)} API doc bulundu!{C.RST}\n"]

        for f in findings:
            sc = sev_color.get(f.severity, C.DIM)
            lines.append(f"  {sc}[{f.severity.upper()}] {f.description}{C.RST}")
            lines.append(f"  {C.CYN}{f.url}{C.RST}")
            if f.endpoints_found:
                lines.append(f"  {C.YLW}→ {f.endpoints_found} endpoint tespit edildi{C.RST}")
            if f.content_preview:
                lines.append(f"  {C.DIM}{f.content_preview[:100]}{C.RST}")
            lines.append("")

        return "\n".join(lines)

    def format_markdown(self, findings: List[SchemaFinding]) -> str:
        if not findings:
            return "## 🔍 API Schema Discovery\n\n✅ Açık API doc bulunamadı.\n"

        lines = [
            "## 🔍 API Schema Discovery — CRITICAL INFORMATION DISCLOSURE\n",
            f"**{len(findings)} açık API dokümantasyonu bulundu!**\n",
        ]
        for f in findings:
            icon = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🔵"}.get(f.severity,"⚪")
            lines += [
                f"### {icon} `{f.url}`",
                f"- **Tip:** {f.schema_type}",
                f"- **Risk:** {f.severity.upper()}",
                f"- **Endpoint sayısı:** {f.endpoints_found}",
                f"- **Açıklama:** {f.description}",
            ]
            if f.content_preview:
                lines.append(f"- **Önizleme:** `{f.content_preview[:150]}`")
            lines.append("")

        return "\n".join(lines)
