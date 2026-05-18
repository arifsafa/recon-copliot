"""
modules/graphql_scanner.py — Recon Copilot v3 GraphQL Tarayıcı
===============================================================
GraphQL endpoint tespiti, introspection kontrolü, şema haritalama.
Çıktı: schema + test komutları. Aktif exploitation yapmaz.
"""

import asyncio
import aiohttp
import json
import logging
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

INTROSPECTION_QUERY = """
{
  __schema {
    queryType { name }
    mutationType { name }
    types {
      name
      kind
      fields {
        name
        type { name kind ofType { name kind } }
        args { name type { name kind ofType { name kind } } }
      }
    }
  }
}
"""

# Yaygın GraphQL endpoint yolları
GQL_PATHS = [
    "/graphql", "/graphiql", "/api/graphql", "/api/v1/graphql",
    "/api/v2/graphql", "/gql", "/query", "/v1/graphql", "/v2/graphql",
    "/graph", "/graphql/console", "/graphql/playground",
    "/api/graphql/v1", "/app/graphql",
]

# Yüksek değerli field isimleri (IDOR/Auth bypass için)
SENSITIVE_FIELDS = [
    "password", "token", "secret", "key", "email", "phone",
    "role", "admin", "permission", "credit_card", "ssn",
    "address", "private", "internal", "salary", "balance",
    "delete", "reset", "impersonate", "sudo", "bypass",
]


@dataclass
class GraphQLFinding:
    endpoint: str
    introspection_enabled: bool
    query_count: int = 0
    mutation_count: int = 0
    sensitive_fields: List[str] = field(default_factory=list)
    dangerous_mutations: List[str] = field(default_factory=list)
    schema_summary: Dict = field(default_factory=dict)
    test_queries: List[str] = field(default_factory=list)
    severity: str = "medium"
    bounty_note: str = ""


class GraphQLScanner:
    """GraphQL endpoint'leri tara ve şemayı analiz et."""

    def __init__(self, config):
        self.config = config
        self.timeout = aiohttp.ClientTimeout(total=10)
        self.headers = {
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (compatible; ReconCopilot/3.0)",
        }

    async def scan_all(self, assets: list, domain: str) -> List[GraphQLFinding]:
        """Tüm asset'lerde GraphQL endpoint ara."""
        findings = []

        # Bilinen asset'lerdeki GQL endpoint'leri
        gql_assets = [
            a for a in assets
            if any(p in a.value.lower() for p in ["/graphql", "/gql", "graphql"])
        ]

        # Ek GQL path'leri keşfet
        from urllib.parse import urlparse
        seen_bases = set()
        for a in assets:
            parsed = urlparse(a.value)
            base = f"{parsed.scheme}://{parsed.netloc}"
            seen_bases.add(base)

        extra_urls = [
            f"{base}{path}"
            for base in list(seen_bases)[:5]
            for path in GQL_PATHS
        ]

        all_gql_urls = list({a.value for a in gql_assets} | set(extra_urls))

        sem = asyncio.Semaphore(5)
        async with aiohttp.ClientSession(
            timeout=self.timeout,
            headers=self.headers,
            connector=aiohttp.TCPConnector(ssl=False),
        ) as session:
            tasks = [self._probe(session, sem, url) for url in all_gql_urls[:30]]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        for r in results:
            if isinstance(r, GraphQLFinding):
                findings.append(r)

        logger.info(f"GraphQL: {len(findings)} endpoint bulundu")
        return findings

    async def _probe(self, session, sem, url) -> Optional[GraphQLFinding]:
        async with sem:
            try:
                # Introspection dene
                payload = {"query": INTROSPECTION_QUERY}
                async with session.post(url, json=payload) as resp:
                    if resp.status not in (200, 400, 401, 403):
                        return None
                    try:
                        data = await resp.json(content_type=None)
                    except Exception:
                        return None

                    if "data" in data and data["data"] and "__schema" in data["data"]:
                        schema = data["data"]["__schema"]
                        return self._analyze_schema(url, schema, introspection=True)
                    elif "errors" in data:
                        # Endpoint var ama introspection kapalı
                        error_msg = str(data["errors"])
                        if "introspection" in error_msg.lower() or "disabled" in error_msg.lower():
                            return GraphQLFinding(
                                endpoint=url,
                                introspection_enabled=False,
                                severity="low",
                                bounty_note="GraphQL endpoint mevcut, introspection kapalı. Field guessing dene.",
                                test_queries=[
                                    f'# Field guessing (introspection kapalı):\ncurl -s -X POST {url} \\\n  -H "Content-Type: application/json" \\\n  -d \'{{"query":"{{user{{id email role password}}}}"}}\'',
                                ]
                            )
            except (aiohttp.ClientError, asyncio.TimeoutError):
                pass
            return None

    def _analyze_schema(self, url: str, schema: dict, introspection: bool) -> GraphQLFinding:
        """GraphQL şemasını analiz et."""
        types = schema.get("types", [])
        query_type = schema.get("queryType", {}).get("name", "Query")
        mutation_type = schema.get("mutationType", {})

        queries, mutations, sensitive, dangerous = [], [], [], []

        for t in types:
            if t.get("name", "").startswith("__"):
                continue
            fields = t.get("fields") or []
            name = t.get("name", "")

            if name == query_type:
                queries = [f.get("name", "") for f in fields]
            elif mutation_type and name == mutation_type.get("name"):
                mutations = [f.get("name", "") for f in fields]

            # Hassas field tespiti
            for f in fields:
                fname = f.get("name", "").lower()
                if any(s in fname for s in SENSITIVE_FIELDS):
                    sensitive.append(f"{name}.{f.get('name')}")

        # Tehlikeli mutation'lar
        dangerous_keywords = ["delete", "remove", "update", "create", "admin", "reset", "impersonate"]
        dangerous = [m for m in mutations if any(k in m.lower() for k in dangerous_keywords)]

        severity = "critical" if (introspection and dangerous) else "high" if introspection else "medium"
        bounty = (
            "$1,000–$5,000+ (introspection + tehlikeli mutations)" if dangerous
            else "$500–$3,000 (introspection açık)" if introspection
            else "$100–$500 (endpoint tespit)"
        )

        # Test sorguları üret
        intro_cmd = (
            "# Introspection:\n"
            "curl -s -X POST " + url + " \\\n"
            '  -H "Content-Type: application/json" \\\n'
            "  -d '{\"query\":\"{__schema{types{name fields{name}}}}}\"}' | python3 -m json.tool"
        )
        test_queries = [intro_cmd]

        if queries:
            q = queries[0]
            idor_cmd = (
                "# IDOR testi — " + q + ":\n"
                "curl -s -X POST " + url + " \\\n"
                '  -H \"Content-Type: application/json\" \\\n'
                '  -H \"Authorization: Bearer YOUR_TOKEN\" \\\n'
                "  -d '{\"query\": \"{" + q + "(id:2){id email role}}\"}' | jq ."
            )
            test_queries.append(idor_cmd)
        if dangerous:
            d = dangerous[0]
            test_queries.append(
                f'# Tehlikeli mutation — {d}:\n# Burp Suite ile intercept edip parameters\'i manipüle et'
            )

        return GraphQLFinding(
            endpoint=url,
            introspection_enabled=introspection,
            query_count=len(queries),
            mutation_count=len(mutations),
            sensitive_fields=sensitive[:10],
            dangerous_mutations=dangerous[:5],
            schema_summary={
                "queries": queries[:10],
                "mutations": mutations[:10],
            },
            test_queries=test_queries,
            severity=severity,
            bounty_note=bounty,
        )

    def format_terminal(self, findings: List[GraphQLFinding], colors) -> str:
        C = colors
        if not findings:
            return f"  {C.GRN}✓{C.RST} GraphQL endpoint bulunamadı\n"

        lines = [f"\n  {C.BOLD}GraphQL — {len(findings)} endpoint{C.RST}\n"]
        for f in findings:
            icon  = C.RED + C.BOLD if f.introspection_enabled else C.YLW
            badge = "🔴 İNTROSPECTION AÇIK" if f.introspection_enabled else "🟡 Endpoint mevcut"
            lines.append(f"  {icon}[{badge}]{C.RST}")
            lines.append(f"     {C.CYN}{f.endpoint}{C.RST}")
            lines.append(f"     {C.DIM}Queries: {f.query_count} | Mutations: {f.mutation_count}{C.RST}")
            if f.dangerous_mutations:
                lines.append(f"     {C.RED}⚠ Tehlikeli mutations: {', '.join(f.dangerous_mutations[:3])}{C.RST}")
            if f.sensitive_fields:
                lines.append(f"     {C.YLW}Hassas field'lar: {', '.join(f.sensitive_fields[:4])}{C.RST}")
            lines.append(f"     {C.GRN}💰 {f.bounty_note}{C.RST}\n")
        return '\n'.join(lines)

    def format_markdown(self, findings: List[GraphQLFinding]) -> str:
        if not findings:
            return "## ◈ GraphQL Tarama\n\n✅ GraphQL endpoint bulunamadı.\n"
        lines = ["## ◈ GraphQL Tarama\n", f"**{len(findings)} endpoint bulundu**\n"]
        for f in findings:
            icon = "🔴" if f.introspection_enabled else "🟡"
            lines += [
                f"### {icon} `{f.endpoint}`",
                f"- **Introspection:** {'AÇIK ⚠️' if f.introspection_enabled else 'Kapalı'}",
                f"- **Queries:** {f.query_count} | **Mutations:** {f.mutation_count}",
                f"- **Bounty:** {f.bounty_note}",
            ]
            if f.dangerous_mutations:
                lines.append(f"- **⚠ Tehlikeli Mutations:** `{', '.join(f.dangerous_mutations)}`")
            if f.sensitive_fields:
                lines.append(f"- **Hassas Field'lar:** `{', '.join(f.sensitive_fields[:6])}`")
            if f.test_queries:
                lines += ["", "**Test Komutları:**"]
                for q in f.test_queries:
                    lines.append(f"```bash\n{q}\n```")
            lines.append("")
        return "\n".join(lines)
