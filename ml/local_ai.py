"""
ml/local_ai.py — Recon Copilot v3 Local AI Engine
====================================================
100% offline intelligence. No API key needed.

Uses:
  - VulnPattern knowledge base (500+ patterns)
  - ML feature scoring
  - Heuristic attack chain detection
  - Real payload generation
  - Report-ready output

When API key IS available → passes to Claude for enhanced analysis.
When no key → this engine runs standalone and produces near-identical output.
"""

import logging
import re
from typing import List, Dict, Optional, Tuple
from urllib.parse import urlparse

from ml.knowledge_base import get_vulns_for_asset, VULN_PATTERNS, VulnPattern, TECH_VULN_MAP
from core.models import ReconAsset, ScanSession, RiskLevel

logger = logging.getLogger(__name__)


class LocalAIEngine:
    """
    Local intelligence engine that replaces Claude API when no key is present.
    Produces the same output format as the API analyst.
    """

    def analyze_session(self, session: ScanSession) -> ScanSession:
        """Full session analysis — enriches with summaries, recommendations, quick wins."""
        if not session.prioritized:
            return session

        assets = session.prioritized
        domain = session.targets[0] if session.targets else "target"

        # Collect intelligence
        all_tech  = set()
        all_vulns = set()
        all_tags  = set()
        for a in assets:
            all_tech.update(a.tech_names or [])
            all_vulns.update(a.likely_vulns or [])
            all_tags.update(a.tags or [])

        critical = [a for a in assets if a.risk_level == RiskLevel.CRITICAL]
        high     = [a for a in assets if a.risk_level == RiskLevel.HIGH]

        # Per-asset enrichment (top 10)
        for asset in assets[:10]:
            self._enrich_asset(asset)

        # Session-level analysis
        session.ai_summary = self._build_summary(domain, session, all_tech, all_tags, all_vulns)
        session.ai_attack_surface = self._attack_surface_rating(session)
        session.ai_recommendations = self._build_recommendations(all_tags, all_tech, all_vulns, assets)
        session.ai_quick_wins = self._build_quick_wins(all_tags, all_tech, domain, assets)

        return session

    def _enrich_asset(self, asset: ReconAsset):
        """Add AI-quality analysis to a single asset using knowledge base."""
        # Get matched vuln patterns
        patterns = get_vulns_for_asset(
            url=asset.value,
            params=asset.parameters or [],
            tech=asset.tech_names or [],
            tags=asset.tags or [],
        )

        if not patterns:
            # Fallback generic analysis
            asset.ai_summary = self._generic_summary(asset)
            asset.ai_suggestions = self._generic_steps(asset)
            asset.ai_payloads = []
            asset.bounty_potential = self._estimate_bounty_local(asset)
            return

        # Pick highest-severity pattern as primary
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        patterns.sort(key=lambda p: sev_order.get(p.severity, 9))
        primary = patterns[0]

        # Build output
        asset.ai_summary = self._build_asset_summary(asset, primary, patterns)
        asset.ai_suggestions = self._build_test_steps(asset, primary, patterns)
        asset.ai_payloads = primary.payloads[:4]
        asset.likely_vulns = list(dict.fromkeys(
            [p.name for p in patterns] + (asset.likely_vulns or [])
        ))[:6]
        asset.bounty_potential = primary.bounty_range

        # Add vuln-specific tags
        for p in patterns:
            asset.tags = list(set(asset.tags or []) | {p.id.lower()})

    def _build_asset_summary(self, asset: ReconAsset, primary: VulnPattern, all_patterns: List[VulnPattern]) -> str:
        path = urlparse(asset.value).path
        status_note = f"(HTTP {asset.status_code})" if asset.status_code else ""
        tech_note = f"[{', '.join(asset.tech_names[:2])}]" if asset.tech_names else ""

        multi = f" + {len(all_patterns)-1} more vuln types" if len(all_patterns) > 1 else ""
        return (
            f"{primary.name}{multi} — {path} {status_note} {tech_note}. "
            f"CVSS {primary.cvss_score} ({primary.severity.upper()}). "
            f"Bounty potential: {primary.bounty_range}"
        ).strip()

    def _build_test_steps(self, asset: ReconAsset, primary: VulnPattern, all_patterns: List[VulnPattern]) -> List[str]:
        steps = list(primary.test_steps)  # Copy

        # Add parameter-specific steps
        if asset.parameters:
            interesting = [p for p in asset.parameters
                         if p.lower() in {"id", "user_id", "url", "cmd", "file", "redirect", "token", "role", "query", "search"}]
            if interesting:
                steps.append(f"Focus on these parameters first: {', '.join(interesting[:5])}")

        # Add tech-specific steps
        for t in (asset.tech_names or []):
            if t in TECH_VULN_MAP:
                extra_ids = TECH_VULN_MAP[t]
                for vid in extra_ids[:1]:
                    if vid in VULN_PATTERNS and vid != primary.id:
                        extra = VULN_PATTERNS.get(vid)
                        if extra and extra.test_steps:
                            steps.append(f"[{t}] Also try: {extra.test_steps[0]}")

        # Tool recommendation
        if primary.tools:
            steps.append(f"Recommended tool: {primary.tools[0]}")

        return steps[:6]

    def _generic_summary(self, asset: ReconAsset) -> str:
        risk = asset.risk_level.value if asset.risk_level else "UNKNOWN"
        path = urlparse(asset.value).path or "/"
        return (
            f"{risk} priority target — {path} "
            f"(score {asset.score:.0f}/100). "
            f"Test for common vulnerabilities based on endpoint context."
        )

    def _generic_steps(self, asset: ReconAsset) -> List[str]:
        steps = ["Manually browse the endpoint in Burp Suite with Intercept enabled"]
        if asset.parameters:
            steps.append(f"Fuzz parameters with ffuf: {', '.join(asset.parameters[:3])}")
        if asset.status_code == 403:
            steps.append("Try 403 bypass headers: X-Forwarded-For: 127.0.0.1, X-Original-URL: /admin")
        if asset.is_api:
            steps.append("Test API auth: remove Authorization header, change HTTP method")
        steps.append("Run: nuclei -u URL -t vulnerabilities/ -t exposures/")
        return steps

    def _estimate_bounty_local(self, asset: ReconAsset) -> str:
        if asset.risk_level == RiskLevel.CRITICAL: return "$1,000–$10,000+"
        if asset.risk_level == RiskLevel.HIGH:     return "$500–$3,000"
        if asset.risk_level == RiskLevel.MEDIUM:   return "$100–$500"
        return "$50–$200"

    def _build_summary(self, domain: str, session: ScanSession,
                       tech: set, tags: set, vulns: set) -> str:
        from core.models import RiskLevel
        crit = sum(1 for a in session.prioritized if a.risk_level == RiskLevel.CRITICAL)
        high = sum(1 for a in session.prioritized if a.risk_level == RiskLevel.HIGH)
        tech_str = ", ".join(list(tech)[:4]) or "unknown stack"

        rating = "juicy" if crit > 5 else "strong" if crit > 2 else "moderate" if high > 5 else "weak"
        highlights = []
        if "graphql" in str(tags).lower():  highlights.append("GraphQL API exposed")
        if "spring-actuator" in tags:       highlights.append("Spring Actuator accessible")
        if "env-exposure" in tags:          highlights.append(".env file exposed")
        if "git-exposure" in tags:          highlights.append("Git repo exposed")
        if "swagger" in str(tags).lower():  highlights.append("Swagger docs public")
        if "cors-misconfigured" in tags:    highlights.append("CORS misconfigured")
        if "file-upload" in tags:           highlights.append("file upload present")

        hl_str = (", " + ", ".join(highlights[:4])) if highlights else ""
        return (
            f"{domain} shows a {rating} attack surface ({crit} critical, {high} high findings) "
            f"running {tech_str}{hl_str}. "
            f"{'High-value targets identified — prioritize manual testing over automated scanning.' if crit > 0 else 'Focus on parameter fuzzing and auth testing.'}"
        )

    def _attack_surface_rating(self, session: ScanSession) -> str:
        rc = session.risk_counts
        score = rc.get("CRITICAL", 0) * 3 + rc.get("HIGH", 0) * 1.5
        if score > 15: return "juicy"
        if score > 8:  return "strong"
        if score > 3:  return "moderate"
        return "weak"

    def _build_recommendations(self, tags: set, tech: set, vulns: set, assets: List[ReconAsset]) -> List[str]:
        recs = []

        # Pattern-based recommendations
        if "graphql" in str(tags).lower():
            recs.append(
                "GraphQL detected: POST /graphql with {\"query\":\"{__schema{types{name}}}\"} "
                "to check introspection. If schema returns, use InQL Burp plugin to map all mutations and test for IDOR."
            )

        if "spring-actuator" in tags:
            recs.append(
                "Spring Boot Actuator exposed: GET /actuator/env for credentials, "
                "/actuator/heapdump for memory dump (strings heap.bin | grep -i pass), "
                "/actuator/mappings for hidden routes."
            )

        if "env-exposure" in tags:
            recs.append(
                "curl -s https://TARGET/.env | grep -iE 'pass|key|secret|token|db' — "
                "if populated: immediately report, document credentials found, calculate CVSS 9.8."
            )

        if "git-exposure" in tags:
            recs.append(
                "Run: pip install git-dumper && git-dumper https://TARGET/.git ./dump — "
                "then: trufflehog filesystem ./dump --only-verified to find secrets in history."
            )

        if "file-upload" in tags:
            recs.append(
                "Upload bypass sequence: 1) shell.php → 2) shell.php.jpg → 3) shell.phtml → "
                "4) Change Content-Type to image/jpeg + keep .php ext → 5) GIF89a; header + PHP payload. "
                "Find upload path in response and access to trigger execution."
            )

        if "403-bypass-candidate" in tags:
            recs.append(
                "For each 403 endpoint test: X-Forwarded-For:127.0.0.1, X-Original-URL:/admin, "
                "path variants (/admin/ /ADMIN /%2fadmin /admin;/ /admin/..), "
                "Method override: X-HTTP-Method-Override: GET"
            )

        if "cors-misconfigured" in tags:
            recs.append(
                "CORS issue found: test with Origin: https://evil.com and check if reflected. "
                "If Access-Control-Allow-Credentials: true → build PoC that steals session data cross-origin. "
                "Chain with XSS for account takeover."
            )

        if "oauth" in str(tags).lower():
            recs.append(
                "OAuth endpoint: test redirect_uri bypass — try evil.com, legit.com.evil.com, "
                "legit.com@evil.com, https://legit.com/../../callback. "
                "If any redirect to your domain with ?code= → steal auth code."
            )

        if "IDOR" in vulns or "idor_numeric" in str(tags):
            recs.append(
                "IDOR testing: set up Burp Autorize plugin with two accounts, browse as user A with user B's token in header. "
                "Any 200 response that should be forbidden = IDOR. Check numeric IDs, UUIDs from share links."
            )

        if "SQLi" in vulns:
            recs.append(
                "SQLi candidates found: run sqlmap -u 'URL?param=1' --batch --level=2 --risk=2 --dbs. "
                "Manual test: add ' to each param, look for SQL errors. "
                "For blind: 1 AND SLEEP(5)-- (MySQL) or 1; SELECT pg_sleep(5)-- (PostgreSQL)"
            )

        if "SSRF" in vulns:
            recs.append(
                "SSRF parameters found: set up interactsh (free Burp Collaborator alternative) "
                "interactsh-client → get your domain → insert in all URL params. "
                "If DNS callback received → blind SSRF. Then try http://169.254.169.254 for AWS metadata."
            )

        if not recs:
            recs = [
                "Run nuclei against all subdomains: nuclei -l subdomains.txt -t vulnerabilities/ -t exposures/ -t cves/ -c 50",
                "Wordlist fuzz hidden paths: ffuf -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -u https://TARGET/FUZZ -mc 200,403",
                "Check all parameters for XSS with dalfox: dalfox url 'https://TARGET?param=FUZZ'",
                "Test authentication: try removing/modifying JWT tokens on all API endpoints",
            ]

        # Dedup and cap
        seen = set()
        unique = []
        for r in recs:
            key = r[:40]
            if key not in seen:
                seen.add(key)
                unique.append(r)

        return unique[:8]

    def _build_quick_wins(self, tags: set, tech: set, domain: str, assets: List[ReconAsset]) -> List[str]:
        """30-second checks that often yield immediate results."""
        wins = []

        if "env-exposure" in tags:
            wins.append(f"curl -s https://{domain}/.env | head -20  ← 30 seconds, often critical")
        if "git-exposure" in tags:
            wins.append(f"curl -s https://{domain}/.git/config  ← if [core] returns, run git-dumper immediately")
        if "graphql" in str(tags).lower():
            wins.append("GraphQL introspection: open /graphql in browser, send {__schema{types{name}}} ← free API map")
        if "swagger" in str(tags).lower():
            wins.append("Open /swagger.json or /swagger-ui in browser ← import to Burp for instant endpoint map")
        if "spring-actuator" in tags:
            wins.append("Visit /actuator/env in browser ← if data shows, screenshot and report immediately")
        if "cors-misconfigured" in tags:
            wins.append("Run: curl -H 'Origin: https://evil.com' API_URL -I | grep -i access-control ← CORS check")

        # Always include
        wins.append("Check robots.txt and sitemap.xml — often lists hidden paths not in JS/Wayback")
        wins.append("Grep JS files for 'api_key\\|password\\|secret\\|token' — devs leave secrets in bundles")

        return wins[:6]


class HybridAIAnalyst:
    """
    Smart router: uses Claude API when available, falls back to LocalAIEngine.
    Output format is identical — caller never knows which was used.
    """

    def __init__(self, config):
        self.config = config
        self.local_engine = LocalAIEngine()
        self._claude_client = None

    async def analyze(self, session: ScanSession) -> ScanSession:
        """
        Analyze session. Claude if key available, local engine otherwise.
        """
        # Always run local enrichment first (fast, no API cost)
        session = self.local_engine.analyze_session(session)

        # Claude API varsa Claude, yoksa Gemini, ikisi de yoksa local ML
        if not self.config.skip_ai:
            gemini_key = getattr(self.config, 'gemini_key', None)
            if self.config.has_api_key:
                try:
                    session = await self._claude_enhance(session)
                    logger.info("Claude API analizi tamamlandı")
                except Exception as e:
                    logger.warning(f"Claude API hatası ({e}) — Gemini deneniyor")
                    if gemini_key:
                        try:
                            session = await self._gemini_enhance(session)
                            logger.info("Gemini analizi tamamlandı")
                        except Exception as e2:
                            logger.warning(f"Gemini de başarısız ({e2}), local ML kullanılıyor")
            elif gemini_key:
                try:
                    session = await self._gemini_enhance(session)
                    session.ai_mode = "gemini"
                    logger.info("Gemini API analizi tamamlandı")
                except Exception as e:
                    logger.warning(f"Gemini API hatası ({e}), local ML kullanılıyor")
                    session.ai_mode = "local" 

        return session

    async def _claude_enhance(self, session: ScanSession) -> ScanSession:
        """Enhance local analysis with Claude API insights."""
        import asyncio
        try:
            import anthropic
        except ImportError:
            raise ImportError("pip install anthropic")

        client = anthropic.Anthropic(api_key=self.config.api_key)

        # Build compact context for Claude
        top_assets = []
        for a in session.prioritized[:12]:
            top_assets.append({
                "url": a.value,
                "score": a.score,
                "risk": a.risk_level.value,
                "vulns": a.likely_vulns[:3],
                "tech": a.tech_names[:3],
                "tags": a.tags[:5],
                "bounty": a.bounty_potential,
                "local_summary": a.ai_summary,
            })

        import json
        prompt = f"""You are an elite bug bounty hunter. Review this recon data and improve the analysis.

PROGRAM: {session.program_name or session.targets[0] if session.targets else 'Unknown'}
LOCAL AI ALREADY FOUND: {json.dumps({'summary': session.ai_summary, 'quick_wins': session.ai_quick_wins[:3]}, indent=2)}

TOP ASSETS (local scoring already applied):
{json.dumps(top_assets, indent=2)}

Your job: 
1. Identify attack chains (e.g., SSRF → IDOR → account takeover)
2. Point out what the local AI missed
3. Give 3 high-impact testing recommendations the local AI didn't mention
4. Identify the single highest-payout target and exact exploit path

Respond ONLY as JSON:
{{
  "enhanced_summary": "2 sentences, focus on what local AI missed",
  "attack_chains": ["chain 1", "chain 2"],
  "missed_by_local": ["thing 1", "thing 2"],
  "top_3_recommendations": ["rec 1", "rec 2", "rec 3"],
  "highest_payout": {{"url": "url", "vuln": "vuln", "approach": "exact steps", "estimated": "$X"}}
}}"""

        loop = asyncio.get_event_loop()
        resp = await loop.run_in_executor(None, lambda: client.messages.create(
            model=self.config.ai_model,
            max_tokens=1500,
            system="You are an elite bug bounty hunter. Respond only in valid JSON. No markdown fences.",
            messages=[{"role": "user", "content": prompt}],
        ))

        import json
        raw = resp.content[0].text.strip().lstrip("```json").lstrip("```").rstrip("```").strip()
        data = json.loads(raw)

        # Merge Claude insights with local analysis
        if data.get("enhanced_summary"):
            session.ai_summary = session.ai_summary + " | " + data["enhanced_summary"]

        # Prepend Claude's recs to local ones
        claude_recs = data.get("top_3_recommendations", [])
        attack_chains = [f"ATTACK CHAIN: {c}" for c in data.get("attack_chains", [])]
        missed = [f"[Claude found] {m}" for m in data.get("missed_by_local", [])]

        session.ai_recommendations = attack_chains + claude_recs + missed + session.ai_recommendations
        session.ai_recommendations = session.ai_recommendations[:10]

        # Add highest payout to quick wins
        hp = data.get("highest_payout", {})
        if hp.get("url"):
            session.ai_quick_wins.insert(0,
                f"HIGHEST PAYOUT: {hp['url']} — {hp.get('vuln')} ({hp.get('estimated','?')}): {hp.get('approach','')[:100]}"
            )

        return session

    async def _gemini_enhance(self, session: ScanSession) -> ScanSession:
        """Google Gemini API ile analiz — Claude yoksa alternatif."""
        import asyncio, json, os
        gemini_key = getattr(self.config, 'gemini_key', None)
        if not gemini_key:
            raise ValueError("GEMINI_KEY yok")

        try:
            import aiohttp
        except ImportError:
            raise ImportError("pip install aiohttp")

        top_assets = []
        for a in session.prioritized[:12]:
            top_assets.append({
                "url": a.value, "score": a.score,
                "risk": a.risk_level.value,
                "vulns": a.likely_vulns[:3],
                "tech": a.tech_names[:3],
                "bounty": a.bounty_potential,
            })

        domain  = session.targets[0] if session.targets else "target"
        prompt  = f"""You are an elite bug bounty hunter. Analyze this recon data.

TARGET: {domain}
TOP FINDINGS: {json.dumps(top_assets, indent=2)}

Respond ONLY as JSON (no markdown):
{{
  "enhanced_summary": "2 sentences on key attack vectors",
  "attack_chains": ["chain 1 (e.g. SSRF->IDOR->ATO)", "chain 2"],
  "top_3_recommendations": ["specific rec 1", "rec 2", "rec 3"],
  "highest_payout": {{"url": "url", "vuln": "type", "approach": "steps", "estimated": "$X"}}
}}"""

        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"gemini-1.5-flash:generateContent?key={gemini_key}"
        )
        payload = {"contents": [{"parts": [{"text": prompt}]}]}

        loop = asyncio.get_event_loop()
        async with aiohttp.ClientSession() as sess:
            async with sess.post(
                url, json=payload,
                timeout=aiohttp.ClientTimeout(total=30)
            ) as resp:
                if resp.status != 200:
                    raise ValueError(f"Gemini HTTP {resp.status}")
                data = await resp.json()

        raw = data["candidates"][0]["content"]["parts"][0]["text"]
        # JSON bloğunu çıkar
        import re
        match = re.search(r'\{.*\}', raw, re.DOTALL)
        if not match:
            raise ValueError("Gemini JSON parse hatası")
        result = json.loads(match.group(0))

        # Sonuçları session'a ekle
        if result.get("enhanced_summary"):
            session.ai_summary = (session.ai_summary or "") + " | " + result["enhanced_summary"]

        chains = [f"⛓ SALDIRI ZİNCİRİ: {c}" for c in result.get("attack_chains", [])]
        recs   = result.get("top_3_recommendations", [])
        session.ai_recommendations = chains + recs + (session.ai_recommendations or [])
        session.ai_recommendations = session.ai_recommendations[:10]

        hp = result.get("highest_payout", {})
        if hp.get("url"):
            win = (
                f"🏆 EN YÜKSEK BOUNTY: {hp['url']} — "
                f"{hp.get('vuln')} ({hp.get('estimated','?')}): "
                f"{hp.get('approach','')[:100]}"
            )
            if session.ai_quick_wins:
                session.ai_quick_wins.insert(0, win)
            else:
                session.ai_quick_wins = [win]

        return session
