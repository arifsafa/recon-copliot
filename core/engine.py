"""
core/engine.py — Recon Copilot v3 Engine
JS Secret Finder + Subdomain Permutation + SQLite Persistence entegre edildi.
"""

import asyncio
import logging
import json
from datetime import datetime
from pathlib import Path

from core.config import ReconConfig
from core.models import ScanSession, RiskLevel
from modules.collector import ReconCollector
from modules.normalizer import Normalizer
from modules.prioritizer import Prioritizer
from ml.local_ai import HybridAIAnalyst

logger = logging.getLogger(__name__)


class ReconEngine:

    def __init__(self, config: ReconConfig):
        self.config      = config
        self.collector   = ReconCollector(config)
        self.normalizer  = Normalizer(config)
        self.prioritizer = Prioritizer(config)
        self.analyst     = HybridAIAnalyst(config)

        # Yeni modüller
        from modules.js_secrets import JSSecretFinder
        from modules.subdomain_permutation import SubdomainPermutator
        from modules.persistence import PersistenceEngine

        self.js_finder   = JSSecretFinder(config)
        self.permutator  = SubdomainPermutator(config)
        self.db          = PersistenceEngine()

    async def run(self, progress_cb=None) -> ScanSession:
        def progress(phase, pct):
            if progress_cb:
                progress_cb(phase, pct)

        session = ScanSession(
            session_id   = self.config.session_id,
            targets      = self.config.targets,
            scope_patterns = self.config.scope_patterns,
            demo_mode    = self.config.demo_mode,
            program_name = self.config.program_name,
        )

        # DB'ye scan başlangıcını kaydet
        for target in self.config.targets:
            self.db.save_scan_start(session.session_id, target)

        # ── Phase 1: Collect ──────────────────────────────────────────────────
        progress("Subdomainler, URL'ler ve JS dosyaları toplanıyor", 5)
        raw = await self._safe(self.collector.run, [])
        logger.info(f"Toplanan ham asset: {len(raw)}")

        # ── Phase 2: Normalize ────────────────────────────────────────────────
        progress("Normalizasyon ve deduplication", 25)
        normalized = self._safe_sync(self.normalizer.run, raw, raw)

        # ── Phase 3: ML Scoring ───────────────────────────────────────────────
        progress("ML skorlama ve önceliklendirme", 45)
        scored = self._safe_sync(self.prioritizer.run, normalized, normalized)
        top = scored[:self.config.top_n]

        session.assets      = normalized
        session.prioritized = top

        # ── Phase 4: JS Secret Finder ─────────────────────────────────────────
        session.js_secrets  = []
        session.secret_diffs = []
        if not getattr(self.config, 'skip_js_secrets', False) and not self.config.demo_mode:
            progress("JS dosyaları secret/token için taranıyor", 58)
            try:
                secrets = await self.js_finder.scan_assets(normalized)
                session.js_secrets = secrets
                if secrets:
                    domain = self.config.targets[0] if self.config.targets else "unknown"
                    session.secret_diffs = self.db.save_secrets(
                        session.session_id, domain, secrets
                    )
                logger.info(f"JS Secrets: {len(secrets)} bulgu")
            except Exception as e:
                logger.warning(f"JS Secret Finder hatası: {e}")

        # ── Phase 5: Subdomain Permutation ────────────────────────────────────
        session.permutation_results = []
        session.permutation_diffs   = []
        if not getattr(self.config, 'skip_permutation', False) and not self.config.demo_mode:
            progress("Subdomain permutation (DNS çözümlemesi)", 68)
            try:
                from core.models import AssetType
                found_subs = [
                    a.value for a in normalized
                    if a.asset_type == AssetType.SUBDOMAIN
                ]
                if found_subs and self.config.targets:
                    domain = self.config.targets[0]
                    perm_results = await self.permutator.run(domain, found_subs)
                    session.permutation_results = perm_results
                    if perm_results:
                        session.permutation_diffs = self.db.save_permutations(
                            session.session_id, domain, perm_results
                        )
                    logger.info(f"Permutation: {len(perm_results)} yeni subdomain")
            except Exception as e:
                logger.warning(f"Permutation hatası: {e}")

        # ── Phase 6: AI Analysis ──────────────────────────────────────────────
        if not self.config.skip_ai:
            progress("AI analizi (Local ML + opsiyonel Claude)", 78)
            try:
                session = await self.analyst.analyze(session)
            except Exception as e:
                logger.warning(f"AI analizi hatası: {e}")

        # ── Phase 7: SQLite Persistence & Diff ────────────────────────────────
        progress("SQLite'a kaydediliyor ve diff hesaplanıyor", 92)
        session.asset_diffs = []
        try:
            if self.config.targets:
                domain = self.config.targets[0]
                diffs = self.db.save_assets_and_diff(
                    session.session_id, domain, normalized
                )
                session.asset_diffs = diffs
                self.db.save_scan_end(
                    session.session_id,
                    len(normalized),
                    {}  # risk_counts sonradan hesaplanıyor
                )
                logger.info(f"DB: {len(diffs)} yeni asset diff kaydedildi")
        except Exception as e:
            logger.warning(f"DB kayıt hatası: {e}")

        # Finalize
        session.compute_stats()
        progress("Tamamlandı", 100)
        self._save_session(session)
        return session

    async def _safe(self, coro_fn, default):
        try:
            return await coro_fn()
        except Exception as e:
            logger.error(f"{coro_fn.__name__} hatası: {e}")
            return default

    def _safe_sync(self, fn, arg, default):
        try:
            return fn(arg)
        except Exception as e:
            logger.error(f"{fn.__name__} hatası: {e}")
            return default

    def _save_session(self, session: ScanSession):
        try:
            out = self.config.output_path
            out.mkdir(parents=True, exist_ok=True)

            def asset_dict(a):
                return {
                    "url": a.value, "type": a.asset_type.value,
                    "domain": a.domain, "source": a.source,
                    "score": a.score, "risk_level": a.risk_level.value,
                    "bounty_potential": a.bounty_potential,
                    "score_breakdown": a.score_breakdown,
                    "tags": a.tags, "likely_vulns": a.likely_vulns,
                    "status_code": a.status_code, "tech_stack": a.tech_names,
                    "parameters": a.parameters, "parameter_types": a.parameter_types,
                    "cors_misconfigured": a.cors_misconfigured,
                    "js_endpoints": a.js_endpoints,
                    "ai_summary": a.ai_summary,
                    "ai_suggestions": a.ai_suggestions,
                    "ai_payloads": a.ai_payloads,
                }

            def secret_dict(s):
                return {
                    "js_url": s.js_url, "type": s.secret_type,
                    "value": s.matched_value, "severity": s.severity,
                    "line": s.line_number, "bounty": s.bounty_note,
                    "confidence": s.confidence,
                }

            def perm_dict(p):
                return {
                    "subdomain": p.subdomain, "ip": p.ip,
                    "is_new": p.is_new,
                }

            def diff_dict(d):
                return {
                    "url": d.asset_url, "type": d.change_type,
                    "severity": d.severity, "details": d.details,
                    "first_seen": d.first_seen,
                }

            js_secrets   = getattr(session, 'js_secrets', [])
            perm_results = getattr(session, 'permutation_results', [])
            asset_diffs  = getattr(session, 'asset_diffs', [])
            secret_diffs = getattr(session, 'secret_diffs', [])
            perm_diffs   = getattr(session, 'permutation_diffs', [])
            all_diffs    = asset_diffs + secret_diffs + perm_diffs

            data = {
                "meta": {
                    "tool": "Recon Copilot v3",
                    "session_id": session.session_id,
                    "started_at": session.started_at,
                    "finished_at": session.finished_at,
                    "targets": session.targets,
                    "program": session.program_name,
                    "ai_mode": "claude+local" if self.config.has_api_key else "local-ml-only",
                },
                "stats": {
                    "total_assets": len(session.assets),
                    "risk_counts": session.risk_counts,
                    "avg_score": session.avg_score,
                    "max_score": session.max_score,
                    "js_secrets_found": len(js_secrets),
                    "new_subdomains_via_permutation": len(perm_results),
                    "new_assets_vs_last_scan": len(all_diffs),
                },
                "ai_analysis": {
                    "summary": session.ai_summary,
                    "attack_surface": session.ai_attack_surface,
                    "quick_wins": session.ai_quick_wins,
                    "recommendations": session.ai_recommendations,
                },
                "new_assets_diff": [diff_dict(d) for d in all_diffs],
                "js_secrets": [secret_dict(s) for s in js_secrets],
                "permutation_results": [perm_dict(p) for p in perm_results],
                "prioritized": [asset_dict(a) for a in session.prioritized],
                "all_assets":  [asset_dict(a) for a in session.assets],
            }

            (out / "recon.json").write_text(
                json.dumps(data, indent=2, ensure_ascii=False)
            )
        except Exception as e:
            logger.debug(f"Session kayıt hatası: {e}")
