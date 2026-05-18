"""
modules/persistence.py — Recon Copilot v3 SQLite Persistence & Diffing
=======================================================================
Tarama sonuçlarını SQLite'a kaydeder.
Önceki taramalarla karşılaştırarak YENİ asset'leri tespit eder.
'CRITICAL NEW ASSET' etiketiyle vurgular.
"""

import sqlite3
import logging
import json
import hashlib
from datetime import datetime
from typing import List, Tuple, Optional
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

DB_PATH = Path("./recon_sessions/recon_copilot.db")


@dataclass
class DiffResult:
    """Önceki taramaya göre değişiklik."""
    asset_url: str
    domain: str
    change_type: str   # new_subdomain / new_port / new_endpoint / secret_found
    severity: str      # critical / high / medium
    first_seen: str
    details: str


class PersistenceEngine:
    """
    SQLite tabanlı kalıcı depolama + diff engine.
    """

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = Path(db_path) if db_path else DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        """Tabloları oluştur."""
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id  TEXT NOT NULL,
                    domain      TEXT NOT NULL,
                    started_at  TEXT NOT NULL,
                    finished_at TEXT,
                    total_assets INTEGER DEFAULT 0,
                    risk_counts TEXT
                );

                CREATE TABLE IF NOT EXISTS assets (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id   TEXT NOT NULL,
                    domain       TEXT NOT NULL,
                    url          TEXT NOT NULL,
                    asset_type   TEXT,
                    score        REAL DEFAULT 0,
                    risk_level   TEXT,
                    status_code  INTEGER,
                    tech_stack   TEXT,
                    parameters   TEXT,
                    likely_vulns TEXT,
                    bounty       TEXT,
                    first_seen   TEXT NOT NULL,
                    last_seen    TEXT NOT NULL,
                    url_hash     TEXT NOT NULL,
                    UNIQUE(url_hash)
                );

                CREATE TABLE IF NOT EXISTS secrets (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id   TEXT NOT NULL,
                    domain       TEXT NOT NULL,
                    js_url       TEXT NOT NULL,
                    secret_type  TEXT NOT NULL,
                    masked_value TEXT,
                    severity     TEXT,
                    bounty_note  TEXT,
                    found_at     TEXT NOT NULL,
                    UNIQUE(js_url, secret_type, masked_value)
                );

                CREATE TABLE IF NOT EXISTS permutations (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id  TEXT NOT NULL,
                    domain      TEXT NOT NULL,
                    subdomain   TEXT NOT NULL,
                    ip          TEXT,
                    found_at    TEXT NOT NULL,
                    UNIQUE(subdomain)
                );

                CREATE TABLE IF NOT EXISTS diff_alerts (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain      TEXT NOT NULL,
                    asset_url   TEXT NOT NULL,
                    change_type TEXT NOT NULL,
                    severity    TEXT,
                    first_seen  TEXT,
                    details     TEXT,
                    notified    INTEGER DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_assets_domain ON assets(domain);
                CREATE INDEX IF NOT EXISTS idx_assets_hash   ON assets(url_hash);
                CREATE INDEX IF NOT EXISTS idx_scans_domain  ON scans(domain);
            """)
        logger.info(f"DB hazır: {self.db_path}")

    # ─── SCAN KAYIT ────────────────────────────────────────────────────────────
    def save_scan_start(self, session_id: str, domain: str) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO scans (session_id, domain, started_at) VALUES (?, ?, ?)",
                (session_id, domain, datetime.now().isoformat())
            )
            return cur.lastrowid

    def save_scan_end(self, session_id: str, total_assets: int, risk_counts: dict):
        with self._connect() as conn:
            conn.execute(
                """UPDATE scans SET finished_at=?, total_assets=?, risk_counts=?
                   WHERE session_id=?""",
                (datetime.now().isoformat(), total_assets,
                 json.dumps(risk_counts), session_id)
            )

    # ─── ASSET KAYIT & DIFF ────────────────────────────────────────────────────
    def save_assets_and_diff(self, session_id: str, domain: str, assets: list) -> List[DiffResult]:
        """
        Asset'leri kaydet ve yeni olanları tespit et.
        Returns: diff listesi (yeni/değişen asset'ler)
        """
        diffs: List[DiffResult] = []
        now = datetime.now().isoformat()

        with self._connect() as conn:
            for asset in assets:
                url_hash = hashlib.sha256(asset.value.lower().encode()).hexdigest()[:16]

                # Daha önce görüldü mü?
                existing = conn.execute(
                    "SELECT * FROM assets WHERE url_hash=?", (url_hash,)
                ).fetchone()

                if existing is None:
                    # YENİ ASSET
                    conn.execute("""
                        INSERT OR IGNORE INTO assets
                        (session_id, domain, url, asset_type, score, risk_level,
                         status_code, tech_stack, parameters, likely_vulns,
                         bounty, first_seen, last_seen, url_hash)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        session_id, domain, asset.value,
                        asset.asset_type.value if hasattr(asset.asset_type, 'value') else str(asset.asset_type),
                        asset.score,
                        asset.risk_level.value if hasattr(asset.risk_level, 'value') else str(asset.risk_level),
                        asset.status_code,
                        json.dumps(asset.tech_names if hasattr(asset, 'tech_names') else []),
                        json.dumps(asset.parameters if hasattr(asset, 'parameters') else []),
                        json.dumps(asset.likely_vulns if hasattr(asset, 'likely_vulns') else []),
                        asset.bounty_potential if hasattr(asset, 'bounty_potential') else "",
                        now, now, url_hash,
                    ))

                    # Risk seviyesine göre diff alert oluştur
                    risk = asset.risk_level.value if hasattr(asset.risk_level, 'value') else "INFO"
                    if risk in ("CRITICAL", "HIGH", "MEDIUM"):
                        diff = DiffResult(
                            asset_url=asset.value,
                            domain=domain,
                            change_type="new_subdomain" if "subdomain" in str(asset.asset_type).lower() else "new_endpoint",
                            severity=risk.lower(),
                            first_seen=now,
                            details=f"Score:{asset.score:.1f} Tech:{','.join(asset.tech_names[:2]) if hasattr(asset,'tech_names') else ''}",
                        )
                        diffs.append(diff)

                        # DB'ye alert kaydet
                        conn.execute("""
                            INSERT OR IGNORE INTO diff_alerts
                            (domain, asset_url, change_type, severity, first_seen, details)
                            VALUES (?,?,?,?,?,?)
                        """, (domain, asset.value, diff.change_type,
                              diff.severity, now, diff.details))
                else:
                    # Güncelle (son görülme zamanı)
                    conn.execute(
                        "UPDATE assets SET last_seen=?, score=?, status_code=? WHERE url_hash=?",
                        (now, asset.score, asset.status_code, url_hash)
                    )

        return diffs

    # ─── SECRET KAYIT ──────────────────────────────────────────────────────────
    def save_secrets(self, session_id: str, domain: str, secrets: list) -> List[DiffResult]:
        """JS secret bulgularını kaydet, yenileri döndür."""
        diffs = []
        now = datetime.now().isoformat()

        with self._connect() as conn:
            for s in secrets:
                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO secrets
                        (session_id, domain, js_url, secret_type, masked_value,
                         severity, bounty_note, found_at)
                        VALUES (?,?,?,?,?,?,?,?)
                    """, (session_id, domain, s.js_url, s.secret_type,
                          s.matched_value, s.severity, s.bounty_note, now))

                    if conn.execute("SELECT changes()").fetchone()[0] > 0:
                        # Gerçekten yeni
                        diffs.append(DiffResult(
                            asset_url=s.js_url,
                            domain=domain,
                            change_type="secret_found",
                            severity=s.severity,
                            first_seen=now,
                            details=f"{s.secret_type}: {s.matched_value}",
                        ))
                except Exception as e:
                    logger.debug(f"Secret save error: {e}")

        return diffs

    # ─── PERMUTATION KAYIT ─────────────────────────────────────────────────────
    def save_permutations(self, session_id: str, domain: str, results: list) -> List[DiffResult]:
        """Permutation sonuçlarını kaydet."""
        diffs = []
        now = datetime.now().isoformat()

        with self._connect() as conn:
            for r in results:
                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO permutations
                        (session_id, domain, subdomain, ip, found_at)
                        VALUES (?,?,?,?,?)
                    """, (session_id, domain, r.subdomain, r.ip, now))

                    if conn.execute("SELECT changes()").fetchone()[0] > 0:
                        diffs.append(DiffResult(
                            asset_url=r.subdomain,
                            domain=domain,
                            change_type="new_subdomain",
                            severity="high",
                            first_seen=now,
                            details=f"IP: {r.ip} (permutation ile keşfedildi)",
                        ))
                except Exception as e:
                    logger.debug(f"Permutation save error: {e}")

        return diffs

    # ─── İSTATİSTİKLER ─────────────────────────────────────────────────────────
    def get_domain_stats(self, domain: str) -> dict:
        """Domain için genel istatistikler."""
        with self._connect() as conn:
            scan_count = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE domain=?", (domain,)
            ).fetchone()[0]

            total_assets = conn.execute(
                "SELECT COUNT(*) FROM assets WHERE domain=?", (domain,)
            ).fetchone()[0]

            total_secrets = conn.execute(
                "SELECT COUNT(*) FROM secrets WHERE domain=?", (domain,)
            ).fetchone()[0]

            total_perms = conn.execute(
                "SELECT COUNT(*) FROM permutations WHERE domain=?", (domain,)
            ).fetchone()[0]

            last_scan = conn.execute(
                "SELECT MAX(started_at) FROM scans WHERE domain=?", (domain,)
            ).fetchone()[0]

        return {
            "domain": domain,
            "total_scans": scan_count,
            "total_assets": total_assets,
            "total_secrets": total_secrets,
            "total_permutations": total_perms,
            "last_scan": last_scan,
        }

    def get_unnotified_alerts(self, domain: str) -> list:
        """Henüz bildirim gönderilmemiş alertler."""
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT * FROM diff_alerts
                   WHERE domain=? AND notified=0
                   ORDER BY first_seen DESC LIMIT 50""",
                (domain,)
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_notified(self, alert_ids: List[int]):
        """Alertleri bildirildi olarak işaretle."""
        if not alert_ids:
            return
        with self._connect() as conn:
            placeholders = ",".join("?" * len(alert_ids))
            conn.execute(
                f"UPDATE diff_alerts SET notified=1 WHERE id IN ({placeholders})",
                alert_ids
            )

    def format_diffs_terminal(self, diffs: List[DiffResult], colors) -> str:
        """Diff sonuçlarını renkli terminalde göster."""
        C = colors
        if not diffs:
            return f"  {C.GRN}✓{C.RST} Önceki taramaya göre yeni asset yok\n"

        lines = [
            f"\n  {C.RED}{C.BOLD}🆕 {len(diffs)} YENİ ASSET TESPİT EDİLDİ!{C.RST}\n"
        ]

        sev_colors = {
            "critical": C.RED + C.BOLD,
            "high":     C.ORG + C.BOLD,
            "medium":   C.YLW,
            "secret_found": C.RED + C.BOLD,
        }

        for diff in diffs:
            sc = sev_colors.get(diff.severity, C.CYN)
            change_label = {
                "new_subdomain": "YENİ SUBDOMAIN",
                "new_endpoint":  "YENİ ENDPOINT",
                "new_port":      "YENİ PORT",
                "secret_found":  "SECRET BULUNDU",
            }.get(diff.change_type, "YENİ ASSET")

            lines.append(
                f"  {sc}[CRITICAL NEW ASSET — {change_label}]{C.RST}"
            )
            lines.append(f"  {C.BOLD}URL    :{C.RST} {diff.asset_url[:80]}")
            lines.append(f"  {C.DIM}Detay  :{C.RST} {diff.details}")
            lines.append(f"  {C.DIM}İlk görülme: {diff.first_seen}{C.RST}\n")

        return '\n'.join(lines)
