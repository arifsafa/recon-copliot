"""
modules/subdomain_permutation.py — Recon Copilot v3 Subdomain Permutation
==========================================================================
Bulunan subdomain kelimelerinden yeni kombinasyonlar üretir ve DNS çözümler.
Gerçek hunter'ların kullandığı teknik: altdns, gotator mantığı.
"""

import asyncio
import logging
import socket
from typing import List, Set, Tuple, Optional
from dataclasses import dataclass, field
from itertools import product

logger = logging.getLogger(__name__)

# ─── PERMUTATION KELIMELERI ──────────────────────────────────────────────────
# Gerçek bug bounty programlarında sıklıkla görülen subdomain kelimeleri
PERM_WORDS = [
    # Ortam kelimeleri
    "dev", "development", "stage", "staging", "prod", "production",
    "test", "testing", "qa", "uat", "sandbox", "demo", "beta", "alpha",
    "preview", "preprod", "pre", "internal", "corp", "lab",
    # API ve servisler
    "api", "api2", "api3", "api-v1", "api-v2", "rest", "graphql",
    "service", "services", "svc", "gateway", "proxy", "backend",
    # Admin ve yönetim
    "admin", "administrator", "manage", "management", "portal",
    "dashboard", "console", "control", "panel", "cp",
    # Altyapı
    "cdn", "static", "assets", "media", "images", "img", "files",
    "upload", "uploads", "download", "downloads", "storage", "s3",
    # Güvenlik ve auth
    "auth", "oauth", "sso", "login", "identity", "id", "accounts",
    # Monitoring ve ops
    "monitor", "monitoring", "grafana", "metrics", "logs", "logging",
    "kibana", "elastic", "jenkins", "ci", "cd", "build",
    # Mail
    "mail", "email", "smtp", "imap", "mx",
    # VPN ve ağ
    "vpn", "remote", "secure", "ssl",
    # Yedek ve arşiv
    "backup", "archive", "old", "legacy", "v1", "v2", "new",
    # Bölge/DC
    "us", "eu", "asia", "us-east", "us-west", "us1", "eu1",
    # Müşteri
    "customer", "client", "user", "app", "mobile", "web",
    # Doküman
    "docs", "doc", "help", "support", "kb", "wiki",
    # Dev araçları
    "git", "gitlab", "github", "jira", "confluence", "slack",
    # DB
    "db", "database", "mysql", "postgres", "redis", "mongo",
]

# Ayırıcılar
SEPARATORS = ["-", "."]


@dataclass
class PermutationResult:
    """DNS çözümlemesi başarılı olan subdomain."""
    subdomain: str       # Tam subdomain (api-dev.example.com)
    ip: str              # Çözümlenen IP adresi
    source_words: List[str]  # Hangi kelimelerden türetildi
    is_new: bool = True  # Önceki taramada yoktu mu?


class SubdomainPermutator:
    """
    Subdomain kelimelerinden yeni kombinasyonlar üretir ve DNS çözer.
    """

    def __init__(self, config):
        self.config = config
        self._semaphore = asyncio.Semaphore(50)  # 50 concurrent DNS

    async def run(self, domain: str, found_subdomains: List[str]) -> List[PermutationResult]:
        """
        Ana çalışma fonksiyonu.
        found_subdomains: ['api.example.com', 'dev.example.com', ...]
        """
        logger.info(f"Subdomain permutation başlıyor: {domain}")

        # Mevcut subdomain'lerden kelimeleri çıkar
        extracted_words = self._extract_words(found_subdomains, domain)
        logger.info(f"Çıkarılan kelimeler: {extracted_words}")

        # Kombinasyonlar üret
        candidates = self._generate_permutations(domain, extracted_words)
        logger.info(f"{len(candidates)} permutasyon adayı üretildi")

        # Zaten bulunanları çıkar
        already_found = {s.lower() for s in found_subdomains}
        new_candidates = [c for c in candidates if c.lower() not in already_found]
        logger.info(f"{len(new_candidates)} yeni aday DNS'e gönderiliyor")

        # DNS çöz
        results = await self._bulk_resolve(new_candidates)
        logger.info(f"Permutation: {len(results)} yeni subdomain bulundu!")

        return results

    def _extract_words(self, subdomains: List[str], domain: str) -> Set[str]:
        """
        Mevcut subdomain'lerden anlamlı kelimeleri çıkar.
        'api-dev.example.com' → {'api', 'dev'}
        """
        words = set()
        base = f".{domain}"

        for sub in subdomains:
            # Domain kısmını kaldır
            prefix = sub.replace("https://", "").replace("http://", "")
            if prefix.endswith(base):
                prefix = prefix[:-len(base)]

            # Ayırıcılarla böl
            parts = prefix.replace(".", "-").replace("_", "-").split("-")
            for part in parts:
                part = part.lower().strip()
                if 2 <= len(part) <= 20 and part.isalpha():
                    words.add(part)

        # Sabit listeyle birleştir
        words.update(PERM_WORDS)
        return words

    def _generate_permutations(self, domain: str, words: Set[str]) -> List[str]:
        """Kelimelerden subdomain kombinasyonları üret."""
        candidates = set()
        word_list = sorted(words)

        # Tek kelime subdomain'ler (zaten bulunanlar hariç)
        for word in word_list:
            candidates.add(f"{word}.{domain}")
            candidates.add(f"{word}1.{domain}")
            candidates.add(f"{word}2.{domain}")

        # İki kelime kombinasyonları
        high_value = [
            "dev", "api", "admin", "test", "stage", "staging", "prod",
            "internal", "v1", "v2", "backend", "auth", "service",
        ]
        all_words_small = [w for w in word_list if len(w) <= 8][:40]

        for w1 in high_value:
            for w2 in all_words_small:
                if w1 != w2:
                    for sep in SEPARATORS:
                        # word1-word2.domain
                        candidates.add(f"{w1}{sep}{w2}.{domain}")
                        # word2-word1.domain
                        candidates.add(f"{w2}{sep}{w1}.{domain}")

        # Özel yüksek değerli kombinasyonlar
        specials = [
            f"api-dev.{domain}", f"api-test.{domain}", f"api-staging.{domain}",
            f"dev-api.{domain}", f"test-api.{domain}",
            f"admin-dev.{domain}", f"admin-test.{domain}",
            f"internal-api.{domain}", f"backend-api.{domain}",
            f"api.dev.{domain}", f"api.staging.{domain}",
            f"dev.api.{domain}", f"stage.api.{domain}",
            f"uat.api.{domain}", f"qa.api.{domain}",
            f"beta-api.{domain}", f"alpha-api.{domain}",
        ]
        candidates.update(specials)

        # Çok uzun olanları filtrele
        return [c for c in candidates if len(c) < 80 and c != f".{domain}"]

    async def _bulk_resolve(self, candidates: List[str]) -> List[PermutationResult]:
        """Tüm adayları async DNS ile çöz."""
        results = []

        tasks = [self._resolve_one(candidate) for candidate in candidates]
        resolved = await asyncio.gather(*tasks, return_exceptions=True)

        for r in resolved:
            if isinstance(r, PermutationResult):
                results.append(r)

        return results

    async def _resolve_one(self, subdomain: str) -> Optional[PermutationResult]:
        """Tek bir subdomain'i DNS'e çöz."""
        async with self._semaphore:
            try:
                loop = asyncio.get_event_loop()
                # getaddrinfo blocking çağrısı — executor'da çalıştır
                infos = await loop.run_in_executor(
                    None,
                    lambda: socket.getaddrinfo(subdomain, None, socket.AF_INET)
                )
                if infos:
                    ip = infos[0][4][0]
                    return PermutationResult(
                        subdomain=f"https://{subdomain}",
                        ip=ip,
                        source_words=subdomain.split(".")[:-2],
                    )
            except (socket.gaierror, OSError):
                pass  # DNS çözümleme başarısız — normal
            except Exception as e:
                logger.debug(f"DNS error {subdomain}: {e}")
            return None

    def format_terminal(self, results: List[PermutationResult], colors) -> str:
        """Renkli terminal çıktısı."""
        C = colors
        if not results:
            return f"  {C.GRN}✓{C.RST} Permutation tamamlandı — yeni subdomain bulunamadı\n"

        lines = [f"\n  {C.GRN}✓{C.RST} {C.BOLD}{len(results)} yeni subdomain bulundu!{C.RST}\n"]
        for r in results[:20]:  # İlk 20'yi göster
            new_badge = f"{C.RED}[NEW]{C.RST} " if r.is_new else ""
            lines.append(
                f"  {new_badge}{C.CYN}{r.subdomain:<50}{C.RST} "
                f"{C.DIM}→ {r.ip}{C.RST}"
            )
        if len(results) > 20:
            lines.append(f"\n  {C.DIM}... ve {len(results)-20} tane daha (JSON raporuna bak){C.RST}")

        return '\n'.join(lines)
