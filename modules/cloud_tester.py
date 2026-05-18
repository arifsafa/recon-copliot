"""
modules/cloud_tester.py — Recon Copilot v3 Cloud Security Test Modülü
=======================================================================
AWS S3, GCP Storage, Azure Blob, Firebase, DigitalOcean Spaces
ve diğer cloud servislerinde misconfiguration testi yapar.

Tümü ücretsiz API kullanır. Sadece HTTP istekleri atar.
"""

import asyncio
import aiohttp
import logging
import re
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from core.config import ReconConfig

logger = logging.getLogger(__name__)


@dataclass
class CloudFinding:
    """Tespit edilen cloud güvenlik açığı."""
    service: str          # aws_s3 / gcp_storage / azure_blob / firebase / digitalocean
    resource_url: str     # Açık olan bucket/storage URL'i
    finding_type: str     # public_read / public_write / listing_enabled / no_auth
    severity: str         # critical / high / medium / low
    evidence: str         # Kanıt — response içeriği
    remediation: str      # Nasıl düzeltilir
    bounty_note: str      # Bug bounty için not


# ─── AWS S3 BUCKET TESTI ───────────────────────────────────────────────────────
# Şirket adından türetilebilecek bucket isim kalıpları
S3_NAME_PATTERNS = [
    "{domain}",
    "{company}",
    "{company}-backup",
    "{company}-dev",
    "{company}-staging",
    "{company}-prod",
    "{company}-assets",
    "{company}-static",
    "{company}-media",
    "{company}-uploads",
    "{company}-logs",
    "{company}-data",
    "{company}-db",
    "{company}-database",
    "{company}-config",
    "{company}-files",
    "{company}-images",
    "{company}-documents",
    "{company}-private",
    "{company}-public",
    "{company}-test",
    "{company}-internal",
    "{company}-storage",
    "s3.{domain}",
    "assets.{domain}",
    "static.{domain}",
    "media.{domain}",
    "backup.{domain}",
    "logs.{domain}",
]

# AWS S3 regional endpoints
S3_REGIONS = [
    "us-east-1", "us-west-2", "eu-west-1", "eu-central-1",
    "ap-southeast-1", "ap-northeast-1",
]


class CloudTester:
    """
    Cloud servis güvenlik testi.
    Tamamen pasif — sadece HTTP GET istekleri atar.
    """

    def __init__(self, config: ReconConfig):
        self.config = config
        self.timeout = aiohttp.ClientTimeout(total=8)
        self.headers = {"User-Agent": "ReconCopilot/3.0 (Security Research)"}

    async def run(self, domain: str) -> Tuple[List[CloudFinding], List[str]]:
        """
        Tüm cloud testlerini çalıştır.
        Returns: (findings_list, info_messages)
        """
        company = domain.split(".")[0]  # example.com → example
        findings = []
        info = []

        logger.info(f"Cloud güvenlik testi başlıyor: {domain}")

        tasks = [
            self._test_s3_buckets(domain, company),
            self._test_gcp_storage(domain, company),
            self._test_azure_blob(domain, company),
            self._test_firebase(domain, company),
            self._test_digitalocean_spaces(domain, company),
            self._test_s3_via_domain(domain),
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, list):
                findings.extend(r)
            elif isinstance(r, Exception):
                logger.debug(f"Cloud test error: {r}")

        # İnfo mesajları oluştur
        critical = [f for f in findings if f.severity == "critical"]
        high = [f for f in findings if f.severity == "high"]

        if critical:
            info.append(f"⚠️  {len(critical)} KRİTİK cloud açığı tespit edildi!")
        if high:
            info.append(f"🔶 {len(high)} yüksek riskli cloud açığı")
        if not findings:
            info.append("✓ Hızlı cloud taraması tamamlandı — açık bucket tespit edilmedi")

        logger.info(f"Cloud test: {len(findings)} bulgu")
        return findings, info

    # ─── AWS S3 ───────────────────────────────────────────────────────────────
    async def _test_s3_buckets(self, domain: str, company: str) -> List[CloudFinding]:
        """Muhtemel S3 bucket isimlerini test et."""
        findings = []
        tested = set()

        async with aiohttp.ClientSession(timeout=self.timeout) as session:
            for pattern in S3_NAME_PATTERNS:
                bucket_name = pattern.format(domain=domain, company=company)
                if bucket_name in tested:
                    continue
                tested.add(bucket_name)

                # Farklı endpoint formatlarını dene
                urls_to_test = [
                    f"https://{bucket_name}.s3.amazonaws.com/",
                    f"https://s3.amazonaws.com/{bucket_name}/",
                ]

                for url in urls_to_test:
                    try:
                        async with session.get(url) as r:
                            finding = await self._analyze_s3_response(
                                bucket_name, url, r
                            )
                            if finding:
                                findings.append(finding)
                                break  # Bu bucket bulundu, diğer URL'yi deneme
                    except asyncio.TimeoutError:
                        continue
                    except Exception as e:
                        logger.debug(f"S3 test error {url}: {e}")

                await asyncio.sleep(0.1)  # Rate limit

        return findings

    async def _analyze_s3_response(self, bucket: str, url: str, response) -> Optional[CloudFinding]:
        """S3 response'u analiz et ve güvenlik açığı belirle."""
        status = response.status
        content_type = response.headers.get("content-type", "")

        if status == 200:
            text = await response.text()

            # Public listing açık
            if "<ListBucketResult" in text or "<ListBucket" in text:
                # Kaç dosya var?
                file_count = text.count("<Key>")
                sensitive_hint = any(s in text.lower() for s in
                    ["password", "secret", "private", "config", "backup", "db", ".env", "key"])

                return CloudFinding(
                    service="aws_s3",
                    resource_url=url,
                    finding_type="public_listing",
                    severity="critical" if sensitive_hint else "high",
                    evidence=f"Bucket listeleme açık — {file_count} dosya görünüyor. "
                             f"{'Hassas dosya adları tespit edildi!' if sensitive_hint else ''}",
                    remediation="S3 bucket'a Block Public Access etkinleştir. ACL'yi private yap.",
                    bounty_note=f"Public S3 bucket listing = $500-$5000. "
                               f"{'Hassas veri içeriyorsa $5000+' if sensitive_hint else ''}"
                )

            # Dosya içeriği okunabilir
            elif len(text) > 0:
                return CloudFinding(
                    service="aws_s3",
                    resource_url=url,
                    finding_type="public_read",
                    severity="high",
                    evidence=f"S3 objesi herkese açık okunabilir (HTTP 200)",
                    remediation="Bucket ACL'yi private yap, presigned URL kullan.",
                    bounty_note="Public S3 read access = $200-$2000"
                )

        elif status == 403:
            # Bucket var ama access yok — bucket enumeration bulgusu
            server = response.headers.get("server", "")
            if "AmazonS3" in server or "amazonaws" in url:
                return CloudFinding(
                    service="aws_s3",
                    resource_url=url,
                    finding_type="bucket_exists",
                    severity="low",
                    evidence=f"Bucket mevcut ama erişim engellendi (403). Bucket adı teyit edildi.",
                    remediation="Bucket adı tahmin edilebilir — yeniden adlandır veya IAM policy güçlendir.",
                    bounty_note="Bucket existence = informational ($0-$100)"
                )

        elif status == 307:
            # Redirect — bucket farklı region'da
            location = response.headers.get("Location", "")
            if "amazonaws" in location:
                return CloudFinding(
                    service="aws_s3",
                    resource_url=location,
                    finding_type="bucket_redirect",
                    severity="low",
                    evidence=f"Bucket {location} adresine yönlendiriyor",
                    remediation="Doğru region'ı kullan.",
                    bounty_note="Bucket found via redirect — test the new URL"
                )

        return None

    async def _test_s3_via_domain(self, domain: str) -> List[CloudFinding]:
        """Domain'in S3'e yönlendirip yönlendirmediğini kontrol et."""
        findings = []
        try:
            async with aiohttp.ClientSession(
                timeout=self.timeout,
                allow_redirects=False
            ) as session:
                for subdomain_prefix in ["s3", "static", "assets", "media", "uploads", "files", "cdn"]:
                    url = f"https://{subdomain_prefix}.{domain}"
                    try:
                        async with session.get(url) as r:
                            location = r.headers.get("Location", "")
                            if "s3.amazonaws" in location or "s3-" in location:
                                findings.append(CloudFinding(
                                    service="aws_s3",
                                    resource_url=location,
                                    finding_type="cname_to_s3",
                                    severity="medium",
                                    evidence=f"{url} → {location}",
                                    remediation="S3 bucket'ın erişim policy'sini kontrol et.",
                                    bounty_note="CNAME to S3 — test for bucket takeover or listing"
                                ))
                    except Exception:
                        continue
        except Exception as e:
            logger.debug(f"S3 domain test error: {e}")
        return findings

    # ─── GCP Cloud Storage ─────────────────────────────────────────────────────
    async def _test_gcp_storage(self, domain: str, company: str) -> List[CloudFinding]:
        """Google Cloud Storage bucket testi."""
        findings = []
        patterns = [
            f"{company}", f"{company}-backup", f"{company}-prod",
            f"{company}-dev", f"{company}-storage", f"{domain}",
        ]

        async with aiohttp.ClientSession(timeout=self.timeout) as session:
            for bucket_name in patterns:
                url = f"https://storage.googleapis.com/{bucket_name}/"
                try:
                    async with session.get(url) as r:
                        if r.status == 200:
                            text = await r.text()
                            if "ListBucketResult" in text or "<Contents>" in text:
                                file_count = text.count("<Key>")
                                findings.append(CloudFinding(
                                    service="gcp_storage",
                                    resource_url=url,
                                    finding_type="public_listing",
                                    severity="critical",
                                    evidence=f"GCP bucket listeleme açık — {file_count} dosya",
                                    remediation="Bucket'a Uniform bucket-level access etkinleştir. Public access kaldır.",
                                    bounty_note="Public GCP bucket = $500-$5000"
                                ))
                        elif r.status == 403:
                            server = r.headers.get("x-guploader-uploadid", "")
                            content = r.headers.get("x-goog-stored-content-encoding", "")
                            if server or "storage.googleapis" in url:
                                findings.append(CloudFinding(
                                    service="gcp_storage",
                                    resource_url=url,
                                    finding_type="bucket_exists",
                                    severity="low",
                                    evidence="GCP bucket mevcut ama erişim engellendi",
                                    remediation="Bucket adı tahmin edilebilir.",
                                    bounty_note="Informational — bucket exists"
                                ))
                except Exception as e:
                    logger.debug(f"GCP test error: {e}")
                await asyncio.sleep(0.1)

        return findings

    # ─── Azure Blob Storage ────────────────────────────────────────────────────
    async def _test_azure_blob(self, domain: str, company: str) -> List[CloudFinding]:
        """Azure Blob Storage container testi."""
        findings = []
        patterns = [
            f"{company}", f"{company}storage", f"{company}backup",
            f"{company}prod", f"{company}dev", f"{company}media",
        ]

        async with aiohttp.ClientSession(timeout=self.timeout) as session:
            for account_name in patterns:
                url = f"https://{account_name}.blob.core.windows.net/{company}?restype=container&comp=list"
                try:
                    async with session.get(url) as r:
                        if r.status == 200:
                            text = await r.text()
                            if "<EnumerationResults" in text:
                                blob_count = text.count("<Name>")
                                findings.append(CloudFinding(
                                    service="azure_blob",
                                    resource_url=url,
                                    finding_type="public_listing",
                                    severity="critical",
                                    evidence=f"Azure Blob container listeleme açık — {blob_count} blob",
                                    remediation="Container access level'ı Private yap. Public access kaldır.",
                                    bounty_note="Public Azure container = $500-$5000"
                                ))
                except Exception as e:
                    logger.debug(f"Azure test error: {e}")
                await asyncio.sleep(0.1)

        return findings

    # ─── Firebase ──────────────────────────────────────────────────────────────
    async def _test_firebase(self, domain: str, company: str) -> List[CloudFinding]:
        """Firebase Realtime Database ve Firestore public access testi."""
        findings = []
        db_names = [
            company,
            f"{company}-default-rtdb",
            f"{company}-prod",
            f"{company}-dev",
            domain.replace(".", "-"),
        ]

        async with aiohttp.ClientSession(timeout=self.timeout) as session:
            for db_name in db_names:
                # Firebase Realtime Database
                url = f"https://{db_name}.firebaseio.com/.json"
                try:
                    async with session.get(url) as r:
                        if r.status == 200:
                            text = await r.text()
                            if text and text != "null":
                                data_size = len(text)
                                findings.append(CloudFinding(
                                    service="firebase",
                                    resource_url=url,
                                    finding_type="no_auth",
                                    severity="critical",
                                    evidence=f"Firebase DB'ye auth olmadan erişildi — {data_size} byte veri",
                                    remediation="Firebase Security Rules'a auth gereksinimi ekle: .read: 'auth != null'",
                                    bounty_note="Public Firebase DB = $1000-$10000. Kritik bul olabilir."
                                ))
                            elif text == "null":
                                # DB var ama boş
                                findings.append(CloudFinding(
                                    service="firebase",
                                    resource_url=url,
                                    finding_type="public_access_empty",
                                    severity="medium",
                                    evidence="Firebase DB erişilebilir ama boş (null döndü)",
                                    remediation="Security Rules ekle: .read: 'auth != null'",
                                    bounty_note="Medium — DB accessible but empty"
                                ))
                        elif r.status == 401:
                            pass  # Auth required — good
                        elif r.status == 403:
                            pass  # Rules blocking — good
                except Exception as e:
                    logger.debug(f"Firebase test error {url}: {e}")
                await asyncio.sleep(0.1)

        return findings

    # ─── DigitalOcean Spaces ───────────────────────────────────────────────────
    async def _test_digitalocean_spaces(self, domain: str, company: str) -> List[CloudFinding]:
        """DigitalOcean Spaces testi (S3 uyumlu)."""
        findings = []
        regions = ["nyc3", "ams3", "sgp1", "fra1", "sfo3"]
        names = [company, f"{company}-assets", f"{company}-backup", f"{company}-media"]

        async with aiohttp.ClientSession(timeout=self.timeout) as session:
            for region in regions[:2]:  # İlk 2 region yeterli
                for name in names:
                    url = f"https://{name}.{region}.digitaloceanspaces.com/"
                    try:
                        async with session.get(url) as r:
                            if r.status == 200:
                                text = await r.text()
                                if "ListBucketResult" in text:
                                    findings.append(CloudFinding(
                                        service="digitalocean_spaces",
                                        resource_url=url,
                                        finding_type="public_listing",
                                        severity="high",
                                        evidence="DigitalOcean Space herkese açık",
                                        remediation="Space'in File Listing özelliğini kapat.",
                                        bounty_note="Public DO Space = $200-$2000"
                                    ))
                    except Exception:
                        continue
                    await asyncio.sleep(0.1)

        return findings

    def format_report(self, findings: List[CloudFinding]) -> str:
        """Cloud bulguları Markdown olarak formatla."""
        if not findings:
            return "## ☁️ Cloud Güvenlik Testi\n\n✅ Açık cloud kaynağı tespit edilmedi.\n"

        lines = [
            "## ☁️ Cloud Güvenlik Testi\n",
            f"**{len(findings)} bulgu tespit edildi**\n",
        ]

        for f in sorted(findings, key=lambda x: {"critical":0,"high":1,"medium":2,"low":3}.get(x.severity,4)):
            icon = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🔵"}.get(f.severity,"⚪")
            lines += [
                f"### {icon} [{f.service.upper()}] {f.finding_type}",
                f"- **URL:** `{f.resource_url}`",
                f"- **Severity:** {f.severity.upper()}",
                f"- **Kanıt:** {f.evidence}",
                f"- **Düzeltme:** {f.remediation}",
                f"- **💰 Bounty:** {f.bounty_note}",
                "",
            ]
        return "\n".join(lines)
