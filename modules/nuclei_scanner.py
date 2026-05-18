"""
modules/nuclei_scanner.py — Recon Copilot v3 Nuclei Entegrasyonu
=================================================================
Nuclei, bug bounty dünyasının standart template motorudur.
5000+ hazır template: CVE'ler, exposed configs, misconfigs.

Kurulum (bir kere):
  # Linux/Mac
  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  # veya
  curl -sSfL https://raw.githubusercontent.com/projectdiscovery/nuclei/main/install.sh | bash

Kullanım:
  python main.py -d hedef.com --nuclei --all
"""

import asyncio
import subprocess
import shutil
import json
import logging
import tempfile
from typing import List, Dict, Optional
from pathlib import Path
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class NucleiFinding:
    url: str
    template_id: str
    template_name: str
    severity: str          # critical / high / medium / low / info
    description: str
    matched_at: str
    extracted: List[str] = field(default_factory=list)
    curl_command: str = ""
    reference: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cve_id: Optional[str] = None


class NucleiScanner:
    """
    Yerel Nuclei kurulumunu kullanarak tarama yapar.
    Nuclei yüklü değilse kurulum talimatları gösterir.
    """

    # Öncelikli template kategorileri
    PRIORITY_TAGS = [
        "exposure",      # Açık konfigürasyonlar
        "misconfig",     # Yanlış yapılandırmalar
        "cve",           # Bilinen CVE'ler
        "default-login", # Default şifreler
        "takeover",      # Subdomain takeover
        "sqli",          # SQL Injection
        "ssrf",          # SSRF
        "xss",           # XSS
        "lfi",           # LFI
        "rce",           # RCE
        "auth-bypass",   # Auth bypass
        "idor",          # IDOR
        "graphql",       # GraphQL
        "spring",        # Spring Boot
        "wordpress",     # WordPress
        "php",           # PHP
        "laravel",       # Laravel
    ]

    def __init__(self, config):
        self.config = config
        self.nuclei_path = shutil.which("nuclei")
        self.timeout = 30  # saniye

    def is_available(self) -> bool:
        return bool(self.nuclei_path)

    def install_instructions(self) -> str:
        return """
Nuclei kurulu değil. Kurmak için:

  # Linux/Mac (Go kurulu ise):
  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

  # veya script ile:
  curl -sSfL https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_linux_amd64.zip -o nuclei.zip
  unzip nuclei.zip && mv nuclei /usr/local/bin/

  # Windows:
  # https://github.com/projectdiscovery/nuclei/releases adresinden indirin

  # Template'leri güncelle (kurulumdan sonra):
  nuclei -update-templates
"""

    async def scan(self, assets: list, tech_stack: List[str] = None) -> List[NucleiFinding]:
        """
        Kritik ve yüksek riskli asset'leri Nuclei ile tara.
        """
        if not self.is_available():
            logger.warning("Nuclei bulunamadı — atlanıyor")
            return []

        from core.models import RiskLevel

        # Sadece CRITICAL ve HIGH asset'leri tara (performans)
        target_assets = [
            a for a in assets
            if a.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH)
        ][:25]  # Max 25 hedef

        if not target_assets:
            logger.info("Nuclei: taranacak kritik/high asset yok")
            return []

        # URL listesini geçici dosyaya yaz
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            urls = list(set(a.value for a in target_assets))
            f.write('\n'.join(urls))
            url_file = f.name

        # Tech-stack'e göre tags seç
        tags = list(self.PRIORITY_TAGS)
        if tech_stack:
            tech_lower = [t.lower() for t in tech_stack]
            if any("spring" in t for t in tech_lower):
                tags.extend(["spring", "actuator"])
            if any("wordpress" in t for t in tech_lower):
                tags.extend(["wordpress", "wp"])
            if any("graphql" in t for t in tech_lower):
                tags.extend(["graphql"])

        cmd = [
            self.nuclei_path,
            "-list", url_file,
            "-json-export", "-",
            "-severity", "critical,high,medium",
            "-tags", ",".join(set(tags[:15])),
            "-timeout", str(self.timeout),
            "-rate-limit", "30",
            "-concurrency", "10",
            "-no-interactsh",  # OOB devre dışı (manual)
            "-silent",
        ]

        logger.info(f"Nuclei başlatılıyor: {len(urls)} URL, {len(set(tags[:15]))} tag")

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=300  # max 5 dakika
            )
        except asyncio.TimeoutError:
            logger.warning("Nuclei timeout — sonuçlar kısmi olabilir")
            return []
        except Exception as e:
            logger.error(f"Nuclei hatası: {e}")
            return []
        finally:
            Path(url_file).unlink(missing_ok=True)

        findings = []
        for line in stdout.splitlines():
            try:
                data = json.loads(line)
                info = data.get("info", {})

                # CVE ve CVSS
                cve_id = None
                cvss = None
                classification = info.get("classification", {})
                if classification:
                    cve_ids = classification.get("cve-id", [])
                    cve_id = cve_ids[0] if cve_ids else None
                    cvss = classification.get("cvss-score")

                finding = NucleiFinding(
                    url=data.get("host", ""),
                    template_id=data.get("template-id", ""),
                    template_name=info.get("name", ""),
                    severity=info.get("severity", "info"),
                    description=info.get("description", ""),
                    matched_at=data.get("matched-at", ""),
                    extracted=data.get("extracted-results", []),
                    reference=info.get("reference", []),
                    cvss_score=cvss,
                    cve_id=cve_id,
                )

                # Curl komutu üret
                req = data.get("request", "")
                if req:
                    finding.curl_command = f"curl -sk '{finding.matched_at}'"

                findings.append(finding)
            except (json.JSONDecodeError, KeyError):
                continue

        # Severity'e göre sırala
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: sev_order.get(f.severity, 5))

        logger.info(f"Nuclei: {len(findings)} bulgu")
        return findings

    def generate_manual_command(self, domain: str, tech_stack: List[str] = None) -> str:
        """Kullanıcının kendi çalıştırabileceği nuclei komutu üret."""
        tags = "exposure,misconfig,cve,default-login,takeover,sqli,ssrf,rce,auth-bypass"

        if tech_stack:
            tech_lower = " ".join(tech_stack).lower()
            extra = []
            if "spring" in tech_lower: extra.append("spring")
            if "wordpress" in tech_lower: extra.append("wordpress,wp")
            if "graphql" in tech_lower: extra.append("graphql")
            if "laravel" in tech_lower: extra.append("laravel")
            if extra:
                tags += "," + ",".join(extra)

        return (
            f"# Nuclei tam tarama komutu:\n"
            f"nuclei -u https://{domain} \\\n"
            f"  -tags {tags} \\\n"
            f"  -severity critical,high,medium \\\n"
            f"  -rate-limit 30 \\\n"
            f"  -timeout 10 \\\n"
            f"  -o nuclei_{domain}.txt \\\n"
            f"  -json-export nuclei_{domain}.json\n\n"
            f"# Template'leri güncelle (haftada bir):\n"
            f"nuclei -update-templates"
        )

    def format_terminal(self, findings: List[NucleiFinding], colors) -> str:
        C = colors
        if not findings:
            return f"  {C.GRN}✓{C.RST} Nuclei tamamlandı — bulgu yok\n"

        sev_colors = {
            "critical": C.RED + C.BOLD,
            "high":     C.ORG + C.BOLD,
            "medium":   C.YLW,
            "low":      C.CYN,
        }
        sev_icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}

        lines = [f"\n  {C.BOLD}Nuclei — {len(findings)} Bulgu{C.RST}\n"]
        for f in findings:
            sc   = sev_colors.get(f.severity, C.DIM)
            icon = sev_icons.get(f.severity, "⚪")
            cve_str = f" [{f.cve_id}]" if f.cve_id else ""
            lines.append(f"  {icon} {sc}[{f.severity.upper()}]{C.RST} {f.template_name}{cve_str}")
            lines.append(f"     {C.CYN}{f.matched_at[:80]}{C.RST}")
            if f.description:
                lines.append(f"     {C.DIM}{f.description[:100]}{C.RST}")
            if f.extracted:
                lines.append(f"     {C.YLW}Extracted: {', '.join(f.extracted[:3])}{C.RST}")
            lines.append("")
        return '\n'.join(lines)

    def format_markdown(self, findings: List[NucleiFinding]) -> str:
        if not findings:
            return "## ⚡ Nuclei Sonuçları\n\n✅ Bulgu yok.\n"

        lines = [
            "## ⚡ Nuclei Sonuçları\n",
            f"**{len(findings)} bulgu** tespit edildi\n",
            "| Severity | Template | URL | CVE |",
            "|----------|----------|-----|-----|",
        ]
        for f in findings:
            icon = {"critical":"🔴","high":"🟠","medium":"🟡","low":"🔵"}.get(f.severity,"⚪")
            lines.append(
                f"| {icon} {f.severity.upper()} | `{f.template_id}` "
                f"| `{f.matched_at}` | {f.cve_id or '—'} |"
            )
        lines.append("")
        for f in findings[:8]:
            lines += [
                f"### {f.template_name}",
                f"- **URL:** `{f.matched_at}`",
                f"- **Severity:** {f.severity.upper()}",
                f"- **Template:** `{f.template_id}`",
            ]
            if f.cve_id:  lines.append(f"- **CVE:** {f.cve_id}")
            if f.cvss_score: lines.append(f"- **CVSS:** {f.cvss_score}")
            if f.description: lines.append(f"- **Açıklama:** {f.description}")
            if f.extracted: lines.append(f"- **Extracted:** `{', '.join(f.extracted[:3])}`")
            if f.reference: lines.append(f"- **Referans:** {f.reference[0]}")
            lines.append("")
        return "\n".join(lines)
