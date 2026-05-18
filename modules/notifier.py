"""
modules/notifier.py — Recon Copilot v3 Telegram Bildirimleri
=============================================================
Yeni kritik asset, secret veya diff tespit edildiğinde
Telegram'a bildirim gönderir.

Kurulum (2 dakika):
  1. @BotFather'a /newbot yaz → token al
  2. Botunuza /start at → Chat ID al (@userinfobot ile)
  3. main.py'ye ekle: --telegram-token TOKEN --telegram-chat CHAT_ID
"""

import asyncio
import aiohttp
import logging
from typing import List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

TELEGRAM_API = "https://api.telegram.org/bot{token}/{method}"


class TelegramNotifier:

    def __init__(self, token: str, chat_id: str):
        self.token   = token
        self.chat_id = chat_id
        self.base    = f"https://api.telegram.org/bot{token}"

    async def send(self, message: str) -> bool:
        """Markdown mesaj gönder."""
        try:
            async with aiohttp.ClientSession() as s:
                resp = await s.post(
                    f"{self.base}/sendMessage",
                    json={
                        "chat_id":    self.chat_id,
                        "text":       message,
                        "parse_mode": "Markdown",
                    },
                    timeout=aiohttp.ClientTimeout(total=8),
                )
                return resp.status == 200
        except Exception as e:
            logger.debug(f"Telegram gönderim hatası: {e}")
            return False

    async def notify_scan_complete(self, session, domain: str):
        """Tarama tamamlandığında özet gönder."""
        rc = session.risk_counts
        js_secrets   = getattr(session, 'js_secrets', [])
        asset_diffs  = getattr(session, 'asset_diffs', [])
        perm_results = getattr(session, 'permutation_results', [])

        crit = rc.get("CRITICAL", 0)
        high = rc.get("HIGH",     0)

        lines = [
            f"🎯 *Recon Copilot — Tarama Tamamlandı*",
            f"📌 Hedef: `{domain}`",
            f"🕐 {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            "",
            f"🔴 KRİTİK : {crit}",
            f"🟠 YÜKSEK : {high}",
            f"📦 Toplam  : {len(session.assets)} asset",
        ]

        if js_secrets:
            crit_s = [s for s in js_secrets if s.severity == "critical"]
            lines.append(f"🔑 JS Secret: {len(js_secrets)} ({len(crit_s)} kritik)")

        if perm_results:
            lines.append(f"🌐 Permutation: {len(perm_results)} yeni subdomain")

        if asset_diffs:
            lines.append(f"🆕 Yeni asset: {len(asset_diffs)} diff")

        await self.send("\n".join(lines))

    async def notify_critical_assets(self, session, domain: str):
        """CRITICAL asset'leri tek tek bildir."""
        from core.models import RiskLevel
        critical = [a for a in session.prioritized if a.risk_level == RiskLevel.CRITICAL]

        for asset in critical[:5]:  # İlk 5 kritik
            vulns = " | ".join(asset.likely_vulns[:3]) if asset.likely_vulns else "?"
            msg = (
                f"🚨 *CRITICAL ASSET*\n"
                f"🎯 Hedef: `{domain}`\n"
                f"🔗 URL: `{asset.value}`\n"
                f"⚡ Açık: {vulns}\n"
                f"💰 Bounty: {asset.bounty_potential or '?'}\n"
                f"📊 Skor: {asset.score:.1f}/100"
            )
            await self.send(msg)
            await asyncio.sleep(0.5)  # Rate limit

    async def notify_js_secrets(self, secrets: list, domain: str):
        """Kritik JS secret'ları bildir."""
        critical = [s for s in secrets if s.severity == "critical"]
        for secret in critical[:3]:
            msg = (
                f"🔑 *JS SECRET BULUNDU*\n"
                f"🎯 Hedef: `{domain}`\n"
                f"📄 Dosya: `{secret.js_url}`\n"
                f"🏷️ Tür: `{secret.secret_type}`\n"
                f"🔍 Değer: `{secret.matched_value}`\n"
                f"💰 {secret.bounty_note}"
            )
            await self.send(msg)
            await asyncio.sleep(0.5)

    async def notify_new_assets(self, diffs: list, domain: str):
        """Yeni asset diff'lerini bildir."""
        if not diffs:
            return
        critical_diffs = [d for d in diffs if d.severity in ("critical", "high")]
        if not critical_diffs:
            return

        lines = [
            f"🆕 *YENİ ASSET TESPİT EDİLDİ*",
            f"🎯 Hedef: `{domain}`",
            f"📊 Toplam yeni: {len(diffs)}",
            "",
        ]
        for d in critical_diffs[:4]:
            icon = "🔴" if d.severity == "critical" else "🟠"
            lines.append(f"{icon} `{d.asset_url[:60]}`")
            lines.append(f"   ↳ {d.change_type} | {d.details}")

        await self.send("\n".join(lines))

    async def notify_permutations(self, results: list, domain: str):
        """Permutation ile bulunan yeni subdomainleri bildir."""
        if not results:
            return
        lines = [
            f"🌐 *PERMUTATION: {len(results)} YENİ SUBDOMAİN*",
            f"🎯 Hedef: `{domain}`\n",
        ]
        for r in results[:8]:
            lines.append(f"✅ `{r.subdomain}` → {r.ip}")

        await self.send("\n".join(lines))


class SlackNotifier:
    """Slack webhook bildirimleri."""

    def __init__(self, webhook_url: str):
        self.webhook = webhook_url

    async def send(self, text: str, color: str = "#ff0000") -> bool:
        try:
            import aiohttp
            payload = {
                "attachments": [{
                    "color": color,
                    "text":  text,
                    "footer": "Recon Copilot v3",
                    "ts": __import__("time").time(),
                }]
            }
            async with aiohttp.ClientSession() as s:
                resp = await s.post(self.webhook, json=payload,
                                    timeout=aiohttp.ClientTimeout(total=8))
                return resp.status == 200
        except Exception as e:
            import logging; logging.getLogger(__name__).debug(f"Slack error: {e}")
            return False

    async def notify_critical(self, session, domain: str):
        from core.models import RiskLevel
        rc   = session.risk_counts
        crit = rc.get("CRITICAL", 0)
        high = rc.get("HIGH", 0)
        color = "#ff0000" if crit > 0 else "#ff8c00"
        text  = (
            f"*🎯 Recon Copilot — {domain}*\n"
            f"🔴 Critical: {crit}  🟠 High: {high}  📦 Total: {len(session.assets)}\n"
        )
        js_secrets = getattr(session, 'js_secrets', [])
        if js_secrets:
            text += f"🔑 JS Secrets: {len(js_secrets)}\n"
        diffs = getattr(session, 'asset_diffs', [])
        if diffs:
            text += f"🆕 New assets: {len(diffs)}\n"
        await self.send(text, color)


class DiscordNotifier:
    """Discord webhook bildirimleri."""

    def __init__(self, webhook_url: str):
        self.webhook = webhook_url

    async def send(self, content: str) -> bool:
        try:
            import aiohttp
            async with aiohttp.ClientSession() as s:
                resp = await s.post(self.webhook,
                                    json={"content": content[:1900]},
                                    timeout=aiohttp.ClientTimeout(total=8))
                return resp.status in (200, 204)
        except Exception as e:
            import logging; logging.getLogger(__name__).debug(f"Discord error: {e}")
            return False

    async def notify_critical(self, session, domain: str):
        rc   = session.risk_counts
        crit = rc.get("CRITICAL", 0)
        high = rc.get("HIGH", 0)
        msg  = (
            f"🎯 **Recon Copilot** — `{domain}`\n"
            f"🔴 Critical: **{crit}**  🟠 High: **{high}**\n"
            f"📦 Total assets: {len(session.assets)}"
        )
        js = getattr(session, 'js_secrets', [])
        if js:
            msg += f"\n🔑 JS Secrets: **{len(js)}**"
        await self.send(msg)


import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


class MailNotifier:
    """
    Gmail SMTP ile bildirim gönderir.
    Şifre değil App Password kullanır — daha güvenli.

    App Password nasıl alınır:
    1. myaccount.google.com → Güvenlik
    2. 2 Adımlı Doğrulama'yı AÇ (şart)
    3. Arama: "Uygulama şifresi" → Mail → Oluştur
    4. 16 haneli kodu .env'e yaz: MAIL_APP_PASSWORD=xxxx xxxx xxxx xxxx
    """

    def __init__(self, to: str, from_addr: str, app_password: str):
        self.to       = to
        self.from_    = from_addr
        self.password = app_password.replace(" ", "")  # boşlukları temizle

    def send(self, subject: str, html_body: str) -> bool:
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"]    = self.from_
            msg["To"]      = self.to
            msg.attach(MIMEText(html_body, "html", "utf-8"))

            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ctx) as s:
                s.login(self.from_, self.password)
                s.sendmail(self.from_, self.to, msg.as_string())
            return True
        except Exception as e:
            import logging
            logging.getLogger(__name__).warning(f"Mail gönderilemedi: {e}")
            return False

    def notify_scan(self, session, domain: str) -> bool:
        rc    = session.risk_counts
        crit  = rc.get("CRITICAL", 0)
        high  = rc.get("HIGH",     0)
        secs  = getattr(session, "js_secrets",         [])
        diffs = getattr(session, "asset_diffs",         [])
        perms = getattr(session, "permutation_results", [])

        # Renk
        color = "#d32f2f" if crit > 0 else "#f57c00" if high > 0 else "#388e3c"

        # Top 10 kritik
        top_rows = ""
        for a in session.prioritized[:10]:
            risk_color = {
                "CRITICAL": "#d32f2f", "HIGH": "#f57c00",
                "MEDIUM":   "#fbc02d", "LOW":  "#1976d2",
            }.get(a.risk_level.value, "#757575")
            vulns = ", ".join(a.likely_vulns[:3]) if a.likely_vulns else "—"
            top_rows += f"""
            <tr>
              <td style="padding:8px;border-bottom:1px solid #eee">
                <span style="background:{risk_color};color:#fff;padding:2px 8px;
                  border-radius:4px;font-size:11px">{a.risk_level.value}</span>
              </td>
              <td style="padding:8px;border-bottom:1px solid #eee;font-size:12px">
                <code>{a.value[:70]}</code>
              </td>
              <td style="padding:8px;border-bottom:1px solid #eee;font-size:12px">
                {a.bounty_potential or "—"}
              </td>
              <td style="padding:8px;border-bottom:1px solid #eee;font-size:12px;color:#666">
                {vulns}
              </td>
            </tr>"""

        # Secret uyarısı
        secret_block = ""
        if secs:
            crit_secs = [s for s in secs if s.severity == "critical"]
            secret_block = f"""
            <div style="background:#fff3e0;border-left:4px solid #f57c00;
              padding:12px 16px;margin:16px 0;border-radius:0 4px 4px 0">
              <b>🔑 {len(secs)} JS Secret Bulundu</b>
              {f'<br><span style="color:#d32f2f">⚠ {len(crit_secs)} KRİTİK</span>' if crit_secs else ""}
              <br><small>Detaylar recon.json içinde</small>
            </div>"""

        # Yeni asset uyarısı
        diff_block = ""
        if diffs:
            diff_block = f"""
            <div style="background:#e8f5e9;border-left:4px solid #388e3c;
              padding:12px 16px;margin:16px 0;border-radius:0 4px 4px 0">
              <b>🆕 {len(diffs)} Yeni Asset (önceki taramaya göre)</b>
            </div>"""

        html = f"""
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="font-family:Arial,sans-serif;max-width:700px;margin:0 auto;padding:20px">

  <div style="background:{color};padding:20px;border-radius:8px 8px 0 0">
    <h1 style="color:#fff;margin:0;font-size:22px">🎯 Recon Copilot v3</h1>
    <p style="color:rgba(255,255,255,0.9);margin:6px 0 0">
      {domain} — Tarama Tamamlandı
    </p>
  </div>

  <div style="background:#f5f5f5;padding:16px;border-radius:0 0 8px 8px;
    display:flex;gap:12px;flex-wrap:wrap">
    <div style="background:#d32f2f;color:#fff;padding:10px 20px;border-radius:6px;text-align:center">
      <div style="font-size:28px;font-weight:bold">{crit}</div>
      <div style="font-size:11px">KRİTİK</div>
    </div>
    <div style="background:#f57c00;color:#fff;padding:10px 20px;border-radius:6px;text-align:center">
      <div style="font-size:28px;font-weight:bold">{high}</div>
      <div style="font-size:11px">YÜKSEK</div>
    </div>
    <div style="background:#1976d2;color:#fff;padding:10px 20px;border-radius:6px;text-align:center">
      <div style="font-size:28px;font-weight:bold">{len(session.assets)}</div>
      <div style="font-size:11px">TOPLAM</div>
    </div>
    <div style="background:#388e3c;color:#fff;padding:10px 20px;border-radius:6px;text-align:center">
      <div style="font-size:28px;font-weight:bold">{len(secs)}</div>
      <div style="font-size:11px">SECRET</div>
    </div>
  </div>

  {secret_block}
  {diff_block}

  <h2 style="color:#333;font-size:16px;margin-top:24px">
    🏆 Top {min(10, len(session.prioritized))} Hedef
  </h2>
  <table style="width:100%;border-collapse:collapse;font-size:13px">
    <thead>
      <tr style="background:#f5f5f5">
        <th style="padding:8px;text-align:left">Risk</th>
        <th style="padding:8px;text-align:left">URL</th>
        <th style="padding:8px;text-align:left">Bounty</th>
        <th style="padding:8px;text-align:left">Açık</th>
      </tr>
    </thead>
    <tbody>{top_rows}</tbody>
  </table>

  <div style="background:#e3f2fd;padding:12px 16px;border-radius:4px;margin-top:16px;font-size:13px">
    <b>💡 Sıradaki adım:</b> recon_report.md dosyasını aç,
    CRITICAL listesinden başla. Her birini Burp Suite ile test et.
  </div>

  <p style="color:#999;font-size:11px;margin-top:24px;text-align:center">
    Recon Copilot v3 · Session: {session.session_id}<br>
    ⚠️ Yalnızca yetkili hedeflerde kullan.
  </p>
</body>
</html>"""

        subject = f"🎯 [{domain}] {crit} KRİTİK, {high} YÜKSEK — Recon Tamamlandı"
        return self.send(subject, html)
