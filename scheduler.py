#!/usr/bin/env python3
"""
scheduler.py — Recon Copilot v3 Otomatik Tekrarlayan Tarama
============================================================
Hedefleri belirli aralıklarla otomatik tara.
Sadece yeni asset'leri bildir (diff).

Kullanım:
  # Her gece 03:00'da tara:
  python scheduler.py -d hedef.com --every-day --time 03:00

  # Her 6 saatte:
  python scheduler.py -d hedef.com --every-hours 6

  # Cron kurulumu (tek komut):
  python scheduler.py -d hedef.com --install-cron

  # Tek sefer çalıştır (cron debug için):
  python scheduler.py -d hedef.com --run-now
"""

import asyncio
import argparse
import subprocess
import sys
import os
import json
import time
import logging
from pathlib import Path
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("scheduler")


def parse_args():
    p = argparse.ArgumentParser(
        prog="scheduler",
        description="🕐 Recon Copilot — Otomatik Tekrarlayan Tarama",
    )
    p.add_argument("-d", "--domain",        required=True,  help="Hedef domain")
    p.add_argument("-l", "--list",          help="Hedef listesi dosyası")
    p.add_argument("--program",             help="Bug bounty program adı")
    p.add_argument("--every-hours",         type=float, help="Kaç saatte bir tara")
    p.add_argument("--every-day",           action="store_true", help="Her gün tara")
    p.add_argument("--time",                default="03:00", help="Günlük tarama saati (HH:MM)")
    p.add_argument("--run-now",             action="store_true", help="Hemen bir kez çalıştır")
    p.add_argument("--install-cron",        action="store_true", help="Crontab'a ekle")
    p.add_argument("--remove-cron",         action="store_true", help="Crontab'dan kaldır")
    p.add_argument("--telegram-token",      help="Telegram bot token")
    p.add_argument("--telegram-chat",       help="Telegram chat ID")
    p.add_argument("--slack-webhook",       help="Slack webhook URL")
    p.add_argument("--output",              default="./recon_sessions", help="Çıktı dizini")
    p.add_argument("--skip-full-scan",      action="store_true",
                   help="Hızlı mod: sadece subdomainler + diff")
    return p.parse_args()


def build_scan_command(args, python_path: str = None) -> list:
    """Tarama için main.py komutunu oluştur."""
    python = python_path or sys.executable
    script  = str(Path(__file__).parent / "main.py")

    cmd = [python, script, "-d", args.domain, "--all", "--json"]

    if args.program:
        cmd += ["--program", args.program]
    if args.output:
        cmd += ["-o", args.output]
    if args.skip_full_scan:
        cmd += ["--skip-js", "--skip-probing", "--skip-dorks", "--skip-cloud"]
    if args.telegram_token:
        cmd += ["--telegram-token", args.telegram_token,
                "--telegram-chat",  args.telegram_chat]
    if args.slack_webhook:
        cmd += ["--slack-webhook", args.slack_webhook]

    return cmd


async def run_scan(args) -> dict:
    """Tek bir tarama çalıştır ve sonuçları döndür."""
    cmd = build_scan_command(args)
    logger.info(f"Tarama başlıyor: {args.domain}")
    logger.info(f"Komut: {' '.join(cmd)}")

    t0 = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        elapsed = time.monotonic() - t0

        if proc.returncode == 0:
            logger.info(f"Tarama tamamlandı: {elapsed:.1f}s")
        else:
            logger.error(f"Tarama hatası (code {proc.returncode}): {stderr.decode()[:200]}")

        return {
            "success":  proc.returncode == 0,
            "elapsed":  elapsed,
            "stdout":   stdout.decode()[-2000:],  # Son 2000 karakter
            "domain":   args.domain,
            "ran_at":   datetime.now().isoformat(),
        }
    except Exception as e:
        logger.error(f"Tarama exception: {e}")
        return {"success": False, "error": str(e), "domain": args.domain}


def install_cron(args):
    """Crontab'a otomatik tarama ekle."""
    python = sys.executable
    script  = Path(__file__).resolve()

    # Komut argümanlarını yeniden oluştur
    extra = []
    if args.program:         extra += [f"--program '{args.program}'"]
    if args.telegram_token:  extra += [f"--telegram-token {args.telegram_token}",
                                        f"--telegram-chat {args.telegram_chat}"]
    if args.slack_webhook:   extra += [f"--slack-webhook {args.slack_webhook}"]
    if args.skip_full_scan:  extra += ["--skip-full-scan"]

    extra_str = " ".join(extra)
    run_cmd = f"{python} {script} -d {args.domain} --run-now {extra_str}"

    # Cron schedule belirle
    if args.every_hours:
        h = int(args.every_hours)
        if h < 1: h = 1
        cron_schedule = f"0 */{h} * * *"
        desc = f"Her {h} saatte bir"
    else:
        hour, minute = args.time.split(":")
        cron_schedule = f"{minute} {hour} * * *"
        desc = f"Her gün {args.time}"

    cron_line = f"{cron_schedule} {run_cmd} >> /tmp/recon_copilot_cron.log 2>&1"
    cron_marker = f"# ReconCopilot:{args.domain}"

    # Mevcut crontab'ı al
    try:
        result = subprocess.run(["crontab", "-l"],
                                capture_output=True, text=True)
        existing = result.stdout if result.returncode == 0 else ""
    except Exception:
        existing = ""

    # Zaten varsa güncelle, yoksa ekle
    lines = [l for l in existing.splitlines()
             if f"ReconCopilot:{args.domain}" not in l and l.strip()]
    lines.append(cron_marker)
    lines.append(cron_line)
    new_crontab = "\n".join(lines) + "\n"

    # Yeni crontab'ı yükle
    proc = subprocess.run(["crontab", "-"],
                           input=new_crontab, text=True, capture_output=True)
    if proc.returncode == 0:
        print(f"✅ Cron kuruldu: {desc}")
        print(f"   Hedef: {args.domain}")
        print(f"   Komut: {cron_line}")
        print(f"\n   Log: tail -f /tmp/recon_copilot_cron.log")
    else:
        print(f"✗ Cron kurulum hatası: {proc.stderr}")


def remove_cron(args):
    """Crontab'dan taramayı kaldır."""
    try:
        result = subprocess.run(["crontab", "-l"],
                                capture_output=True, text=True)
        if result.returncode != 0:
            print("Crontab boş — silinecek bir şey yok")
            return
        lines = [l for l in result.stdout.splitlines()
                 if f"ReconCopilot:{args.domain}" not in l
                 and "ReconCopilot" + args.domain not in l]
        subprocess.run(["crontab", "-"],
                       input="\n".join(lines) + "\n", text=True)
        print(f"✓ {args.domain} için cron kaldırıldı")
    except Exception as e:
        print(f"✗ Cron kaldırma hatası: {e}")


async def run_loop(args):
    """Belirli aralıklarla tekrar eden tarama döngüsü."""
    interval_seconds = (
        args.every_hours * 3600 if args.every_hours
        else 24 * 3600  # Varsayılan: günlük
    )

    logger.info(f"Scheduler başlatıldı: {args.domain}")
    logger.info(f"Aralık: {interval_seconds/3600:.1f} saat")
    logger.info("Durdurmak için: Ctrl+C")

    scan_count = 0
    while True:
        scan_count += 1
        logger.info(f"━━━ Tarama #{scan_count} başlıyor ━━━")

        result = await run_scan(args)

        if result.get("success"):
            logger.info(f"Tarama #{scan_count} tamamlandı ({result['elapsed']:.0f}s)")
            # Diff sonuçlarını kontrol et (JSON çıktısından)
            _check_and_notify(args, result)
        else:
            logger.error(f"Tarama #{scan_count} başarısız")

        next_run = datetime.fromtimestamp(time.time() + interval_seconds)
        logger.info(f"Sonraki tarama: {next_run.strftime('%Y-%m-%d %H:%M:%S')}")
        await asyncio.sleep(interval_seconds)


def _check_and_notify(args, result: dict):
    """Yeni asset varsa bildirim gönder (ek bildirim — main.py zaten gönderdi)."""
    # main.py zaten Telegram/Slack bildirimlerini gönderiyor
    # Burada sadece loglama
    stdout = result.get("stdout", "")
    if "KRİTİK" in stdout or "CRITICAL" in stdout:
        logger.info("⚠️  Kritik bulgular tespit edildi — bildirimler gönderildi")
    if "YENİ ASSET" in stdout or "NEW ASSET" in stdout:
        logger.info("🆕 Yeni asset'ler tespit edildi")


def print_status():
    """Mevcut scheduler durumunu göster."""
    try:
        result = subprocess.run(["crontab", "-l"],
                                capture_output=True, text=True)
        if result.returncode == 0:
            cron_lines = [l for l in result.stdout.splitlines()
                         if "ReconCopilot" in l]
            if cron_lines:
                print("📅 Aktif zamanlamalar:")
                for l in cron_lines:
                    if not l.startswith("#"):
                        print(f"  {l}")
            else:
                print("📅 Aktif zamanlama yok")
    except Exception:
        print("Crontab erişilemiyor")


async def main():
    args = parse_args()

    if args.install_cron:
        install_cron(args)
        return

    if args.remove_cron:
        remove_cron(args)
        return

    if args.run_now:
        result = await run_scan(args)
        if result.get("success"):
            print("✅ Tarama tamamlandı")
        else:
            print(f"✗ Tarama başarısız: {result.get('error', '?')}")
        return

    if args.every_hours or args.every_day:
        try:
            await run_loop(args)
        except KeyboardInterrupt:
            logger.info("Scheduler durduruldu")
        return

    # Argüman verilmemişse yardım göster
    print("""
Recon Copilot Scheduler

Kullanım örnekleri:

  # Her gün gece 03:00'da otomatik tara:
  python scheduler.py -d hedef.com --every-day --time 03:00

  # Her 6 saatte bir tara:
  python scheduler.py -d hedef.com --every-hours 6

  # Crontab'a kur (sistem restart'ında da çalışır):
  python scheduler.py -d hedef.com --every-day --install-cron

  # Telegram bildirimleriyle:
  python scheduler.py -d hedef.com --every-day \\
    --telegram-token TOKEN --telegram-chat CHAT_ID

  # Hızlı mod (sadece subdomainler, 5 dk'da tamamlanır):
  python scheduler.py -d hedef.com --every-hours 2 --skip-full-scan

  # Hemen bir kez çalıştır:
  python scheduler.py -d hedef.com --run-now
""")


if __name__ == "__main__":
    asyncio.run(main())
