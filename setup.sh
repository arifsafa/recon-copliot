#!/bin/bash
set -e

echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║   Recon Copilot v3 — Kurulum                 ║"
echo "╚══════════════════════════════════════════════╝"
echo ""

# Python kontrolü
python3 --version 2>/dev/null || {
    echo "HATA: Python 3 bulunamadı. python.org adresinden indirin."
    exit 1
}
echo "✓ Python bulundu"

# Pip kurulumu
echo "Kütüphaneler kuruluyor..."
pip3 install aiohttp numpy scikit-learn dnspython --break-system-packages 2>/dev/null \
    || pip3 install aiohttp numpy scikit-learn dnspython
echo "✓ Kütüphaneler kuruldu"

# Test çalıştır
echo ""
echo "Test yapılıyor (demo modu)..."
python3 main.py --demo 2>&1 | tail -5
echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║   ✅ Kurulum tamamlandı!                     ║"
echo "║                                              ║"
echo "║   Demo:  python3 main.py --demo --all        ║"
echo "║   Gerçek: python3 main.py -d hedef.com --all ║"
echo "╚══════════════════════════════════════════════╝"
