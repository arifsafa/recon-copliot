# 🎯 Recon Copilot v3

**ML-Destekli Bug Bounty Keşif ve API Güvenlik Test Motoru**

> ⚠️ Yalnızca açık izin verilen bug bounty hedeflerinde kullan.

---

## Kurulum

```bash
pip install aiohttp numpy scikit-learn dnspython
cp .env.template .env
nano .env   # API key'lerini doldur
python3 main.py --demo --all
```

---

## Temel Komutlar

```bash
# Temel tarama
python3 main.py -d hedef.com --all

# Bounty mode + schema discovery
python3 main.py -d hedef.com --bounty-mode --schema-discovery --all

# Postman collection import
python3 main.py -d hedef.com --import-collection api.json --all

# Auth token ile authenticated scan
python3 main.py -d hedef.com --auth-token "eyJ..." --schema-discovery --all

# Ekstra header
python3 main.py -d hedef.com --header "X-Api-Key:abc123" --all

# Nuclei ile (nuclei kurulu ise)
python3 main.py -d hedef.com --nuclei --all

# Otomatik tekrarlayan tarama
python3 scheduler.py -d hedef.com --every-day --time 03:00 --install-cron
```

---

## .env Dosyası

```bash
cp .env.template .env
```

Bir kere doldur, bir daha key yazma:

```
GEMINI_KEY=AIzaSy...          # aistudio.google.com (ücretsiz)
VIRUSTOTAL_KEY=...             # virustotal.com (ücretsiz)
GITHUB_TOKEN=ghp_...           # github.com/settings/tokens
SHODAN_KEY=...                 # shodan.io (ücretsiz)
CHAOS_KEY=...                  # chaos.projectdiscovery.io
MAIL_TO=mail@gmail.com         # bildirim maili
MAIL_APP_PASSWORD=...          # Gmail App Password
```

---

## Modüller

| Modül | Ne yapıyor |
|-------|-----------|
| `ml/scorer.py` | 71 feature ML scoring |
| `ml/knowledge_base.py` | 500+ vuln pattern |
| `ml/local_ai.py` | Gemini / Claude / Local ML |
| `modules/api_scanner.py` | OpenAPI/Postman parser, auth, schema discovery |
| `modules/js_secrets.py` | 61 secret pattern |
| `modules/cloud_tester.py` | AWS/GCP/Azure/Firebase/DO |
| `modules/nuclei_scanner.py` | Nuclei CVE taraması |
| `modules/graphql_scanner.py` | GraphQL introspection |
| `modules/bounty_mode.py` | Mobile API, SSRF, Profit Dashboard |
| `modules/persistence.py` | SQLite diff (yeni asset takibi) |
| `modules/notifier.py` | Mail/Telegram/Slack/Discord |
| `scheduler.py` | Otomatik tekrarlayan tarama |

---

## GitHub

```bash
git init
git add .
git commit -m "Recon Copilot v3 - Initial commit"
git remote add origin https://github.com/KULLANICI/recon-copilot.git
git push -u origin main
```

---

⚠️ Yalnızca yetkili hedeflerde kullan.
