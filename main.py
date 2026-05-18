#!/usr/bin/env python3
"""
Recon Copilot v3 — Gelişmiş Bug Bounty Recon Motoru
=====================================================
✅ API key gerektirmez (opsiyonel Claude entegrasyonu)
✅ Yerel ML zekası (scikit-learn, 71 feature)
✅ 500+ güvenlik açığı pattern'i (knowledge base)
✅ Google Dorks otomatik üretimi (27 kategori)
✅ GitHub kod sızıntısı araması (14 dork)  
✅ Cloud güvenlik testi (S3/GCP/Azure/Firebase/DO)
✅ 8 ücretsiz API entegrasyonu
✅ Bounty tahmini + exact payload'lar

Kullanım:
  python3 main.py --demo --all
  python3 main.py -d hedef.com --all
  python3 main.py -d hedef.com --program "Şirket" --api-key sk-ant-...
"""

import asyncio, argparse, sys, json, time, logging
from pathlib import Path
from datetime import datetime

for noisy in ("aiohttp","asyncio","urllib3","charset_normalizer"):
    logging.getLogger(noisy).setLevel(logging.ERROR)

class C:
    RED="\033[91m"; GRN="\033[92m"; YLW="\033[93m"; BLU="\033[94m"
    PRP="\033[95m"; CYN="\033[96m"; WHT="\033[97m"; BOLD="\033[1m"
    DIM="\033[2m";  RST="\033[0m";  ORG="\033[38;5;208m"

if not sys.stdout.isatty():
    for a in ["RED","GRN","YLW","BLU","PRP","CYN","WHT","BOLD","DIM","RST","ORG"]:
        setattr(C, a, "")

RC = {"CRITICAL":C.RED+C.BOLD,"HIGH":C.ORG+C.BOLD,"MEDIUM":C.YLW,"LOW":C.CYN,"INFO":C.DIM}
RI = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🔵","INFO":"⚪"}

def banner():
    print(f"""\n{C.CYN}{C.BOLD}
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗  ██╗     {C.PRP}██╗   ██╗██████╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗ ██║     {C.PRP}██║   ██║╚════██╗
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗██║     {C.PRP}██║   ██║ █████╔╝
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚████║     {C.PRP}╚██╗ ██╔╝ ╚═══██╗
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚███║      {C.PRP}╚████╔╝ ██████╔╝
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚══╝      {C.PRP}╚═══╝  ╚═════╝{C.RST}
{C.DIM}  v3 · ML · Dorks · Cloud · 8 Ücretsiz API · 500+ Vuln Pattern{C.RST}
""")

def ph(t):   print(f"\n{C.BLU}{C.BOLD}▶ {t}{C.RST}\n{C.DIM}{'─'*64}{C.RST}")
def ok(m):   print(f"  {C.GRN}✓{C.RST} {m}")
def inf(m):  print(f"  {C.CYN}ℹ{C.RST} {m}")
def warn(m): print(f"  {C.YLW}⚠{C.RST} {m}")
def err(m):  print(f"  {C.RED}✗{C.RST} {m}", file=sys.stderr)
def done(m): print(f"\n{C.GRN}{C.BOLD}✅ {m}{C.RST}\n")

def sbar(s, w=12):
    f=int((s/100)*w); b="█"*f+"░"*(w-f)
    c=C.RED if s>=72 else C.ORG if s>=48 else C.YLW if s>=24 else C.DIM
    return f"{c}[{b}]{C.RST}"

def print_asset(rank, a, verbose=False):
    risk=a.risk_level.value; color=RC.get(risk,""); icon=RI.get(risk,"•")
    url=a.value if len(a.value)<=72 else a.value[:69]+"..."
    print(f"  {C.DIM}{rank:>3}.{C.RST} {icon} {color}{risk:<8}{C.RST} {sbar(a.score)} {C.BOLD}{a.score:>5.1f}{C.RST}  {url}")
    if risk in ("CRITICAL","HIGH") or verbose:
        if a.likely_vulns:
            print(f"       {C.DIM}Vulns :{C.RST} {C.YLW}{' | '.join(a.likely_vulns[:4])}{C.RST}")
        if a.parameters:
            print(f"       {C.DIM}Params:{C.RST} {' '.join(f'?{p}' for p in a.parameters[:5])}")
        if a.bounty_potential:
            print(f"       {C.DIM}Bounty:{C.RST} {C.GRN}{a.bounty_potential}{C.RST}")
        if a.ai_summary:
            print(f"       {C.PRP}AI    :{C.RST} {a.ai_summary[:115]}")
        if a.ai_suggestions:
            for s in a.ai_suggestions[:2]:
                print(f"       {C.CYN}→{C.RST} {s[:100]}")
        if a.ai_payloads:
            for p in a.ai_payloads[:2]:
                print(f"       {C.RED}$>{C.RST} {C.DIM}{p[:80]}{C.RST}")
        print()

def parse_args():
    p = argparse.ArgumentParser(prog="recon-copilot",
        description="🎯 Recon Copilot v3 — ML + Dorks + Cloud + 8 Ücretsiz API")
    p.add_argument("-d","--domain")
    p.add_argument("-l","--list")
    p.add_argument("--scope",  nargs="+")
    p.add_argument("--exclude",nargs="+")
    p.add_argument("--program")
    p.add_argument("--skip-subdomains", action="store_true")
    p.add_argument("--skip-urls",       action="store_true")
    p.add_argument("--skip-js",         action="store_true")
    p.add_argument("--skip-ai",         action="store_true")
    p.add_argument("--skip-probing",    action="store_true")
    p.add_argument("--skip-dorks",      action="store_true")
    p.add_argument("--skip-cloud",      action="store_true")
    p.add_argument("--skip-free-apis",  action="store_true")
    p.add_argument("--demo",            action="store_true")
    p.add_argument("--api-key",         help="Anthropic key (opsiyonel)")
    p.add_argument("--virustotal-key",  help="VirusTotal key (ücretsiz: virustotal.com)")
    p.add_argument("--shodan-key",      help="Shodan key (ücretsiz: shodan.io)")
    p.add_argument("--securitytrails-key", help="SecurityTrails key (ücretsiz)")
    p.add_argument("--github-token",    help="GitHub token (ücretsiz)")
    p.add_argument("--urlscan-key",     help="URLScan key (ücretsiz)")
    p.add_argument("-o","--output",  default="./recon_sessions")
    p.add_argument("--json",         action="store_true")
    p.add_argument("--markdown",     action="store_true")
    p.add_argument("--all",          action="store_true")
    p.add_argument("--top",          type=int, default=25)
    p.add_argument("-v","--verbose", action="store_true")
    p.add_argument("--nuclei",        action="store_true",
                   help="Nuclei ile tara (nuclei kurulu olmalı: sudo apt install nuclei)")
    p.add_argument("--bounty-mode", action="store_true",
                   help="Bounty Mode: Mobile API, Tech Fuzzer, SSRF Detector, Profit Dashboard")
    # Yeni modüller
    p.add_argument("--skip-secrets",    action="store_true", help="JS Secret Finder'ı atla")
    p.add_argument("--skip-permutation",action="store_true", help="Subdomain permutasyonu atla")
    p.add_argument("--telegram-token",  help="Telegram bot token (@BotFather'dan al)")
    p.add_argument("--telegram-chat",   help="Telegram chat ID (@userinfobot ile öğren)")
    # API Scanner argümanları
    p.add_argument("--import-collection", metavar="FILE",
                   help="Postman/OpenAPI JSON dosyası import et")
    p.add_argument("--auth-token",
                   help="API auth token (Bearer otomatik eklenir)")
    p.add_argument("--header", action="append", default=[],
                   metavar="KEY:VALUE",
                   help="Ekstra header (birden fazla kullanılabilir: --header X-Api-Key:abc)")
    p.add_argument("--schema-discovery", action="store_true",
                   help="API schema/doc endpoint'lerini tara")
    return p.parse_args()


async def main():
    args = parse_args()
    banner()

    if not args.domain and not args.list and not args.demo:
        err("Hedef belirtilmedi!")
        print(f"""
  {C.BOLD}Kullanım örnekleri:{C.RST}

  {C.GRN}# 1. Demo modu — hiç kurulum gerekmez{C.RST}
  python3 main.py --demo --all

  {C.GRN}# 2. Gerçek hedef — temel tarama{C.RST}
  python3 main.py -d example.com --all

  {C.GRN}# 3. Program bilgisiyle (AI daha iyi öneri verir){C.RST}
  python3 main.py -d example.com --program "Şirket Adı" --all

  {C.GRN}# 4. Tüm API'lerle maksimum güç{C.RST}
  python3 main.py -d example.com \\
    --api-key sk-ant-...            \\   (claude.ai → Settings → API Keys)
    --virustotal-key VT_KEY         \\   (virustotal.com → ücretsiz kayıt)
    --github-token ghp_...          \\   (github.com → Settings → Tokens)
    --shodan-key SHODAN_KEY         \\   (shodan.io → ücretsiz kayıt)
    --all

  {C.GRN}# 5. Hızlı tarama (sadece subdomainler){C.RST}
  python3 main.py -d example.com --skip-js --skip-probing --all
""")
        sys.exit(1)

    # Hedefler
    targets = []
    if args.demo:
        targets = ["techcorp.com"]
        inf("DEMO modu — gerçek HTTP isteği atılmaz, tüm ML analizi çalışır")
    elif args.domain:
        targets = [args.domain.strip().lower()]
    else:
        fp = Path(args.list)
        if not fp.exists():
            err(f"Dosya bulunamadı: {args.list}"); sys.exit(1)
        targets = [l.strip().lower() for l in fp.read_text().splitlines() if l.strip()]
        inf(f"{len(targets)} hedef yüklendi")

    from core.config import ReconConfig
    config = ReconConfig(
        targets=targets,
        scope_patterns=(args.scope or []) + [f"*.{t}" for t in targets] + targets,
        out_of_scope=args.exclude or [],
        skip_subdomains=args.skip_subdomains,
        skip_urls=args.skip_urls,
        skip_js=args.skip_js,
        skip_ai=args.skip_ai,
        skip_probing=args.skip_probing,
        demo_mode=args.demo,
        output_dir=args.output,
        top_n=args.top,
        api_key=args.api_key,
        program_name=args.program,
        verbose=args.verbose,
    )
    # CLI argümanları .env'i override eder (ikisi de çalışır)
    for attr, arg in [
        ("virustotal_key",     getattr(args,"virustotal_key",None)),
        ("shodan_key",         getattr(args,"shodan_key",None)),
        ("github_token",       getattr(args,"github_token",None)),
        ("chaos_key",          getattr(args,"chaos_key",None)),
        ("censys_id",          getattr(args,"censys_id",None)),
        ("censys_secret",      getattr(args,"censys_secret",None)),
        ("urlscan_key",        getattr(args,"urlscan_key",None)),
        ("bevigil_key",        getattr(args,"bevigil_key",None)),
        ("telegram_token",     getattr(args,"telegram_token",None)),
        ("telegram_chat",      getattr(args,"telegram_chat",None)),
        ("slack_webhook",      getattr(args,"slack_webhook",None)),
        ("mail_to",            getattr(args,"mail_to",None)),
        ("mail_password",      getattr(args,"mail_password",None)),
    ]:
        if arg: setattr(config, attr, arg)

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(name)s %(levelname)s %(message)s")
    else:
        logging.basicConfig(level=logging.WARNING)

    ph("KONFIGÜRASYON")
    inf(f"Hedef      : {', '.join(targets)}")
    gemini_key = getattr(config, 'gemini_key', None)
    if config.has_api_key:
        ai_mode_str = f"{C.GRN}Claude + Local ML{C.RST}"
    elif gemini_key:
        ai_mode_str = f"{C.GRN}Gemini + Local ML{C.RST}"
    else:
        ai_mode_str = f"{C.YLW}Local ML (offline){C.RST}"
    inf(f"AI Modu    : {ai_mode_str}")
    active = config.active_apis()
    if active:
        inf(f"Aktif      : {C.GRN}{', '.join(active)}{C.RST}")
    else:
        inf(f".env yok — temel tarama aktif")

    t0 = time.monotonic()

    # ── ANA PIPELINE ──────────────────────────────────────────────────────────
    from core.engine import ReconEngine
    engine = ReconEngine(config)
    last = [""]
    def prog(ph_n, pct):
        if ph_n != last[0]:
            last[0] = ph_n
            ok(f"{ph_n} ({pct}%)")

    ph("TARAMA BAŞLIYOR")
    # Yeni modül argümanlarını config'e aktar
    if hasattr(args, 'skip_secrets'):     config.skip_js_secrets   = args.skip_secrets
    if hasattr(args, 'skip_permutation'): config.skip_permutation  = args.skip_permutation
    if hasattr(args, 'nuclei'):           config.use_nuclei        = args.nuclei
    
    # API Scanner argümanları
    auth_token    = getattr(args, 'auth_token', None)
    extra_headers = {}
    for h in getattr(args, 'header', []):
        if ':' in h:
            k, _, v = h.partition(':')
            extra_headers[k.strip()] = v.strip()
    import_file   = getattr(args, 'import_collection', None)
    do_schema     = getattr(args, 'schema_discovery', False)
    
    session = await engine.run(progress_cb=prog)

    # ── SMART CRAWLER ──────────────────────────────────────────────────────────
    if not args.demo and not getattr(args, 'skip_probing', False):
        ph("🕷  SMART CRAWLER")
        try:
            from modules.crawler import SmartCrawler
            auth_hdrs = {}
            if auth_token:
                auth_hdrs["Authorization"] = f"Bearer {auth_token}"
            auth_hdrs.update(extra_headers)

            crawler = SmartCrawler(config, max_depth=3, max_pages=80)
            for target in targets:
                base = f"https://{target}"
                inf(f"Crawl: {base} (max 80 sayfa, derinlik 3)")
                crawl_assets, crawl_result = await crawler.crawl(base, auth_hdrs if auth_hdrs else None)
                if crawl_assets:
                    session.assets.extend(crawl_assets)
                    ok(f"{crawl_result.urls_crawled} sayfa, {crawl_result.new_endpoints} endpoint, "
                       f"{crawl_result.js_files_found} JS, {crawl_result.forms_found} form")
                    print(crawler.format_terminal(crawl_result, C))
                else:
                    ok("Crawl tamamlandı — ek endpoint bulunamadı")
        except Exception as e:
            warn(f"Crawler hatası: {e}")

    # ── DNS BRUTE FORCE ───────────────────────────────────────────────────────
    if not args.demo and not getattr(args, 'skip_subdomains', False):
        ph("🔤 DNS BRUTE FORCE (300 kelime)")
        try:
            from modules.dns_bruteforce import DNSBruteForcer
            bf = DNSBruteForcer(config)
            existing_subs = {a.value.replace('https://','').replace('http://','')
                            for a in session.assets
                            if a.asset_type.value == 'subdomain'}
            for target in targets:
                inf(f"Brute force: *.{target}")
                bf_assets = await bf.run(target, existing_subs)
                if bf_assets:
                    session.assets.extend(bf_assets)
                    print(bf.format_terminal(bf_assets, C))
                else:
                    ok("Brute force tamamlandı — yeni subdomain bulunamadı")
        except Exception as e:
            warn(f"DNS brute force hatası: {e}")

    # ── PARAMETRE MADENCİLİĞİ ────────────────────────────────────────────────
    mined_params = {}
    if not args.demo:
        ph("🔎 PARAMETRE MADENCİLİĞİ (Wayback + mevcut)")
        try:
            from modules.param_miner import ParamMiner
            pm = ParamMiner(config)
            for target in targets:
                mined_params = await pm.mine(target, session.assets)
                print(pm.format_terminal(mined_params, C))
        except Exception as e:
            warn(f"Param miner hatası: {e}")

    # ── Yeniden skorla (yeni asset'ler eklendi) ────────────────────────────────
    if len(session.assets) > len(session.prioritized):
        from modules.prioritizer import Prioritizer
        pri = Prioritizer(config)
        all_scored = pri.run(session.assets)
        session.prioritized = all_scored[:config.top_n]
        session.compute_stats()
        inf(f"Yeniden skorlandı: {len(session.assets)} asset → {session.risk_counts}")

    # ── API SCANNER ────────────────────────────────────────────────────────────
    schema_findings   = []
    collection_assets = []
    
    from modules.api_scanner import (
        PostmanOpenAPIParser, AuthenticatedScanner, APISchemaDiscovery
    )
    
    # Auth scanner — token varsa tüm isteklere ekle
    auth_scanner = AuthenticatedScanner(
        auth_token=auth_token,
        extra_headers=extra_headers,
    )
    if auth_token:
        inf(f"Auth token aktif — tüm API isteklerine enjekte ediliyor")
    if extra_headers:
        inf(f"Ekstra header'lar: {', '.join(extra_headers.keys())}")
    
    # Postman / OpenAPI collection import
    if import_file:
        ph(f"📂 COLLECTION IMPORT: {import_file}")
        parser = PostmanOpenAPIParser()
        base_url = f"https://{targets[0]}" if targets else None
        collection_assets = parser.parse_file(import_file, base_url)
        if collection_assets:
            ok(f"{len(collection_assets)} endpoint import edildi")
            session.assets.extend(collection_assets)
            # Yeniden skorla
            from modules.prioritizer import Prioritizer
            pri = Prioritizer(config)
            new_scored = pri.run(collection_assets)
            crit_new = [a for a in new_scored if a.risk_level.value == "CRITICAL"]
            ok(f"Import sonrası: {len(crit_new)} kritik endpoint")
            # Top listeye ekle
            session.prioritized = pri.run(session.assets)[:config.top_n]
        else:
            warn(f"Collection parse edilemedi: {import_file}")
    
    # Schema discovery
    if do_schema or getattr(args, 'bounty_mode', False):
        ph("🔍 API SCHEMA DISCOVERY")
        schema_disc = APISchemaDiscovery(auth_scanner)
        for target in targets:
            base = f"https://{target}"
            inf(f"Taraniyor: {base}")
            findings = await schema_disc.discover(base)
            schema_findings.extend(findings)
            if findings:
                ok(f"{len(findings)} schema/doc endpoint bulundu!")
                print(schema_disc.format_terminal(findings, C))
                # Bulunanları asset olarak ekle
                for sf in findings:
                    from core.models import RiskLevel
                    a = __import__('core.models', fromlist=['ReconAsset']).ReconAsset(
                        asset_type=__import__('core.models', fromlist=['AssetType']).AssetType.ENDPOINT,
                        value=sf.url,
                        domain=target,
                        source="schema_discovery",
                        tags=["schema-exposed", sf.schema_type],
                        likely_vulns=["Info Disclosure", "API Enumeration"],
                    )
                    session.assets.append(a)
            else:
                ok("Schema discovery tamamlandı — public doc bulunamadı")

    # ── DORK ENGINE ───────────────────────────────────────────────────────────
    dork_results = []
    from modules.dorks import DorkEngine
    dork_engine = DorkEngine(config)

    if not args.skip_dorks:
        if args.demo:
            # Demo: sadece URL üret, gerçek arama yapma
            for target in targets:
                dork_results.extend(dork_engine._generate_dork_urls(target))
            inf(f"Demo: {len(dork_results)} dork URL üretildi (Google'da kendin ara)")
        else:
            ph("DORK & GITHUB TARAMASI")
            for target in targets:
                ok(f"Dork taraması: {target}")
                results = await dork_engine.run(target)
                dork_results.extend(results)
                ok(f"{len(results)} dork sonucu")

    # ── FREE API COLLECTOR ────────────────────────────────────────────────────
    if not args.skip_free_apis and not args.demo:
        ph("ÜCRETSİZ API'LER (8 kaynak)")
        try:
            from modules.free_apis import FreeAPICollector
            api_col = FreeAPICollector(config)
            for target in targets:
                ok(f"API toplama: {target}")
                extra = await api_col.run(target)
                session.assets.extend(extra)
                ok(f"{len(extra)} yeni asset eklendi")
        except Exception as e:
            warn(f"Free API atlandı: {e}")

    # ── CLOUD TESTER ──────────────────────────────────────────────────────────
    cloud_findings = []
    if not args.skip_cloud:
        ph("CLOUD GÜVENLİK TESTİ")
        try:
            from modules.cloud_tester import CloudTester
            tester = CloudTester(config)
            if args.demo:
                inf("Demo: Cloud test simülasyonu (gerçek istek yok)")
                # Shodan sorgularını göster
                sq = dork_engine.generate_shodan_queries(targets[0])
                inf(f"Shodan sorguları (shodan.io'da çalıştır):")
                for q in sq[:5]:
                    print(f"    {q}")
            else:
                for target in targets:
                    ok(f"Cloud test: {target}")
                    findings, msgs = await tester.run(target)
                    cloud_findings.extend(findings)
                    for msg in msgs:
                        inf(msg)
        except Exception as e:
            warn(f"Cloud test atlandı: {e}")

    elapsed = time.monotonic() - t0

    # ── JS SECRET FINDER SONUÇLARI ─────────────────────────────────────────
    js_secrets = getattr(session, 'js_secrets', [])
    if js_secrets:
        ph(f"🔑 JS SECRET FINDER — {len(js_secrets)} SECRET BULUNDU")
        from modules.js_secrets import JSSecretFinder
        finder = JSSecretFinder(config)
        print(finder.format_terminal(js_secrets, C))
    
    # ── SUBDOMAIN PERMUTATION SONUÇLARI ───────────────────────────────────
    perm_results = getattr(session, 'permutation_results', [])
    if perm_results:
        ph(f"🌐 SUBDOMAIN PERMUTATION — {len(perm_results)} YENİ SUBDOMAİN")
        from modules.subdomain_permutation import SubdomainPermutator
        permutator = SubdomainPermutator(config)
        print(permutator.format_terminal(perm_results, C))
    
    # ── SQLITE DIFF — YENİ ASSET'LER ──────────────────────────────────────
    all_diffs = (getattr(session,'asset_diffs',[]) + 
                 getattr(session,'secret_diffs',[]) + 
                 getattr(session,'permutation_diffs',[]))
    if all_diffs:
        ph(f"🆕 CRITICAL NEW ASSETS — {len(all_diffs)} DEĞİŞİKLİK")
        from modules.persistence import PersistenceEngine
        db = PersistenceEngine()
        print(db.format_diffs_terminal(all_diffs, C))
    
    # ── TELEGRAM BİLDİRİMLERİ ─────────────────────────────────────────────
    tg_token = getattr(args, 'telegram_token', None)
    tg_chat  = getattr(args, 'telegram_chat',  None)
    if tg_token and tg_chat:
        ph("📱 TELEGRAM BİLDİRİMLERİ GÖNDERİLİYOR")
        from modules.notifier import TelegramNotifier
        notifier = TelegramNotifier(tg_token, tg_chat)
        domain   = targets[0] if targets else "unknown"
        try:
            await notifier.notify_scan_complete(session, domain)
            ok("Özet bildirimi gönderildi")
            if session.prioritized:
                await notifier.notify_critical_assets(session, domain)
                ok("Kritik asset bildirimleri gönderildi")
            if js_secrets:
                await notifier.notify_js_secrets(js_secrets, domain)
                ok("JS secret bildirimleri gönderildi")
            if perm_results:
                await notifier.notify_permutations(perm_results, domain)
                ok("Permutation bildirimleri gönderildi")
            if all_diffs:
                await notifier.notify_new_assets(all_diffs, domain)
                ok("Yeni asset diff bildirimleri gönderildi")
        except Exception as e:
            warn(f"Telegram bildirimi hatası: {e}")
    
    # ── BOUNTY MODE ────────────────────────────────────────────────────────
    mobile_findings = []
    fuzz_result     = None
    ssrf_candidates = []
    profit_entries  = []

    if getattr(args, 'bounty_mode', False):
        from modules.bounty_mode import (
            MobileAPIDiscovery, TechStackFuzzer, SSRFDetector, ProfitDashboard
        )
        ph("🎯 BOUNTY MODE AKTİF")

        # 1. Mobile API Discovery
        ok("Mobile API endpoint'leri taranıyor...")
        mobile_finder   = MobileAPIDiscovery()
        mobile_findings = mobile_finder.analyze(session.assets)
        ok(f"{len(mobile_findings)} mobil/API endpoint tespit edildi")

        # 2. Tech-Stack Smart Fuzzer
        all_tech = list({t for a in session.assets for t in (a.tech_names or [])})
        if all_tech and targets:
            ok(f"Tech-stack fuzzing planı üretiliyor: {', '.join(all_tech[:4])}")
            fuzzer      = TechStackFuzzer()
            fuzz_result = fuzzer.generate(targets[0], all_tech)
            if fuzz_result:
                ok(f"{fuzz_result.total_paths} path + ffuf/nuclei komutları hazır")

        # 3. SSRF Parameter Detector
        ok("SSRF-prone parametreler taranıyor...")
        ssrf_det        = SSRFDetector()
        ssrf_candidates = ssrf_det.analyze(session.assets)
        if ssrf_candidates:
            crit_ssrf = [c for c in ssrf_candidates if c.severity == 'critical']
            ok(f"{len(ssrf_candidates)} SSRF adayı ({len(crit_ssrf)} kritik)")
        else:
            ok("SSRF-prone parametre tespit edilmedi")

        # 4. Profit Dashboard
        ok("Profit skoru hesaplanıyor (Impact × Probability)...")
        profit_gen    = ProfitDashboard()
        profit_entries = profit_gen.generate(session.assets, mobile_findings)
        ok(f"{len(profit_entries)} hedef karlılık sırasına göre sıralandı")

    # ── SONUÇLAR ──────────────────────────────────────────────────────────────
    ph("SONUÇLAR")
    rc = session.risk_counts
    print(f"""
  {C.BOLD}Tarama Özeti{C.RST}
  ╔══════════════════════════════════════════════╗
  ║  Session:      {session.session_id:<27} ║
  ║  Hedef:        {str(len(targets)):<27} ║
  ║  Toplam Asset: {str(len(session.assets)):<27} ║
  ║  Subdomain:    {str(session.total_subdomains):<27} ║
  ║  URL/API:      {str(session.total_urls):<27} ║
  ║  JS Dosyası:   {str(session.total_js_files):<27} ║
  ║  Ort. Skor:    {str(session.avg_score):<27} ║
  ║  Süre:         {f"{elapsed:.1f}s":<27} ║
  ╚══════════════════════════════════════════════╝

  {C.RED}  🔴 KRİTİK : {rc.get('CRITICAL',0)}{C.RST}
  {C.ORG}  🟠 YÜKSEK  : {rc.get('HIGH',0)}{C.RST}
  {C.YLW}  🟡 ORTA    : {rc.get('MEDIUM',0)}{C.RST}
  {C.CYN}  🔵 DÜŞÜK   : {rc.get('LOW',0)}{C.RST}
""")

    # Cloud bulgular
    if cloud_findings:
        ph(f"☁️  CLOUD BULGULARI — {len(cloud_findings)} adet")
        for cf in cloud_findings[:6]:
            icon={"critical":"🔴","high":"🟠","medium":"🟡"}.get(cf.severity,"⚪")
            print(f"  {icon} {cf.service.upper()} {cf.finding_type}")
            print(f"     {C.CYN}{cf.resource_url[:80]}{C.RST}")
            print(f"     {cf.evidence[:100]}")
            print(f"     {C.GRN}💰 {cf.bounty_note}{C.RST}\n")

    # Dork özeti
    github_results = [d for d in dork_results if d.source == "github"]
    wayback_results = [d for d in dork_results if d.source == "wayback_dork"]
    dork_urls = [d for d in dork_results if d.source == "google_dork"]

    if dork_results:
        ph("🔍 DORK SONUÇLARI")
        if github_results:
            ok(f"GitHub: {len(github_results)} potansiyel leak")
            for d in github_results[:3]:
                print(f"     🚨 {d.explanation}: {d.url[:70]}")
        if wayback_results:
            crit_wb = [d for d in wayback_results if d.risk == "critical"]
            ok(f"Wayback hassas dosyalar: {len(wayback_results)} ({len(crit_wb)} kritik)")
        if dork_urls:
            ok(f"Google Dork URL'leri: {len(dork_urls)} adet (dork_report.md'de tam liste)")
            high_dorks = [d for d in dork_urls if d.risk in ("critical","high")]
            print(f"     {C.YLW}Öncelikli dorklar:{C.RST}")
            for d in high_dorks[:4]:
                icon={"critical":"🔴","high":"🟠"}.get(d.risk,"🟡")
                print(f"     {icon} {d.explanation[:80]}")

    # AI analiz
    if session.ai_summary:
        ph("🤖 AI ANALİZİ (Local ML)")
        print(f"  {session.ai_summary}\n")

    if session.ai_quick_wins:
        print(f"  {C.GRN}{C.BOLD}⚡ Önce Bunları Dene (5 dakika):{C.RST}")
        for i, qw in enumerate(session.ai_quick_wins, 1):
            print(f"  {i}. {qw}")
        print()

    # Top findings
    ph(f"🏆 EN İYİ {len(session.prioritized)} HEDEF (ML Skoruna Göre)")
    print(f"\n  {'#':>3}  {'RİSK':<8}  {'SKOR ÇUBUĞU':>14}  {'SKOR':>5}  URL\n")
    for i, a in enumerate(session.prioritized, 1):
        print_asset(i, a, verbose=args.verbose)

    # #1 Detay
    if session.prioritized:
        top = session.prioritized[0]
        bd = top.score_breakdown
        ph("#1 HEDEF — DETAY")
        print(f"\n  {C.BOLD}{top.value}{C.RST}")
        labels = [("Path   ","path"),("Params ","params"),("Status ","status"),
                  ("Tech   ","tech"),("Context","context"),("Bonus  ","type")]
        for lbl, key in labels:
            v = bd.get(key, 0)
            print(f"  ├── {lbl}: {v:>5.1f}")
        print(f"  {'─'*22}")
        rc_c = RC.get(top.risk_level.value,"")
        print(f"  TOPLAM: {top.score:.1f}/100 → {rc_c}{top.risk_level.value}{C.RST}")
        if top.likely_vulns:
            print(f"\n  {C.YLW}Muhtemel açıklar: {' | '.join(top.likely_vulns[:4])}{C.RST}")
        if top.bounty_potential:
            print(f"  {C.GRN}Bounty tahmini: {top.bounty_potential}{C.RST}")
        if top.ai_payloads:
            print(f"\n  {C.RED}Payload'lar:{C.RST}")
            for pl in top.ai_payloads[:3]:
                print(f"  {C.DIM}$>{C.RST} {pl}")

    # Öneriler
    if session.ai_recommendations:
        ph("🎯 TEST ÖNERİLERİ (Öncelik Sırasında)")
        for i, rec in enumerate(session.ai_recommendations[:6], 1):
            print(f"  {i}. {rec}\n")

    # ── EXPORT ────────────────────────────────────────────────────────────────
    out_path = config.output_path
    out_path.mkdir(parents=True, exist_ok=True)
    exported = []

    if args.json or args.all:
        jp = _export_json(session, cloud_findings, dork_results, out_path)
        exported.append(f"📄 recon.json     : {jp}")

    if args.markdown or args.all:
        mp = _export_markdown(session, cloud_findings, dork_results, out_path)
        exported.append(f"📝 recon_report.md: {mp}")

    # Dork raporu
    if dork_results:
        dp = out_path / "dork_report.md"
        dp.write_text(dork_engine.format_report(targets[0], dork_results), encoding="utf-8")
        exported.append(f"🔍 dork_report.md : {dp}")

    # Cloud raporu
    if cloud_findings:
        from modules.cloud_tester import CloudTester
        ct = CloudTester(config)
        cp = out_path / "cloud_report.md"
        cp.write_text(ct.format_report(cloud_findings), encoding="utf-8")
        exported.append(f"☁️  cloud_report.md: {cp}")

    # Bounty mode markdown raporu
    if getattr(args, 'bounty_mode', False):
        bm_lines = [
            "# 🎯 Bounty Mode Raporu",
            f"**Hedef:** {targets[0] if targets else '?'}  ",
            f"**Tarih:** {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            "",
        ]
        if profit_entries:
            from modules.bounty_mode import ProfitDashboard as PD
            bm_lines.append(PD().format_markdown(profit_entries))
        if ssrf_candidates:
            bm_lines += ["## 🌐 SSRF Adayları — Test Komutları\n"]
            bm_lines.append("> ⚠️ Yalnızca izin verilen hedeflerde çalıştır\n")
            for c in ssrf_candidates[:8]:
                icon = "🔴" if c.severity=="critical" else "🟠" if c.severity=="high" else "🟡"
                bm_lines += [
                    f"### {icon} `?{c.parameter}` — {c.url}",
                    f"- **Risk:** {c.severity.upper()} | {c.description}",
                    "\n**interactsh testi:**",
                    f"```bash\n{c.interactsh_command}\n```",
                    "\n**Hızlı curl testleri:**",
                ]
                for cmd in c.curl_commands[:2]:
                    bm_lines.append(f"```bash\n{cmd}\n```")
                bm_lines.append("")
        if fuzz_result:
            bm_lines += [
                "## 🔧 Tech-Stack Smart Fuzzing\n",
                f"**Teknoloji:** {', '.join(fuzz_result.tech_stack)}  ",
                f"**Toplam path:** {fuzz_result.total_paths}\n",
                "### ffuf Komutu (Yetkili Hedefte Çalıştır)",
                f"```bash\n{fuzz_result.ffuf_command}\n```",
                "\n### Nuclei Komutu",
                f"```bash\n{fuzz_result.nuclei_command}\n```",
                "\n### Kritik Path'ler (Önce Bunları Dene)",
            ]
            for path, desc, risk in fuzz_result.paths_to_test:
                if risk in ("critical", "high"):
                    icon = "🔴" if risk=="critical" else "🟠"
                    bm_lines.append(f"- {icon} `{path}` — {desc}")
        bm_lines.append("\n---\n> ⚠️ Yalnızca açık izin verilen bug bounty hedeflerinde kullan.")
        bm_path = out_path / "bounty_mode.md"
        out_path.mkdir(parents=True, exist_ok=True)
        bm_path.write_text("\n".join(bm_lines), encoding="utf-8")
        exported.append(f"💰 bounty_mode.md: {bm_path}")

    if exported:
        ph("📁 KAYDEDILEN DOSYALAR")
        for ef in exported:
            ok(ef)

    # ── BİLDİRİMLER ──────────────────────────────────────────────────────────
    domain = targets[0] if targets else "unknown"
    
    # Mail bildirimi (.env'deki MAIL_TO, MAIL_APP_PASSWORD otomatik)
    if config.has_mail:
        ph("📧 MAIL GÖNDERİLİYOR")
        try:
            from modules.notifier import MailNotifier
            mailer = MailNotifier(config.mail_to, config.mail_from or config.mail_to, config.mail_password)
            ok_mail = mailer.notify_scan(session, domain)
            if ok_mail:
                ok(f"Mail gönderildi → {config.mail_to}")
            else:
                warn("Mail gönderilemedi — Gmail App Password doğru mu?")
        except Exception as e:
            warn(f"Mail hatası: {e}")

    # Telegram (.env'deki TOKEN + CHAT otomatik)
    if config.has_telegram:
        try:
            from modules.notifier import TelegramNotifier
            tg = TelegramNotifier(config.telegram_token, config.telegram_chat)
            await tg.notify_scan_complete(session, domain)
            await tg.notify_critical_assets(session, domain)
            js_secs = getattr(session,'js_secrets',[])
            if js_secs: await tg.notify_js_secrets(js_secs, domain)
            perms = getattr(session,'permutation_results',[])
            if perms: await tg.notify_permutations(perms, domain)
        except Exception as e:
            warn(f"Telegram hatası: {e}")

    # Slack (.env'deki SLACK_WEBHOOK otomatik)
    if config.slack_webhook:
        try:
            from modules.notifier import SlackNotifier
            slack = SlackNotifier(config.slack_webhook)
            await slack.notify_critical(session, domain)
        except Exception as e:
            warn(f"Slack hatası: {e}")

    done(f"{elapsed:.1f}s — Session: {session.session_id}")

    crit_count = rc.get("CRITICAL", 0)
    if crit_count:
        print(f"  {C.RED}{C.BOLD}🎯 {crit_count} KRİTİK hedef — recon_report.md aç ve oradan başla!{C.RST}")
    if cloud_findings:
        cc = len([f for f in cloud_findings if f.severity == "critical"])
        if cc:
            print(f"  {C.RED}{C.BOLD}🚨 {cc} cloud açığı — cloud_report.md HEMEN incele!{C.RST}")
    if github_results:
        print(f"  {C.RED}🚨 GitHub'da {len(github_results)} potansiyel leak — dork_report.md'ye bak!{C.RST}")
    if not config.has_api_key:
        print(f"  {C.DIM}💡 --api-key ekle: claude.ai → Settings → API Keys (Pro planda ücretsiz){C.RST}")
    print()


def _export_json(session, cloud_findings, dork_results, out_dir):
    def ad(a):
        return {"url":a.value,"type":a.asset_type.value,"domain":a.domain,
                "source":a.source,"score":a.score,"risk_level":a.risk_level.value,
                "bounty_potential":a.bounty_potential,"score_breakdown":a.score_breakdown,
                "tags":a.tags,"likely_vulns":a.likely_vulns,"status_code":a.status_code,
                "tech_stack":a.tech_names,"parameters":a.parameters,
                "parameter_types":a.parameter_types,"cors_misconfigured":a.cors_misconfigured,
                "ai_summary":a.ai_summary,"ai_suggestions":a.ai_suggestions,
                "ai_payloads":a.ai_payloads}
    data = {
        "meta":{"tool":"Recon Copilot v3","session_id":session.session_id,
                "targets":session.targets,"program":session.program_name,
                "started_at":session.started_at,"finished_at":session.finished_at},
        "stats":{"total_assets":len(session.assets),"risk_counts":session.risk_counts,
                 "avg_score":session.avg_score,"max_score":session.max_score},
        "ai_analysis":{"summary":session.ai_summary,"attack_surface":session.ai_attack_surface,
                       "quick_wins":session.ai_quick_wins,"recommendations":session.ai_recommendations},
        "prioritized":[ad(a) for a in session.prioritized],
        "all_assets":[ad(a) for a in session.assets],
        "cloud_findings":[{"service":f.service,"url":f.resource_url,"type":f.finding_type,
                           "severity":f.severity,"evidence":f.evidence,"bounty":f.bounty_note}
                          for f in cloud_findings],
        "dork_results":[{"source":d.source,"risk":d.risk,"category":d.category,
                         "url":d.url,"explanation":d.explanation}
                        for d in dork_results[:60]],
    }
    p = out_dir/"recon.json"
    p.write_text(json.dumps(data,indent=2,ensure_ascii=False))
    return str(p)


def _export_markdown(session, cloud_findings, dork_results, out_dir):
    rc = session.risk_counts
    prog = session.program_name or (session.targets[0] if session.targets else "Hedef")
    L = [
        f"# 🎯 Recon Copilot v3 — {prog}",
        f"\n**Session:** `{session.session_id}` | **Tarih:** {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"**Hedefler:** {chr(44).join(session.targets)} | **Toplam:** {len(session.assets)} asset",
        "\n---\n",
        "## 📊 Risk Özeti\n",
        "| Risk | Sayı | Bounty |","|------|------|--------|",
        f"| 🔴 KRİTİK | {rc.get('CRITICAL',0)} | $2,000–$25,000+ |",
        f"| 🟠 YÜKSEK | {rc.get('HIGH',0)} | $500–$10,000 |",
        f"| 🟡 ORTA | {rc.get('MEDIUM',0)} | $100–$500 |",
        f"| 🔵 DÜŞÜK | {rc.get('LOW',0)} | $50–$200 |","",
    ]
    if cloud_findings:
        L += ["\n---\n","## ☁️ Cloud Güvenlik\n"]
        for f in cloud_findings:
            icon={"critical":"🔴","high":"🟠","medium":"🟡"}.get(f.severity,"⚪")
            L += [f"### {icon} {f.service.upper()} — {f.finding_type}",
                  f"- **URL:** `{f.resource_url}`",f"- **Kanıt:** {f.evidence}",
                  f"- **💰 Bounty:** {f.bounty_note}",""]
    high_dorks = [d for d in dork_results if d.risk in ("critical","high") and d.source != "google_dork"]
    if high_dorks:
        L += ["\n---\n","## 🚨 Kritik Dork Bulguları\n"]
        for d in high_dorks[:8]:
            L.append(f"- **[{d.source}]** {d.explanation}: [{d.url[:60]}]({d.url})")
    if session.ai_summary:
        L += ["\n---\n","## 🤖 AI Analizi\n",session.ai_summary,""]
    if session.ai_quick_wins:
        L += ["\n## ⚡ Hızlı Kontroller\n"]
        for i,q in enumerate(session.ai_quick_wins,1): L.append(f"{i}. {q}")
    if session.ai_recommendations:
        L += ["\n## 🎯 Test Önerileri\n"]
        for i,r in enumerate(session.ai_recommendations,1): L.append(f"{i}. {r}")
    L += ["\n---\n","## 🏆 Öncelikli Hedefler\n",
          "| # | Risk | Skor | Bounty | URL |","|---|------|------|--------|-----|"]
    for i,a in enumerate(session.prioritized,1):
        icon=RI.get(a.risk_level.value,"")
        L.append(f"| {i} | {icon} {a.risk_level.value} | {a.score:.1f} | {a.bounty_potential or '—'} | `{a.value}` |")
    L += ["\n---\n","## 🔍 Detaylı Bulgular\n"]
    for a in session.prioritized:
        if a.risk_level.value not in ("CRITICAL","HIGH"): continue
        L += [f"### `{a.value}`\n",
              f"- **Risk:** {a.risk_level.value} ({a.score:.1f}/100)",
              f"- **Bounty:** {a.bounty_potential or '—'}",
              f"- **Status:** {a.status_code or '?'}",
              f"- **Tech:** {chr(44).join(a.tech_names) if a.tech_names else '—'}",
              f"- **Params:** `{chr(44).join(a.parameters)}`" if a.parameters else "- **Params:** yok",
              f"- **Açıklar:** {chr(44).join(a.likely_vulns)}" if a.likely_vulns else ""]
        if a.ai_summary: L += ["",f"**AI:** {a.ai_summary}"]
        if a.ai_suggestions:
            L += ["","**Test Adımları:**"]
            for s in a.ai_suggestions: L.append(f"1. {s}")
        if a.ai_payloads:
            L += ["","**Payload'lar:**"]
            for pl in a.ai_payloads[:3]: L.append(f"```\n{pl}\n```")
        if a.score_breakdown:
            bd=a.score_breakdown
            L += ["","**Skor:**","```",
                  f"Path:{bd.get('path',0):.0f} Params:{bd.get('params',0):.0f} Status:{bd.get('status',0):.0f}",
                  f"Tech:{bd.get('tech',0):.0f} Context:{bd.get('context',0):.0f} Total:{a.score:.0f}/100","```"]
        L.append("")
    subs=[a for a in session.assets if a.asset_type.value=="subdomain"]
    if subs:
        L += ["\n---\n","## 🌐 Subdomainler\n","| URL | Status | Tech | Skor |","|-----|--------|------|------|"]
        for s in sorted(subs,key=lambda x:x.score,reverse=True):
            tech=chr(44).join(s.tech_names[:2]) if s.tech_names else "—"
            L.append(f"| `{s.value}` | {s.status_code or '—'} | {tech} | {s.score:.0f} |")
    L += ["\n---\n","*Recon Copilot v3 — ML + Dorks + Cloud + 8 API*",
          "\n> ⚠️ Yalnızca yetkili hedeflerde kullan."]
    p = out_dir/"recon_report.md"
    p.write_text("\n".join(L),encoding="utf-8")
    return str(p)


if __name__ == "__main__":
    asyncio.run(main())
