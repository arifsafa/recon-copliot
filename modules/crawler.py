"""
modules/crawler.py — Recon Copilot v3 Smart Web Crawler
========================================================
Gerçek araçlarla (Katana, GoSpider) aynı mantık:
- Sayfaları ziyaret et, linkleri takip et
- JS dosyalarından endpoint çıkar
- Form'ları bul, parametre topla
- Derinlik sınırlı crawl (max 3 seviye)
- robots.txt ve sitemap.xml otomatik parse

Bu modül aracın en kritik eksikliğini kapatıyor:
Pasif kaynaklar yetersizse, aktif crawl ile endpoint keşfet.
"""

import asyncio
import aiohttp
import re
import logging
from typing import List, Set, Dict, Optional, Tuple
from urllib.parse import urlparse, urljoin, parse_qs
from dataclasses import dataclass, field
from collections import deque

from core.models import ReconAsset, AssetType

logger = logging.getLogger(__name__)

# Link çıkarma pattern'leri
HREF_PATTERN  = re.compile(r'href=["\']([^"\']+)["\']', re.I)
SRC_PATTERN   = re.compile(r'src=["\']([^"\']+)["\']', re.I)
ACTION_PATTERN = re.compile(r'action=["\']([^"\']+)["\']', re.I)
JS_URL_PATTERN = re.compile(r'''["']((?:/[a-zA-Z0-9_\-./]+(?:\?[a-zA-Z0-9_=&%+.]*)?))["']''')
FORM_INPUT_PATTERN = re.compile(
    r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>', re.I
)
FORM_PATTERN = re.compile(
    r'<form[^>]*action=["\']([^"\']*)["\'][^>]*method=["\']([^"\']*)["\']',
    re.I
)

# Atlanacak uzantılar
SKIP_EXTENSIONS = {
    '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.woff',
    '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.pdf', '.zip', '.tar',
    '.gz', '.rar', '.7z', '.exe', '.dll', '.dmg', '.iso',
}

# Atlanacak domain'ler
SKIP_DOMAINS = {
    'google.com', 'facebook.com', 'twitter.com', 'linkedin.com',
    'youtube.com', 'instagram.com', 'github.com', 'cdn.jsdelivr.net',
    'cdnjs.cloudflare.com', 'fonts.googleapis.com', 'ajax.googleapis.com',
    'maxcdn.bootstrapcdn.com',
}


@dataclass
class CrawlResult:
    """Crawl sonuçları."""
    urls_crawled: int = 0
    new_endpoints: int = 0
    js_files_found: int = 0
    forms_found: int = 0
    params_discovered: int = 0
    robots_paths: List[str] = field(default_factory=list)
    sitemap_urls: List[str] = field(default_factory=list)


class SmartCrawler:
    """
    BFS web crawler — derinlik sınırlı, aynı domain'de kalır.
    Endpoint, JS, form ve parametre keşfeder.
    """

    def __init__(self, config, max_depth: int = 3, max_pages: int = 100):
        self.config    = config
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.timeout   = aiohttp.ClientTimeout(total=10)
        self.visited:    Set[str] = set()
        self.discovered: Set[str] = set()

    async def crawl(self, base_url: str, auth_headers: Dict = None) -> Tuple[List[ReconAsset], CrawlResult]:
        """
        BFS crawl başlat.
        Returns: (yeni asset listesi, istatistikler)
        """
        parsed = urlparse(base_url)
        base_domain = parsed.netloc.lower()
        domain = '.'.join(base_domain.split('.')[-2:])  # example.com

        assets: List[ReconAsset] = []
        result = CrawlResult()
        all_params: Set[str] = set()

        # Başlangıç kuyruğu: (url, derinlik)
        queue = deque([(base_url, 0)])
        self.visited = set()
        self.discovered = set()

        # Önce robots.txt ve sitemap.xml kontrol et
        robots_assets, robots_paths = await self._parse_robots(base_url, domain, auth_headers)
        assets.extend(robots_assets)
        result.robots_paths = robots_paths

        sitemap_assets, sitemap_urls = await self._parse_sitemap(base_url, domain, auth_headers)
        assets.extend(sitemap_assets)
        result.sitemap_urls = sitemap_urls

        # Sitemap URL'lerini kuyruğa ekle
        for su in sitemap_urls[:20]:
            queue.append((su, 1))

        # Robots'taki path'leri kuyruğa ekle
        for rp in robots_paths:
            full = urljoin(base_url, rp)
            queue.append((full, 1))

        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/json,*/*',
        }
        if auth_headers:
            headers.update(auth_headers)

        sem = asyncio.Semaphore(10)

        conn = aiohttp.TCPConnector(ssl=False, limit=15)
        async with aiohttp.ClientSession(
            timeout=self.timeout,
            headers=headers,
            connector=conn,
        ) as session:

            while queue and len(self.visited) < self.max_pages:
                url, depth = queue.popleft()

                # Normalize
                url = url.split('#')[0].rstrip('/')
                if not url or url in self.visited:
                    continue
                if depth > self.max_depth:
                    continue

                # Domain kontrolü — aynı domain'de kal
                try:
                    u_parsed = urlparse(url)
                    u_domain = u_parsed.netloc.lower()
                    if not u_domain.endswith(domain):
                        continue
                    # Uzantı kontrolü
                    ext = '.' + u_parsed.path.split('.')[-1].lower() if '.' in u_parsed.path.split('/')[-1] else ''
                    if ext in SKIP_EXTENSIONS:
                        if ext == '.js':
                            pass  # JS'leri tara
                        else:
                            continue
                except Exception:
                    continue

                self.visited.add(url)

                async with sem:
                    try:
                        page_links, page_params, page_js, page_forms = await self._fetch_page(
                            session, url, depth
                        )
                    except Exception as e:
                        logger.debug(f"Crawl error {url}: {e}")
                        continue

                result.urls_crawled += 1

                # Query parametrelerini topla
                try:
                    qs = parse_qs(urlparse(url).query)
                    for p in qs:
                        all_params.add(p)
                except Exception:
                    pass

                for p in page_params:
                    all_params.add(p)

                # Yeni URL'leri kuyruğa ekle
                for link in page_links:
                    if link not in self.visited and link not in self.discovered:
                        self.discovered.add(link)
                        queue.append((link, depth + 1))

                        # Asset olarak ekle
                        atype = AssetType.JS_FILE if link.endswith('.js') else AssetType.URL
                        assets.append(ReconAsset(
                            asset_type=atype,
                            value=link,
                            domain=domain,
                            source="crawler",
                            parameters=list(parse_qs(urlparse(link).query).keys()),
                        ))

                # JS dosyalarını kaydet
                for js_url in page_js:
                    if js_url not in self.discovered:
                        self.discovered.add(js_url)
                        result.js_files_found += 1
                        assets.append(ReconAsset(
                            asset_type=AssetType.JS_FILE,
                            value=js_url,
                            domain=domain,
                            source="crawler_js",
                        ))

                # Formlar
                for form_action, form_method, form_params in page_forms:
                    result.forms_found += 1
                    full_action = urljoin(url, form_action) if form_action else url
                    assets.append(ReconAsset(
                        asset_type=AssetType.ENDPOINT,
                        value=full_action,
                        domain=domain,
                        source="crawler_form",
                        parameters=form_params,
                        http_methods=[form_method.upper()],
                        has_forms=True,
                    ))

                await asyncio.sleep(0.1)  # Rate limit

        result.new_endpoints = len(assets)
        result.params_discovered = len(all_params)

        # Deduplicate
        seen = set()
        unique_assets = []
        for a in assets:
            key = a.value.lower().rstrip('/')
            if key not in seen:
                seen.add(key)
                unique_assets.append(a)

        logger.info(
            f"Crawler: {result.urls_crawled} sayfa crawl edildi, "
            f"{len(unique_assets)} endpoint, {result.js_files_found} JS, "
            f"{result.forms_found} form, {result.params_discovered} parametre"
        )
        return unique_assets, result

    async def _fetch_page(self, session, url, depth) -> Tuple[List[str], List[str], List[str], list]:
        """Tek sayfa fetch et, link/param/JS/form çıkar."""
        links   = []
        params  = []
        js_urls = []
        forms   = []

        try:
            async with session.get(url, allow_redirects=True, max_redirects=3) as r:
                if r.status not in (200, 201, 301, 302):
                    return links, params, js_urls, forms

                ct = r.headers.get('content-type', '')
                if 'text/html' not in ct and 'application/json' not in ct:
                    return links, params, js_urls, forms

                text = await r.text(errors='ignore')
                if not text:
                    return links, params, js_urls, forms

                base_url = str(r.url)

                # Link çıkarma
                for pattern in [HREF_PATTERN, SRC_PATTERN, ACTION_PATTERN]:
                    for match in pattern.findall(text):
                        resolved = self._resolve_url(match, base_url)
                        if resolved:
                            links.append(resolved)

                # JS URL'leri çıkar
                for match in JS_URL_PATTERN.findall(text):
                    resolved = self._resolve_url(match, base_url)
                    if resolved:
                        if resolved.endswith('.js'):
                            js_urls.append(resolved)
                        elif match.startswith('/api') or match.startswith('/v1') or match.startswith('/v2'):
                            links.append(resolved)

                # Form ve input parametreleri
                for form_match in FORM_PATTERN.finditer(text):
                    action = form_match.group(1)
                    method = form_match.group(2) or 'GET'
                    # Form'un içindeki input name'leri
                    form_end = text.find('</form>', form_match.end())
                    if form_end > 0:
                        form_html = text[form_match.start():form_end]
                        form_params = FORM_INPUT_PATTERN.findall(form_html)
                        forms.append((action, method, form_params))
                        params.extend(form_params)

                # JSON response'dan endpoint çıkar (API hedefler için)
                if 'application/json' in ct:
                    try:
                        data = await r.json(content_type=None)
                        self._extract_json_urls(data, base_url, links)
                    except Exception:
                        pass

        except (aiohttp.ClientError, asyncio.TimeoutError):
            pass

        return links, params, js_urls, forms

    def _resolve_url(self, href: str, base_url: str) -> Optional[str]:
        """Relative URL'yi absolute'a çevir, validate et."""
        try:
            href = href.strip()
            if not href or href.startswith(('#', 'javascript:', 'mailto:', 'data:', 'tel:')):
                return None

            resolved = urljoin(base_url, href)
            parsed = urlparse(resolved)

            # Domain kontrolü
            if parsed.netloc:
                domain = parsed.netloc.lower()
                if any(skip in domain for skip in SKIP_DOMAINS):
                    return None

            # Uzantı kontrolü
            path = parsed.path.lower()
            ext = '.' + path.split('.')[-1] if '.' in path.split('/')[-1] else ''
            if ext in SKIP_EXTENSIONS and ext != '.js':
                return None

            return resolved.split('#')[0]
        except Exception:
            return None

    def _extract_json_urls(self, data, base_url: str, links: list, depth: int = 0):
        """JSON response'dan URL/path çıkar."""
        if depth > 3:
            return
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, str):
                    if v.startswith('/') or v.startswith('http'):
                        resolved = self._resolve_url(v, base_url)
                        if resolved:
                            links.append(resolved)
                elif isinstance(v, (dict, list)):
                    self._extract_json_urls(v, base_url, links, depth + 1)
        elif isinstance(data, list):
            for item in data[:20]:  # İlk 20 eleman
                self._extract_json_urls(item, base_url, links, depth + 1)

    async def _parse_robots(self, base_url: str, domain: str, auth_headers: Dict = None) -> Tuple[List[ReconAsset], List[str]]:
        """robots.txt parse et — gizli path'ler burada olabilir."""
        assets = []
        paths  = []
        url    = urljoin(base_url, '/robots.txt')

        try:
            headers = {'User-Agent': 'ReconCopilot/3.0'}
            if auth_headers:
                headers.update(auth_headers)

            async with aiohttp.ClientSession(
                timeout=self.timeout,
                connector=aiohttp.TCPConnector(ssl=False),
            ) as session:
                async with session.get(url, headers=headers) as r:
                    if r.status == 200:
                        text = await r.text()
                        for line in text.splitlines():
                            line = line.strip()
                            if line.startswith(('Disallow:', 'Allow:')):
                                path = line.split(':', 1)[1].strip()
                                if path and path != '/' and not path.startswith('#'):
                                    paths.append(path)
                                    full = urljoin(base_url, path)
                                    assets.append(ReconAsset(
                                        asset_type=AssetType.URL,
                                        value=full,
                                        domain=domain,
                                        source="robots_txt",
                                        tags=["robots-hidden"],
                                    ))
                            elif line.startswith('Sitemap:'):
                                sitemap_url = line.split(':', 1)[1].strip()
                                if sitemap_url.startswith('http'):
                                    paths.append(sitemap_url)

        except Exception as e:
            logger.debug(f"robots.txt error: {e}")

        return assets, paths

    async def _parse_sitemap(self, base_url: str, domain: str, auth_headers: Dict = None) -> Tuple[List[ReconAsset], List[str]]:
        """sitemap.xml parse et."""
        assets = []
        urls   = []

        for sitemap_path in ['/sitemap.xml', '/sitemap_index.xml', '/sitemap1.xml']:
            url = urljoin(base_url, sitemap_path)
            try:
                headers = {'User-Agent': 'ReconCopilot/3.0'}
                if auth_headers:
                    headers.update(auth_headers)

                async with aiohttp.ClientSession(
                    timeout=self.timeout,
                    connector=aiohttp.TCPConnector(ssl=False),
                ) as session:
                    async with session.get(url, headers=headers) as r:
                        if r.status == 200:
                            text = await r.text()
                            loc_pattern = re.compile(r'<loc>(.*?)</loc>')
                            for match in loc_pattern.findall(text):
                                match = match.strip()
                                if match.startswith('http'):
                                    urls.append(match)
                                    assets.append(ReconAsset(
                                        asset_type=AssetType.URL,
                                        value=match,
                                        domain=domain,
                                        source="sitemap_xml",
                                    ))
            except Exception as e:
                logger.debug(f"sitemap error: {e}")

        return assets, urls

    def format_terminal(self, result: CrawlResult, colors) -> str:
        C = colors
        lines = [
            f"  {C.GRN}✓{C.RST} Crawl tamamlandı:",
            f"    Sayfa crawl: {result.urls_crawled}",
            f"    Yeni endpoint: {result.new_endpoints}",
            f"    JS dosyası: {result.js_files_found}",
            f"    Form: {result.forms_found}",
            f"    Parametre: {result.params_discovered}",
        ]
        if result.robots_paths:
            lines.append(f"    robots.txt path: {len(result.robots_paths)}")
        if result.sitemap_urls:
            lines.append(f"    sitemap URL: {len(result.sitemap_urls)}")
        return '\n'.join(lines)
