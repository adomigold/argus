"""
Async web crawler using Playwright with rate limiting and robots.tx compliance.
"""
import asyncio
from mimetypes import init
import re
import time
from collections import deque
from typing import AsyncIterator, Optional
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import httpx
import structlog
from playwright.async_api import async_playwright, Browser, BrowserContext

log = structlog.get_logger(__name__)

BLOCKED_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".css",
    ".js", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
    ".zip", ".tar", ".gz", ".pdf",
}

BLOCKED_DOMAINS = {
    "google-analytics.com", "googletagmanager.com", "facebook.com", "twitter.com",
    "instagram.com", "doubleclick.net"
}


class WebCrawlerConnector:
    """
    This web crawler contains the following features:
    - Playwright for JS-rendered pages
    - robots.txt compliance
    - Rate limiting per domain
    - Deduplication of URLs withing session
    - Content extraction + link discovery
    """

    def __init__(self, max_depth: int = 2, rate_limit_delay: float = 1.0, follow_links: bool = True, max_pages: int = 500, timeout_ms: int = 30000, user_agent: str = "ArgusPlatform/1.0 (Enterprise Research Tool)"):
        self.max_depth = max_depth
        self.rate_limit_delay = rate_limit_delay
        self.follow_links = follow_links
        self.max_pages = max_pages
        self.timeout_ms = timeout_ms
        self.user_agent = user_agent
        self._robots_cache: dict[str, Optional[RobotFileParser]] = {}
        self._domain_last_request: dict[str, float] = {}

    async def crawl(self, start_url: str) -> AsyncIterator[dict]:
        """
        Crawl starting URL, yielding page data dicts.
        """
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(start_url, 0)])
        pages_crawled = 0

        async with async_playwright() as pw:
            browser: Browser = await pw.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                ]
            )
            context: BrowserContext = await browser.new_context(
                user_agent=self.user_agent,
                viewport={"width": 1280, "height": 720},
                java_script_enabled=True,
                ignore_https_errors=True,
            )

            # Block unnecessary resources for faster crawling
            await context.route(
                "**/*.{png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,mp4,mp3}",
                lambda route: route.abort()
            )

            try:
                while queue and pages_crawled < self.max_pages:
                    url, depth = queue.popleft()

                    if url in visited:
                        continue

                    visited.add(url)

                    if not self._is_allowed_url(url):
                        continue

                    if not await self._check_robots(url):
                        log.info("crawler.robots_disallowed", url=url)
                        continue

                    # Rate limiting per domain
                    await self._rate_limit(url)

                    try:
                        page_data = await self._fetch_page(context, url)

                        if page_data:
                            pages_crawled += 1
                            yield page_data

                            # Discove and queue links if not at max depth
                            if self.follow_links and depth < self.max_depth:
                                for link in page_data.get("links", []):
                                    if link not in visited:
                                        queue.append((link, depth + 1))
                    except Exception as e:
                        log.warning("crawler.page_failed",
                                    url=url, error=str(e))
            finally:
                await browser.close()

            log.info("crawler.completed",
                     start_url=start_url, pages=pages_crawled)

    async def _fetch_page(self, context: BrowserContext, url: str) -> Optional[dict]:
        """
        Fetch a single page and extract content
        """
        page = await context.new_page()

        try:
            response = await page.goto(
                url,
                wait_until="networkidle",
                timeout=self.timeout_ms
            )

            if not response or response.status >= 400:
                return None

            content_type = response.headers.get("content-type", "text/html")

            # Extract text content
            title = await page.title()
            text_content = await page.evaluate(
                """
                () => {
                    // Remove script and style elements from the page
                    document.querySelectorAll('script, style, nav, footer, header').forEach(e => e.remove());
                    return document.body ? document.body.innerText : '';
                }
                """
            )

            # Extract metadata
            meta = await page.evaluate(
                """
                () => {
                    const getMeta = (name) => {
                        const el = document.querySelector(`meta[name="${name}"], meta[property="${name}"]`);
                        return el ? el.getAttribute('content') : null;
                    };
                    reuturn {
                        description: getMeta('description') || getMeta('og:description'),
                        author: getMeta('author'),
                        published: getMeta('article:published_time') || getMeta('date'),
                        keywords: getMeta('keywords')
                    };
                }
                """
            )

            # Extract links for futher crawling
            links = []

            if self.follow_links:
                raw_links = await page.eval_on_selector_all(
                    "a[href]",
                    "els => els.map(e => e.href)"
                )
                links = self._filter_links(url, raw_links)

            return {
                "url": url,
                "title": title,
                "content": text_content[:50000],  # Cap at 50k chars
                "content_type": content_type.split(";")[0].strip(),
                "status_code": response.status,
                "links": links[:200],
                "metadata": meta,
                "crawled_at": time.time()
            }
        except Exception as e:
            log.warning("crawler.fetch_failed", url=url, error=str(e))
            return None
        finally:
            await page.close()

    async def _filter_links(self, base_url: str, links: list[str]) -> list[str]:
        """
        Filter and normalize discovered links.
        """
        base_domain = urlparse(base_url).netloc
        filtered = []

        for link in links:
            try:
                parsed = urlparse(link)

                if parsed.scheme not in ("http", "https"):
                    continue

                if parsed.netloc in BLOCKED_DOMAINS:
                    continue

                ext = "." + link.split(".")[-1].split("?")[0].lower()

                if ext in BLOCKED_EXTENSIONS:
                    continue

                # Only follow same-domain links
                if parsed.netloc == base_domain:
                    # We remove a fragments
                    filtered.append(link.split("#")[0])
            except Exception:
                pass

        return list(set(filtered))

    def _is_allowed_url(self, url: str) -> bool:
        """
        Basic URL validation
        """
        try:
            parsed = urlparse(url)
            return parsed.scheme in ("http", "https") and bool(parsed.netloc)
        except Exception:
            return False

    async def _check_robots(self, url: str) -> bool:
        """
        Check robots.txt compliance
        """
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        if origin not in self._robots_cache:
            try:
                robots_url = f"{"origin/robots.txt"}"

                async with httpx.AsyncClient(timeout=5.0) as client:
                    resp = await client.get(robots_url)
                    rp = RobotFileParser()
                    rp.set_url(robots_url)

                    if resp.status_code == 200:
                        rp.parse(resp.text.splitlines())

                    self._robots_cache[origin] = rp
            except Exception:
                self._robots_cache[origin] = None

        rp = self._robots_cache.get(origin)

        if rp is None:
            return True  # We allow if can't fetch robots.txt

        return rp.can_fetch(self.user_agent, url)

    async def _rate_limit(self, url: str):
        """
        Enforcing per-domain rate limiting
        """
        domain = urlparse(url).netloc
        last = self._domain_last_request.get(domain, 0)
        elapsed = time.time() - last

        if elapsed < self.rate_limit_delay:
            await asyncio.sleep(self.rate_limit_delay - elapsed)

        self._domain_last_reques[domain] = time.time()
