#------------------------------------------------------------------------------
# Wyrm — tests/test_spider.py
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri, Vatanny
#------------------------------------------------------------------------------
"""Crawl/spider: follows links+forms and mines inline-script API endpoints, in scope."""
from wyrm.security.audit import spider

PAGES = {
    "https://t/": {"content_type": "text/html", "final_url": "https://t/",
                   "text": "<html><body><a href='/about'>a</a>"
                           "<script>fetch('/api/v1/users');var u='/api/v1/orders';</script></body></html>"},
    "https://t/about": {"content_type": "text/html", "final_url": "https://t/about", "text": "<html>about</html>"},
}


def test_crawl_follows_links_and_mines_js_endpoints():
    reqs = spider.crawl(["https://t/"], lambda u: PAGES.get(u), lambda h: h == "t", max_pages=20)
    urls = {r["url"] for r in reqs}
    assert "https://t/about" in urls                       # link followed
    assert any(u.endswith("/api/v1/users") for u in urls)  # endpoint mined from inline JS
    assert any(u.endswith("/api/v1/orders") for u in urls)


def test_crawl_stays_in_scope():
    pages = {"https://t/": {"content_type": "text/html", "final_url": "https://t/",
                            "text": "<a href='https://evil.test/x'>x</a><script>fetch('https://evil.test/api')</script>"}}
    reqs = spider.crawl(["https://t/"], lambda u: pages.get(u), lambda h: h == "t", max_pages=20)
    assert all("evil.test" not in r["url"] for r in reqs)   # out-of-scope links/endpoints excluded
