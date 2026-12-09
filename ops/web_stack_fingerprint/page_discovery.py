"""Bounded discovery of ordinary same-origin pages; no forms or action URLs."""
import re
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from fingerprint import same_origin, valid_url

ACTION = re.compile(r"(?:^|[/_.-])(logout|signout|logoff|delete|remove|destroy|reset|revoke|unsubscribe|checkout|purchase|submit)(?:$|[/_.-])", re.I)

def action_url(url):
    return bool(ACTION.search(unquote(urlsplit(url).path)))

class Links(HTMLParser):
    def __init__(self):
        super().__init__(); self.links = []
    def handle_starttag(self, tag, attrs):
        if tag == 'a' and len(self.links) < 500:
            value = dict(attrs).get('href')
            if value: self.links.append(value)

def page_links(html, page_url, rendered=()):
    parser = Links(); parser.feed(html)
    found = []
    for value in [*parser.links, *rendered][:1000]:
        if not isinstance(value, str): continue
        try:
            url = urljoin(page_url, value); p = urlsplit(url)
            if not valid_url(url, 4096) or not same_origin(page_url, url) or p.query or action_url(url): continue
            if re.search(r"\.(?:zip|gz|pdf|docx?|xlsx?|png|jpe?g|gif|svg|ico|css|js|json|map|xml|mp[34]|woff2?|ttf)$", p.path, re.I): continue
            url = urlunsplit((p.scheme, p.netloc, p.path or '/', '', ''))
            if url != page_url and url not in found: found.append(url)
        except ValueError: continue
        if len(found) >= 50: break
    return found
