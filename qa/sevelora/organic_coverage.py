"""Read-only comparison of Portuguese HTML against the current public shop data."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from html.parser import HTMLParser
from http.client import HTTPException
from urllib.request import build_opener, Request
from urllib.error import HTTPError
from urllib.parse import urljoin
import json
import time

from public_completeness import ROOT, CATEGORIES, PID, NoRedirect, read, require

PRICE_GUIDE = "/guias/primeira-compra"
GUIDES = [PRICE_GUIDE, "/guias/materiais", "/guias/privacidade"]
PRICE_LINK = PRICE_GUIDE + "#precos"
MAX_HTML = 3 * 1024 * 1024


class Page(HTMLParser):
    def __init__(self, path, body):
        super().__init__()
        self.canonicals = []
        self.links = set()
        self.ranges = {}
        self.prices = []
        self.headings = 0
        self.indexable = True
        self.stamp = None
        self.feed(body)
        self.close()
        require(self.indexable and self.headings == 1 and self.canonicals == [ROOT + path])

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'a' and a.get('href'):
            self.links.add(a['href'])
        if tag == 'link' and a.get('rel') == 'canonical':
            self.canonicals.append(a['href'])
        if tag == 'h1':
            self.headings += 1
        if tag == 'meta' and a.get('name', '').lower() in ('robots', 'googlebot'):
            if 'noindex' in a.get('content', '').lower():
                self.indexable = False
        if tag == 'time':
            self.stamp = a.get('datetime')
        if 'data-price-category' in a:
            key = a['data-price-category']
            require(key not in self.ranges)
            self.ranges[key] = (int(a['data-count']), int(a['data-median-cents']))
        if 'data-price-item' in a:
            self.prices.append((a['data-price-item'], int(a['data-price-cents']), int(a['data-median-cents'])))


def load(path):
    # Only local paths from the fixed list and validated public numeric IDs.
    url = ROOT + path
    for attempt in range(2):
        try:
            request = Request(url, headers={'User-Agent':'Sevelora-completeness/2.0'})
            with build_opener(NoRedirect()).open(request, timeout=12) as res:
                require(res.status == 200 and res.geturl() == url and
                        'noindex' not in res.headers.get('X-Robots-Tag', '').lower())
                body = res.read(MAX_HTML+1)
                require(len(body) <= MAX_HTML)
                return Page(path, body.decode('utf-8'))
        except (OSError, HTTPException, ValueError):
            if attempt:
                raise
            time.sleep(2)


def check_retired_alias(path, opener=None):
    """Check only the first hop; never follow an arbitrary Location."""
    url = ROOT + path
    if opener is None:
        opener = build_opener(NoRedirect())
    try:
        with opener.open(Request(url, method='HEAD', headers={'User-Agent':'Sevelora-completeness/2.0'}), timeout=12):
            require(False)
    except HTTPError as exc:
        try:
            require(exc.code in (301, 308) and
                    urljoin(url, exc.headers.get('Location', '')) == ROOT + '/pt' + path)
        finally:
            exc.close()


def verify_retired_aliases(catalog, probe=check_retired_alias):
    rows = catalog['products']
    require(not catalog['stale'] and 0 < len(rows) <= 300)
    paths = {'/catalogo','/sobre','/afiliacao'}
    ids = set()
    for row in rows:
        pid = row['id']
        require(isinstance(pid,str) and PID.fullmatch(pid) and pid not in ids and
                len(row['categories']) == 1 and row['categories'][0] in CATEGORIES)
        ids.add(pid)
        paths.add('/produto/'+pid)
        paths.add('/categoria/'+row['categories'][0])
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(probe, sorted(paths)))
    return len(paths)


def price(row):
    n = Decimal(str(row['price'])) * 100
    require(row['inStock'] is True and row['currency'] == 'EUR' and 0 < n <= 2000000 and n == int(n))
    return int(n)


def stats(rows):
    values = sorted(price(row) for row in rows)
    n = len(values)
    require(n > 0)
    return n, (values[(n-1)//2] + values[n//2] + 1)//2


def check_item(row, family, page):
    pid = row['id']
    group = family
    for kind in row['subcategories']:
        peers = [p for p in family if kind in p['subcategories']]
        if len(peers) >= 3:
            group = peers
            break
    if len(group) > 1:
        require(page.prices == [(pid, price(row), stats(group)[1])] and PRICE_LINK in page.links)
    else:
        require(not page.prices)
    require('/pt/categoria/'+row['categories'][0] in page.links)
    related = {s for s in page.links if s.startswith('/pt/produto/')}
    allowed = {'/pt/produto/'+p['id'] for p in family if p['id'] != pid}
    require(related <= allowed and len(related) == min(3,len(allowed)))
    return len(related)


def verify(catalog, fetch=load):
    rows = catalog['products']
    require(not catalog['stale'] and 0 < len(rows) <= 300)
    groups = defaultdict(list)
    require(len({p['id'] for p in rows}) == len(rows))
    for p in rows:
        require(PID.fullmatch(p['id']) and len(p['categories']) == 1 and p['categories'][0] in CATEGORIES)
        groups[p['categories'][0]].append(p)
    expected = {slug: stats(items) for slug,items in groups.items()}
    for path in ('/pt/inicio','/guias'):
        require(PRICE_LINK in fetch(path).links)
    for path in GUIDES:
        article = fetch(path)
        require(set(GUIDES)-{path} <= article.links)
        if path == PRICE_GUIDE:
            require(article.stamp == catalog['updatedAt'] and article.ranges == expected)
            require(all('/pt/categoria/'+slug in article.links for slug in groups))
    for slug in groups:
        page = fetch('/pt/categoria/'+slug)
        require(page.ranges == {slug:expected[slug]} and PRICE_LINK in page.links)
        require(page.links.intersection(GUIDES))
    def inspect(row):
        page = fetch('/pt/produto/'+row['id'])
        return check_item(row, groups[row['categories'][0]], page)
    with ThreadPoolExecutor(max_workers=2) as pool:
        links = sum(pool.map(inspect, rows))
    return dict(products=len(rows), categories=len(groups), guides=len(GUIDES), related_links=links,
                catalogue_utc=catalog['updatedAt'])


if __name__ == '__main__':
    initial = read('pt')
    result = verify(initial)
    aliases = verify_retired_aliases(initial)
    require(initial == read('pt'))
    print('SEVELORA_RETIRED_ALIAS=PASS count='+str(aliases))
    print('SEVELORA_ORGANIC_HTML=PASS '+json.dumps(result,sort_keys=True))
