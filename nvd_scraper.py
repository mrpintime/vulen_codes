import requests
import time
import re
from typing import List, Dict, Optional
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from datetime import datetime, timedelta, UTC

BASE_SITE = "https://nvd.nist.gov"
DETAIL_PATH = "/vuln/detail/"
API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

class NVDScraper:
    def __init__(self, rate_limit_delay: float = 0.6, api_key: Optional[str] = None):
        self.rate_limit_delay = max(rate_limit_delay, 0.6) if not api_key else max(rate_limit_delay, 0.05)
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'NVD-Scraper/1.0 (+https://nvd.nist.gov)',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7'
        })
        if api_key:
            self.session.headers['apiKey'] = api_key
        self._last_req = 0.0

    def _rate_limit(self):
        elapsed = time.time() - self._last_req
        if elapsed < self.rate_limit_delay:
            time.sleep(self.rate_limit_delay - elapsed)
        self._last_req = time.time()

    def _get_json(self, url: str, params: Dict) -> Dict:
        # simple retry
        for attempt in range(3):
            try:
                self._rate_limit()
                r = self.session.get(url, params=params, timeout=30)
                r.raise_for_status()
                return r.json()
            except requests.RequestException:
                if attempt == 2:
                    raise
                time.sleep(0.5 * (attempt + 1))
        return {}

    def _get_html(self, url: str) -> bytes:
        for attempt in range(3):
            try:
                self._rate_limit()
                r = self.session.get(url, timeout=30)
                r.raise_for_status()
                return r.content
            except requests.RequestException:
                if attempt == 2:
                    raise
                time.sleep(0.5 * (attempt + 1))
        return b""

    def _fmt_start(self, d: str) -> str:
        return f"{d}T00:00:00.000"

    def _fmt_end(self, d: str) -> str:
        return f"{d}T23:59:59.999"

    def _ensure_date_window(self, published_start: Optional[str], published_end: Optional[str], days_back: Optional[int]) -> (str, str):
        utc_today = datetime.now(UTC).date()
        if not published_start and not published_end:
            back = days_back if days_back is not None else 365
            start_date = utc_today - timedelta(days=back)
            end_date = utc_today
        else:
            if not published_start and published_end:
                end_date = datetime.strptime(published_end, "%Y-%m-%d").date()
                start_date = end_date - timedelta(days=min(days_back or 120, 120))
            elif published_start and not published_end:
                start_date = datetime.strptime(published_start, "%Y-%m-%d").date()
                end_date = start_date + timedelta(days=min(days_back or 120, 120))
            else:
                start_date = datetime.strptime(published_start, "%Y-%m-%d").date()
                end_date = datetime.strptime(published_end, "%Y-%m-%d").date()
        if start_date > end_date:
            start_date, end_date = end_date, start_date
        if (end_date - start_date).days > 120:
            end_date = start_date + timedelta(days=120)
        return start_date.strftime('%Y-%m-%d'), end_date.strftime('%Y-%m-%d')

    def search_cve_ids(
        self,
        keyword: str,
        min_score: float = 7.0,
        max_score: float = 10.0,
        cvss_version: str = "3.1",
        max_results: int = 200000,
        published_start: Optional[str] = None,
        published_end: Optional[str] = None,
        days_back: Optional[int] = 365,
    ) -> List[Dict]:
        start_str, end_str = self._ensure_date_window(published_start, published_end, days_back)

        collected: List[Dict] = []
        start_index = 0
        per_page = 2000
        remaining = max_results if max_results is not None else 200000

        while remaining > 0:
            params = {
                'resultsPerPage': min(per_page, remaining),
                'startIndex': start_index,
                'keywordSearch': keyword,
                'pubStartDate': self._fmt_start(start_str),
                'pubEndDate': self._fmt_end(end_str),
            }
            if cvss_version.startswith('3'):
                if min_score >= 9.0:
                    params['cvssV3Severity'] = 'CRITICAL'
                elif min_score >= 7.0:
                    params['cvssV3Severity'] = 'HIGH'
            else:
                if min_score >= 7.0:
                    params['cvssV2Severity'] = 'HIGH'

            data = self._get_json(API_URL, params)
            vulns = data.get('vulnerabilities', [])
            if not vulns:
                break

            batch_added = 0
            for v in vulns:
                cve = v.get('cve', {})
                cve_id = cve.get('id')
                if not cve_id:
                    continue
                published = cve.get('published', '') or ''
                ok = False
                metrics = cve.get('metrics', {})
                for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
                    if key in metrics and metrics[key]:
                        base = metrics[key][0].get('cvssData', {}).get('baseScore')
                        if isinstance(base, (int, float)) and min_score <= base <= max_score:
                            ok = True
                            break
                if ok:
                    collected.append({'cve_id': cve_id, 'published': published})
                    batch_added += 1
                    remaining -= 1
                    if remaining <= 0:
                        break
            if batch_added == 0:
                break
            start_index += len(vulns)

        return collected

    def fetch_detail(self, cve_id: str) -> Dict:
        url = urljoin(BASE_SITE, f"{DETAIL_PATH}{cve_id}")
        html = self._get_html(url)
        soup = BeautifulSoup(html, 'html.parser')

        description = self._extract_description(soup)
        cvss = self._extract_cvss(soup)
        github_links = self._extract_github_links(soup)
        references = self._extract_references(soup)

        return {
            'cve_id': cve_id,
            'url': url,
            'description': description,
            'cvss': cvss,
            'github_links': github_links,
            'references': references,
        }

    def scrape(
        self,
        keyword: str,
        min_score: float = 7.0,
        max_score: float = 10.0,
        cvss_version: str = "3.1",
        max_results: int = 200000,
        published_start: Optional[str] = None,
        published_end: Optional[str] = None,
        days_back: Optional[int] = 365,
    ) -> List[Dict]:
        ids_info = self.search_cve_ids(
            keyword,
            min_score,
            max_score,
            cvss_version,
            max_results,
            published_start,
            published_end,
            days_back,
        )
        results: List[Dict] = []
        for item in ids_info:
            cve_id = item['cve_id']
            try:
                data = self.fetch_detail(cve_id)
                if data.get('github_links'):
                    data['published'] = item.get('published', '')
                    results.append(data)
            except requests.RequestException:
                continue
        return results

    def _extract_description(self, soup: BeautifulSoup) -> str:
        sel = soup.select_one('p[data-testid="vuln-description"]')
        if sel:
            return sel.get_text(strip=True)
        p = soup.find('p')
        return p.get_text(strip=True) if p else ''

    def _extract_cvss(self, soup: BeautifulSoup) -> Dict:
        text = soup.get_text(" ")
        m = re.search(r'(\d+\.\d+)\s*(CRITICAL|HIGH|MEDIUM|LOW)', text)
        if m:
            return {'base_score': float(m.group(1)), 'severity': m.group(2)}
        return {}

    def _extract_github_links(self, soup: BeautifulSoup) -> List[Dict]:
        out: List[Dict] = []
        pat = re.compile(r'https?://github\.com/[^\s\)\]\}]+' )
        for a in soup.find_all('a', href=pat):
            href = a.get('href')
            out.append({'url': href, 'type': self._classify_github(href)})
        for url in set(pat.findall(soup.get_text(" "))):
            if not any(x['url'] == url for x in out):
                out.append({'url': url, 'type': self._classify_github(url)})
        return out

    def _classify_github(self, url: str) -> str:
        if '/issues/' in url:
            return 'issue'
        if '/pull/' in url or '/pr/' in url:
            return 'pull_request'
        if '/commit/' in url:
            return 'commit'
        if '/releases/' in url:
            return 'release'
        if '/security/advisories/' in url:
            return 'security_advisory'
        return 'repository'

    def _extract_references(self, soup: BeautifulSoup) -> List[str]:
        refs: List[str] = []
        for a in soup.find_all('a', href=True):
            href = a['href']
            if href.startswith('http') and 'nvd.nist.gov' not in href:
                refs.append(href)
        return list(dict.fromkeys(refs))[:20] 