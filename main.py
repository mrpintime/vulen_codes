#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
from datetime import datetime, timedelta, UTC
from concurrent.futures import ThreadPoolExecutor, as_completed
from nvd_scraper import NVDScraper


def daterange_windows(start_date: str, end_date: str, window_days: int):
    start = datetime.strptime(start_date, '%Y-%m-%d').date()
    end = datetime.strptime(end_date, '%Y-%m-%d').date()
    if start > end:
        start, end = end, start
    cur = start
    step = timedelta(days=window_days)
    windows = []
    while cur <= end:
        w_start = cur
        w_end = min(cur + step - timedelta(days=1), end)
        windows.append((w_start.strftime('%Y-%m-%d'), w_end.strftime('%Y-%m-%d')))
        cur = w_end + timedelta(days=1)
    return windows


def load_existing_results(output_file: str):
    """Load existing CVE results from file if it exists"""
    p = Path(output_file)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding='utf-8'))
        if isinstance(data, dict) and 'results' in data:
            return data['results']
        elif isinstance(data, list):
            return data
    except:
        pass
    return []


def merge_and_deduplicate(existing: list, new: list) -> list:
    """Merge existing and new results, deduplicate by CVE ID, keep most recent entry"""
    combined = {}
    for r in existing:
        cve_id = r.get('cve_id')
        if cve_id:
            combined[cve_id] = r
    for r in new:
        cve_id = r.get('cve_id')
        if cve_id:
            # Overwrite if new entry is "newer" or if not present
            combined[cve_id] = r
    return list(combined.values())


def main():
    parser = argparse.ArgumentParser(description='Minimal NVD CVE scraper')
    parser.add_argument('--keyword', type=str, default='github')
    parser.add_argument('--min-score', type=float, default=7.0)
    parser.add_argument('--max-score', type=float, default=10.0)
    parser.add_argument('--cvss-version', type=str, default='3.1', choices=['2.0','3.0','3.1'])
    parser.add_argument('--max-results', type=int, default=10)
    parser.add_argument('--api-key', type=str)
    parser.add_argument('--rate-limit', type=float)
    parser.add_argument('--start-date', type=str, help='YYYY-MM-DD')
    parser.add_argument('--end-date', type=str, help='YYYY-MM-DD')
    parser.add_argument('--days-back', type=int, default=365, help='If start-date unset, look back this many days')
    parser.add_argument('--parallel', action='store_true', help='Enable parallel windowed fetching')
    parser.add_argument('--workers', type=int, default=6, help='Number of parallel workers')
    parser.add_argument('--window-days', type=int, default=60, help='Window size in days (<=120)')
    parser.add_argument('--output', type=str)
    parser.add_argument('--skip-existing', action='store_true', help='Skip CVEs already in output file')
    args = parser.parse_args()

    base_rate = (args.rate_limit if args.rate_limit is not None else (0.05 if args.api_key else 0.6))

    # Load existing results if output file exists
    existing_results = []
    existing_cve_ids = set()
    if args.output and args.skip_existing:
        existing_results = load_existing_results(args.output)
        existing_cve_ids = {r.get('cve_id') for r in existing_results if r.get('cve_id')}
        if existing_cve_ids:
            print(f"Loaded {len(existing_cve_ids)} existing CVEs from {args.output}")

    if not args.parallel:
        scraper = NVDScraper(rate_limit_delay=base_rate, api_key=args.api_key)
        results = scraper.scrape(
            keyword=args.keyword,
            min_score=args.min_score,
            max_score=args.max_score,
            cvss_version=args.cvss_version,
            max_results=args.max_results,
            published_start=args.start_date,
            published_end=args.end_date,
            days_back=args.days_back,
        )
    else:
        # Build windows from requested range or rolling window
        if args.start_date and args.end_date:
            windows = daterange_windows(args.start_date, args.end_date, min(args.window_days, 120))
        else:
            # derive default [today - days_back, today]
            today = datetime.now(UTC).date()
            start = (today - timedelta(days=args.days_back)).strftime('%Y-%m-%d')
            end = today.strftime('%Y-%m-%d')
            windows = daterange_windows(start, end, min(args.window_days, 120))

        # Run in parallel
        results = []
        futures = []
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
            for w_start, w_end in windows:
                # independent scraper per window
                scraper = NVDScraper(rate_limit_delay=base_rate, api_key=args.api_key)
                futures.append(executor.submit(
                    scraper.scrape,
                    keyword=args.keyword,
                    min_score=args.min_score,
                    max_score=args.max_score,
                    cvss_version=args.cvss_version,
                    max_results=args.max_results,
                    published_start=w_start,
                    published_end=w_end,
                    days_back=None,
                ))
            for fut in as_completed(futures):
                try:
                    results.extend(fut.result())
                except Exception:
                    continue
        # Deduplicate by CVE ID
        dedup = {}
        for r in results:
            dedup[r['cve_id']] = r
        results = list(dedup.values())

    # Filter out already-scraped CVEs if requested
    if args.skip_existing and existing_cve_ids:
        new_results = [r for r in results if r.get('cve_id') not in existing_cve_ids]
        print(f"Found {len(results)} CVEs, {len(new_results)} are new (skipping {len(results) - len(new_results)} existing)")
        results = new_results

    # Merge with existing results for final output
    if args.output and existing_results:
        results = merge_and_deduplicate(existing_results, results)
        print(f"Total after merge: {len(results)} unique CVEs")

    print(f"Found {len(results)} CVEs for '{args.keyword}' with score {args.min_score}-{args.max_score}")
    for i, r in enumerate(results[:20], 1):  # Show first 20 in console
        desc = (r.get('description') or '')[:100].replace('\n', ' ')
        score = r.get('cvss', {}).get('base_score', 'N/A')
        sev = r.get('cvss', {}).get('severity', 'Unknown')
        gh = len(r.get('github_links') or [])
        published = r.get('published', '')[:10]
        print(f"{i:2d}. {r['cve_id']} | {score} {sev} | {published} | GH links: {gh}")
        print(f"    {r['url']}")
        if gh:
            for link in r['github_links'][:2]:
                print(f"    - {link['type']}: {link['url']}")
    if len(results) > 20:
        print(f"... and {len(results) - 20} more CVEs")

    if args.output:
        payload = {
            'keyword': args.keyword,
            'min_score': args.min_score,
            'max_score': args.max_score,
            'start_date': args.start_date,
            'end_date': args.end_date,
            'parallel': args.parallel,
            'window_days': args.window_days if args.parallel else None,
            'last_updated': datetime.now(UTC).isoformat(),
            'total_cves': len(results),
            'results': results,
        }
        Path(args.output).write_text(json.dumps(payload, indent=2), encoding='utf-8')
        print(f"Saved to {args.output}")

    


if __name__ == '__main__':
    main() 