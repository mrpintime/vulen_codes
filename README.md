# NVD CVE Scraper (Minimal)

Scrape CVE IDs from the NVD API and visit each CVE detail page to extract description and GitHub links.

## Install

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Basic (last 365 days by default)
python main.py --keyword "github" --min-score 7.0 --max-results 10

# Newest only using date filters (no reordering)
python main.py --keyword "github" --start-date 2022-01-01 --end-date 2025-12-31

# Or search the last 30 days
python main.py --keyword "github" --days-back 30

# Parallel windowed fetching across 60-day windows (merged to one file)
python main.py --keyword "github" --start-date 2022-01-01 --end-date 2025-12-31 \
  --parallel --workers 8 --window-days 60 --output github_cves.json

# Incremental scraping - skip CVEs already in output file
python main.py --keyword "github" --start-date 2024-01-01 --end-date 2024-12-31 \
  --parallel --output github_cves.json --skip-existing

# With API key (higher rate limits)
python main.py --keyword "github" --api-key YOUR_NVD_API_KEY

# Save to JSON
python main.py --keyword "github" --output results.json
```

## Output (console)
```
Found 8 CVEs for 'github' with score 7.0-10.0
 1. CVE-2022-31570 | 7.5 HIGH | 2022-06-15 | GH links: 2
    https://nvd.nist.gov/vuln/detail/CVE-2022-31570
    - issue: https://github.com/github/securitylab/issues/669
    - repository: https://github.com/adriankoczuruek/ceneo-web-scrapper
```

**Note**: I already scraped some in github_cves.json

## Viewer (HTML)

The `viewer.html` file provides a standalone web interface to visualize and analyze your scraped CVE data.

**Features:**
- 📊 **Summary Dashboard**: Total CVEs, GitHub links, unique repos, severity breakdown, average score, date range
- 📋 **Sortable Table**: Click column headers to sort by CVE, Score, Severity (CRITICAL→LOW), Published date, or GH Links
- 🔍 **Filter**: Real-time text search across CVE IDs, descriptions, and GitHub URLs
- 📁 **Multiple Input Options**: Load from file, URL, paste JSON, or try demo data
- 🎨 **Dark Theme**: Modern, responsive UI

**Usage:**
```bash
# 1. Generate JSON data
python main.py --keyword "github" --parallel --output github_cves.json

# 2. Open viewer.html in your browser
# 3. Click "Choose File" and select github_cves.json
# Or drag & drop the JSON file onto the viewer
```

**Sorting:**
- Click any column header (CVE, Score, Severity, Published, GH Links) to sort
- Click again to toggle ascending/descending
- Severity sorts: CRITICAL → HIGH → MEDIUM → LOW (descending by default)

## Pre-Patch Fetcher Script

The `fetch_pre_patch.sh` script helps you checkout the previous commit (pre-patch state) for vulnerability analysis.

**Usage:**
```bash
# Make it executable
chmod +x fetch_pre_patch.sh

# Checkout the commit before a patch
./fetch_pre_patch.sh <commit-sha>

# Example: Get the vulnerable code before a security fix
./fetch_pre_patch.sh 1b8fd33
```

**What it does:**
- Takes a commit SHA (the patched/fixed version)
- Automatically detects if it's a regular commit or merge commit
- Checks out the previous commit (the vulnerable state)
- For merge commits, checks out the first parent (main branch before merge)

**Workflow example:**
```bash
# 1. Find a patched CVE with a GitHub commit link from your results
# 2. Navigate to that repo
cd /path/to/vulnerable-repo

# 3. Fetch the pre-patch state
./fetch_pre_patch.sh abc123def

# 4. Analyze the vulnerable code
# 5. Return to latest
git checkout main
```

## Notes
- Uses NVD API 2.0 to list CVE IDs, then scrapes detail pages for GitHub links.
- Returns only CVEs that include at least one GitHub link.
- Date filters (`--start-date/--end-date` or `--days-back`) are applied at the API level per NVD docs, so results come from the newest period you specify; no client-side reordering.
- Parallel mode splits the query range into windows (default 60 days, must be <=120 days per NVD limits), fetches windows concurrently, and merges/deduplicates CVEs by ID into one output.
- **Incremental scraping**: Use `--skip-existing` to avoid re-scraping CVEs already in the output file. The tool loads existing CVEs, filters them out from the search, then merges all unique results back into the file.
- Rate-limit defaults: 0.6s without API key, 0.05s with key.
- Be respectful of `https://nvd.nist.gov` usage policy.

## References
- NVD site: `https://nvd.nist.gov`
- NVD API docs: `https://nvd.nist.gov/developers/vulnerabilities` 