"""Refresh the local blacklist from public feeds (OpenPhish + abuse.ch URLhaus). Needs internet access.
Usage:  python update_blacklist.py
Schedule it (Task Scheduler / cron) to keep the blacklist current."""
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from blacklist import PATH, load

FEEDS = {'OpenPhish': 'https://openphish.com/feed.txt', 'URLhaus': 'https://urlhaus.abuse.ch/downloads/text/'}


def hosts_from_text(text):
    """Extract unique hosts from a feed that lists one URL per line (comments start with #)."""
    found = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        try:
            host = urlsplit(line).hostname
        except ValueError:
            continue
        if host and re.search(r'[a-z0-9]', host):
            found.add(host.lower())
    return found


def main():
    current, added = load(), 0
    for name, url in FEEDS.items():
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'LinkScan-blacklist-updater'})
            with urllib.request.urlopen(req, timeout=30) as resp:
                text = resp.read().decode('utf-8', 'replace')
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f'[skip] {name}: {exc}')
            continue
        new = hosts_from_text(text) - current
        current |= new
        added += len(new)
        print(f'[ok] {name}: {len(new)} new hosts')
    with open(PATH, 'w', encoding='utf-8') as fh:
        fh.write('# LinkScan local blacklist (auto-updated)\n' + '\n'.join(sorted(current)) + '\n')
    print(f'Blacklist now has {len(current)} hosts ({added} added). Restart the API (on Render: commit the file to GitHub and it redeploys).')


if __name__ == '__main__':
    main()
