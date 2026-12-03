"""LinkScan – URL validation and feature extraction.

Everything here works on the URL *text only*: the suspicious page is never fetched or opened (NFR3).
The same function builds (a) a fixed-length numeric vector for the machine-learning model and
(b) a readable feature summary + plain-language explanations for the user interface.
"""
import math
import re
from collections import Counter
from urllib.parse import urlsplit

KEYWORDS = ['login', 'signin', 'verify', 'secure', 'update', 'account', 'bank', 'free', 'bonus',
            'confirm', 'password', 'wallet', 'claim', 'suspend', 'billing']
BRANDS = ['paypal', 'google', 'facebook', 'microsoft', 'apple', 'amazon', 'netflix', 'instagram',
          'whatsapp', 'binance', 'jazzcash', 'easypaisa', 'hbl', 'meezan', 'ubl']
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly', 'rb.gy'}
RISKY_TLDS = {'xyz', 'tk', 'top', 'win', 'click', 'gq', 'ml', 'cf', 'ga', 'work', 'zip', 'icu'}
SECOND_LEVEL = {'co', 'com', 'org', 'net', 'edu', 'gov', 'ac'}
RISKY_EXT = ('.exe', '.php', '.zip', '.apk', '.scr', '.bat', '.msi', '.js')
# Reputation layer: registered domains of very well-known services. A link on one of these, with no high-severity
# trick in it, has its model estimate reduced. This cuts false alarms on famous sites; it is not a guarantee of safety.
TRUSTED_DOMAINS = frozenset('''google.com youtube.com gmail.com github.com gitlab.com wikipedia.org stackoverflow.com microsoft.com
live.com office.com outlook.com apple.com icloud.com amazon.com paypal.com linkedin.com facebook.com instagram.com whatsapp.com
twitter.com x.com tiktok.com netflix.com spotify.com reddit.com medium.com quora.com pinterest.com dropbox.com zoom.us slack.com
notion.so adobe.com oracle.com ibm.com intel.com cloudflare.com mozilla.org python.org kaggle.com coursera.org udemy.com ieee.org
bbc.com bbc.co.uk cnn.com nytimes.com theguardian.com reuters.com dawn.com who.int un.org nasa.gov harvard.edu mit.edu stanford.edu
ox.ac.uk tuf.edu.pk uaf.edu.pk nust.edu.pk comsats.edu.pk hec.gov.pk pta.gov.pk nadra.gov.pk hbl.com meezanbank.com ubldigital.com
jazzcash.com.pk easypaisa.com.pk daraz.pk olx.com.pk pakwheels.com binance.com ebay.com walmart.com airbnb.com booking.com uber.com
render.com onrender.com neon.tech w3schools.com geeksforgeeks.org'''.split())
IP_RE = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')

# Order matters: the model is trained and queried with exactly this column order.
FEATURE_NAMES = [
    'url_length', 'host_length', 'path_length', 'query_length', 'dots_host', 'hyphens_host',
    'underscores', 'slashes', 'at_symbol', 'question_marks', 'equals', 'percent', 'digits',
    'digit_ratio', 'letter_ratio', 'subdomains', 'path_depth', 'has_ip', 'is_https', 'has_port',
    'entropy_host', 'entropy_path', 'risky_tld', 'tld_length', 'keyword_count', 'brand_outside',
    'is_shortener', 'punycode', 'num_params', 'longest_token', 'host_digits', 'double_slash_path',
    'special_chars', 'risky_extension',
]


class URLError(ValueError):
    """Raised for input that cannot be scanned; the message is safe to show to the user."""


def normalize(raw):
    """Validate and normalise user input. Returns a urllib SplitResult (scheme, host, path, query)."""
    if not isinstance(raw, str) or not raw.strip():
        raise URLError('Please enter a URL.')
    url = raw.strip()
    if len(url) > 2048:
        raise URLError('The URL is too long (maximum 2048 characters).')
    if re.search(r'\s', url):
        raise URLError('A URL cannot contain spaces.')
    if not re.match(r'^[a-z][a-z0-9+.-]*://', url, re.I):
        url = 'http://' + url
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        raise URLError('That does not look like a valid URL.')
    if parts.scheme.lower() not in ('http', 'https'):
        raise URLError('Only http and https links can be scanned.')
    if not host or '.' not in host:
        raise URLError('The address needs a domain such as example.com.')
    return parts._replace(scheme=parts.scheme.lower(), netloc=parts.netloc.lower(), path=parts.path or '/')


def entropy(text):
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def registered_domain(host):
    labels = host.split('.')
    if len(labels) > 2 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def extract(parts):
    """Return a dict with: 'vector' (model input), 'summary' (UI features), 'flags' (triggered signals)."""
    url = parts.geturl()
    host = parts.hostname or ''
    path, query = parts.path or '', parts.query or ''
    is_ip = bool(IP_RE.match(host))
    reg = host if is_ip else registered_domain(host)
    tld = host.split('.')[-1]
    subdomains = 0 if is_ip else max(0, len(host.split('.')) - len(reg.split('.')))
    lowered = (host + path + '?' + query).lower()
    keywords = [k for k in KEYWORDS if k in lowered]
    brand = next((b for b in BRANDS if b in lowered and b not in reg.split('.')[0]), None)
    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    host_core = '' if is_ip else ''.join(host.split('.')[:-1])
    tokens = re.split(r'[^a-zA-Z0-9]+', url)
    vec = {
        'url_length': len(url), 'host_length': len(host), 'path_length': len(path), 'query_length': len(query),
        'dots_host': host.count('.'), 'hyphens_host': host.count('-'), 'underscores': url.count('_'),
        'slashes': url.count('/'), 'at_symbol': int('@' in url), 'question_marks': url.count('?'),
        'equals': url.count('='), 'percent': url.count('%'), 'digits': digits,
        'digit_ratio': digits / max(1, len(url)), 'letter_ratio': letters / max(1, len(url)),
        'subdomains': subdomains, 'path_depth': len([s for s in path.split('/') if s]),
        'has_ip': int(is_ip), 'is_https': int(parts.scheme == 'https'), 'has_port': int(parts.port not in (None, 80, 443)),
        'entropy_host': entropy(host_core), 'entropy_path': entropy(path), 'risky_tld': int(tld in RISKY_TLDS),
        'tld_length': len(tld), 'keyword_count': len(keywords), 'brand_outside': int(brand is not None),
        'is_shortener': int(host in SHORTENERS), 'punycode': int('xn--' in host),
        'num_params': len([p for p in query.split('&') if p]), 'longest_token': max((len(t) for t in tokens), default=0),
        'host_digits': sum(c.isdigit() for c in host), 'double_slash_path': int('//' in path),
        'special_chars': sum(not c.isalnum() for c in url), 'risky_extension': int(path.lower().endswith(RISKY_EXT)),
    }
    summary = {
        'host': host, 'reg': reg, 'tld': tld, 'length': len(url), 'hostLen': len(host), 'dots': host.count('.'),
        'hyphens': host.count('-'), 'subdomains': subdomains, 'pathDepth': vec['path_depth'], 'digits': digits,
        'at': '@' in url, 'https': parts.scheme == 'https', 'port': str(parts.port or ''), 'pct': url.count('%'),
        'entropy': round(vec['entropy_host'], 2), 'keywords': keywords, 'brand': brand,
        'shortener': host in SHORTENERS, 'badTld': tld in RISKY_TLDS, 'punycode': 'xn--' in host, 'isIP': is_ip,
        'trusted': (not is_ip) and reg in TRUSTED_DOMAINS,
    }
    return {'vector': [vec[n] for n in FEATURE_NAMES], 'summary': summary}


def explain(parts, summary, listed=False, threat_note=None):
    """Plain-language reasons (FR5). Severity: high / med / ok."""
    f, out = summary, []
    if listed:
        out.append({'sev': 'high', 'title': 'Found in threat blacklist',
                    'detail': 'This host appears in the local blacklist (PhishTank / URLhaus style feeds). A blacklist hit overrides the model.'})
    if threat_note:
        out.append({'sev': 'high', 'title': 'Flagged by Google Safe Browsing', 'detail': threat_note})
    add = lambda sev, title, detail: out.append({'sev': sev, 'title': title, 'detail': detail})
    if f['isIP']: add('high', 'IP address used instead of a domain', 'Legitimate services rarely ask you to log in on a raw IP number.')
    if f['at']: add('high', 'Contains an "@" symbol', 'Everything before "@" is ignored by the browser and can hide the real destination.')
    if f['brand']: add('high', f'Brand name "{f["brand"]}" outside its real domain', f'The real domain is {f["reg"]}. Attackers place brand names in subdomains or paths to impersonate them.')
    if f['punycode']: add('high', 'Internationalised (punycode) domain', 'Look-alike characters can imitate a trusted site.')
    if f['keywords']: add('high' if len(f['keywords']) > 1 else 'med', 'Social-engineering keywords: ' + ', '.join(f['keywords']), 'Words that create urgency or ask for credentials are common in phishing links.')
    if f['shortener']: add('med', 'URL shortener hides the destination', f'{f["host"]} redirects to a page you cannot see before clicking.')
    if f['badTld']: add('med', f'Frequently abused top-level domain (.{f["tld"]})', 'Cheap or free TLDs are heavily used for short-lived attack sites.')
    if f['subdomains'] > 2: add('med', f'Many subdomains ({f["subdomains"]})', 'Deeply nested subdomains push the real domain out of view.')
    if f['hyphens'] >= 3: add('med', f'Many hyphens in host ({f["hyphens"]})', 'Long hyphenated names such as secure-login-update are typical of fake sites.')
    if f['length'] > 90: add('med', f'Very long URL ({f["length"]} characters)', 'Long links are often used to bury the true destination.')
    if f['entropy'] > 3.7 and f['hostLen'] > 14: add('med', 'Random-looking domain name', 'High character randomness suggests an auto-generated domain.')
    if f['port'] and f['port'] not in ('80', '443'): add('med', 'Non-standard port ' + f['port'], 'Unusual ports are rarely used by trusted public sites.')
    if f['pct'] > 3: add('med', 'Heavy percent-encoding', 'Encoded characters can disguise the real path.')
    if not f['https']: add('med', 'Connection is not encrypted (HTTP)', 'Data you type on this page can be read in transit.')
    if parts.path.lower().endswith(RISKY_EXT): add('med', 'Link points to an executable or script file', 'Downloading or running such files is a common malware delivery method.')
    return out


def recommendations(verdict, summary):
    if verdict == 'malicious':
        return ['Do not open this link or enter any information on it.',
                'If you already clicked, change passwords for any account you used and enable two-factor authentication.',
                'Report the link to your IT team or to PhishTank / Google Safe Browsing.',
                'Delete the message that contained the link.']
    if verdict == 'suspicious':
        return ['Avoid clicking until you confirm the sender through another channel.',
                'Type the official website address into your browser instead of using this link.',
                'Never enter passwords or payment details on a page reached through this link.',
                'Use a link-expander tool to preview where the short link leads.' if summary['shortener'] else 'Check the spelling of the domain carefully.']
    return ['The link looks low risk, but stay alert for unexpected requests for passwords or payments.',
            'Check that the address bar shows the domain you expect.',
            'Keep your browser and security software up to date.']


def vector_from_url(raw):
    return extract(normalize(raw))['vector']
