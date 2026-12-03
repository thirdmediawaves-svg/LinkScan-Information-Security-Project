"""Synthetic URL generator – ONLY used when no real dataset is available.

LinkScan is meant to be trained on the Kaggle "Malicious URLs dataset" (malicious_phish.csv, ~651k URLs).
This generator creates a small labelled stand-in (benign vs malicious patterns described in the project
report) so the whole pipeline can run offline. Because the data is generated from known patterns, any
metrics obtained from it are NOT a measure of real-world accuracy and must not be reported as such.
"""
import random
import string

BENIGN_DOMAINS = ['google.com', 'github.com', 'wikipedia.org', 'youtube.com', 'stackoverflow.com', 'uaf.edu.pk', 'daraz.pk',
                  'hbl.com', 'meezanbank.com', 'microsoft.com', 'apple.com', 'paypal.com', 'amazon.com', 'linkedin.com',
                  'python.org', 'mozilla.org', 'bbc.co.uk', 'dawn.com', 'nytimes.com', 'medium.com', 'reddit.com',
                  'netflix.com', 'facebook.com', 'instagram.com', 'whatsapp.com', 'udemy.com', 'coursera.org', 'kaggle.com',
                  'ieee.org', 'nust.edu.pk', 'comsats.edu.pk', 'pta.gov.pk', 'nadra.gov.pk', 'jazzcash.com.pk',
                  'easypaisa.com.pk', 'olx.com.pk', 'pakwheels.com', 'khaadi.com', 'binance.com', 'cloudflare.com',
                  'dropbox.com', 'twitter.com', 'tiktok.com', 'spotify.com', 'ebay.com', 'walmart.com', 'bbc.com', 'cnn.com', 'theguardian.com', 'reuters.com',
                  'harvard.edu', 'mit.edu', 'stanford.edu', 'ox.ac.uk', 'gov.uk', 'who.int', 'un.org', 'nasa.gov', 'w3schools.com', 'geeksforgeeks.org',
                  'tutorialspoint.com', 'quora.com', 'pinterest.com', 'etsy.com', 'airbnb.com', 'booking.com', 'uber.com', 'careem.com', 'foodpanda.pk',
                  'dropbox.com', 'zoom.us', 'slack.com', 'notion.so', 'adobe.com', 'oracle.com', 'ibm.com', 'intel.com']
SUBS = ['www', 'www', 'www', 'mail', 'docs', 'blog', 'shop', 'support', 'm', 'accounts', 'login', 'help', 'portal', '', '']
WORDS = ['about', 'contact', 'products', 'news', 'search', 'profile', 'settings', 'help', 'download', 'pricing', 'docs',
         'careers', 'events', 'courses', 'article', 'category', 'blog', 'support', 'cart', 'checkout', 'signin', 'login',
         'account', 'verify', 'update', 'security', 'billing', 'services', 'team', 'press', 'learn', 'topics', 'features']
KW = ['login', 'signin', 'verify', 'secure', 'update', 'account', 'bank', 'confirm', 'password', 'wallet', 'claim', 'suspend', 'billing', 'free', 'bonus']
BRANDS = ['paypal', 'google', 'facebook', 'microsoft', 'apple', 'amazon', 'netflix', 'instagram', 'whatsapp', 'binance', 'jazzcash', 'easypaisa', 'hbl', 'meezan', 'ubl']
BAD_TLDS = ['xyz', 'tk', 'top', 'win', 'click', 'gq', 'ml', 'cf', 'ga', 'work', 'icu']
OK_TLDS = ['com', 'net', 'info', 'online', 'site', 'club', 'org', 'co']
VOCAB = ['tech', 'shop', 'store', 'news', 'daily', 'global', 'smart', 'green', 'blue', 'fast', 'best', 'my', 'the', 'pro', 'web', 'online',
         'digital', 'cloud', 'home', 'travel', 'food', 'health', 'study', 'learn', 'sports', 'music', 'photo', 'book', 'auto', 'city',
         'lahore', 'karachi', 'punjab', 'faisal', 'fashion', 'kids', 'games', 'market', 'deals', 'mobile', 'solar', 'energy', 'design',
         'studio', 'agency', 'school', 'college', 'clinic', 'garden', 'coffee', 'bakery', 'fitness', 'realty', 'legal', 'books', 'craft']
SITE_TLDS = ['com'] * 6 + ['net', 'org', 'info', 'co', 'io', 'pk', 'com.pk', 'edu.pk', 'org.pk', 'co.uk', 'online', 'store']
SHORT = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly', 'rb.gy']


def _rs(r, n, chars=string.ascii_lowercase + string.digits):
    return ''.join(r.choice(chars) for _ in range(n))


def site(r):
    """A plausible ordinary website name (also used by the hard 'plain' malicious case below)."""
    if r.random() < .35:                                                          # pronounceable invented brand, e.g. "mykoba"
        name = ''.join(r.choice('bcdfghklmnprstvz') + r.choice('aeiou') for _ in range(r.randint(2, 6)))
    else:
        name = r.choice(VOCAB) + ('-' if r.random() < .18 else '') + r.choice(VOCAB) + (r.choice(VOCAB) if r.random() < .2 else '')
    if r.random() < .08:
        name += str(r.randint(1, 99))
    return f'{name}.{r.choice(SITE_TLDS)}'


def benign(r):
    domain = r.choice(BENIGN_DOMAINS) if r.random() < .4 else site(r)
    roll = r.random()
    if roll < 0.01:
        return f'http://192.168.{r.randint(0, 5)}.{r.randint(1, 254)}/admin'          # internal tools
    if roll < 0.03:
        return f'https://{r.choice(SHORT)}/{_rs(r, r.randint(5, 7), string.ascii_letters + string.digits)}'  # legit shortened links
    if roll < 0.06:                                                              # legit-looking keyword-heavy names
        return f'https://{r.choice(KW)}-{r.choice(VOCAB)}.{r.choice(SITE_TLDS)}/{r.choice(WORDS)}'
    sub = r.choice(SUBS)
    host = f'{sub}.{domain}' if sub else domain
    path = '/'.join(r.choice(WORDS) for _ in range(r.randint(0, 3)))
    url = f'{"https" if r.random() < .78 else "http"}://{host}/{path}'
    if r.random() < .12:
        url += '.html'
    if r.random() < .25:
        url += f'?q={r.choice(WORDS)}&page={r.randint(1, 30)}'
    if r.random() < .04:
        url += f'?session={_rs(r, r.randint(24, 60), string.ascii_letters + string.digits)}&ref={r.choice(WORDS)}'
    return url


def malicious(r):
    kind = r.choices(['ip', 'brand_sub', 'gibberish', 'stuffed', 'short', 'at_redirect', 'malware', 'puny', 'plain'],
                     [14, 18, 14, 14, 7, 7, 9, 3, 11])[0]
    kw = lambda: r.choice(KW)
    tld = lambda: r.choice(BAD_TLDS) if r.random() < .65 else r.choice(OK_TLDS)
    if kind == 'ip':
        port = f':{r.choice([8080, 8000, 81, 8888])}' if r.random() < .25 else ''
        return f'http://{r.randint(1, 223)}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}{port}/{r.choice(BRANDS)}/{kw()}/{kw()}.php'
    if kind == 'brand_sub':
        b = r.choice(BRANDS)
        if r.random() < .5:
            return f'http://{b}.com.{kw()}-{kw()}.{tld()}/{kw()}'
        return f'{"https" if r.random() < .4 else "http"}://{b}-{kw()}-{kw()}.{tld()}/{kw()}.html'
    if kind == 'gibberish':
        return f'http://{_rs(r, r.randint(8, 18), string.ascii_lowercase if r.random() < .5 else string.ascii_lowercase + string.digits)}.{tld()}/{_rs(r, r.randint(4, 8))}'
    if kind == 'stuffed':
        return f'http://{kw()}-{kw()}-{kw()}.{r.choice(OK_TLDS)}/{kw()}?id={r.randint(1000, 999999)}'
    if kind == 'short':
        return f'http://{r.choice(SHORT)}/{_rs(r, r.randint(5, 7), string.ascii_letters + string.digits)}'
    if kind == 'at_redirect':
        return f'http://{r.choice(BENIGN_DOMAINS)}@{_rs(r, 9)}.{tld()}/{kw()}?redirect=http%3A%2F%2F{_rs(r, 8)}.{tld()}%2F{kw()}%3Fid%3D{r.randint(100, 99999)}&token={_rs(r, 30)}'
    if kind == 'malware':
        return f'http://{r.choice(WORDS)}{r.choice(WORDS)}.{tld()}/wp-content/uploads/{_rs(r, 6)}/{r.choice(["setup", "invoice", "update", "crack"])}.{r.choice(["exe", "zip", "php", "apk"])}'
    if kind == 'puny':
        return f'http://xn--{_rs(r, 6)}-{_rs(r, 5)}.{tld()}/{kw()}'
    # 'plain' = hard case: looks like an ordinary site, cannot be separated from benign by URL text alone
    return f'{"https" if r.random() < .6 else "http"}://{r.choice(["www.", ""])}{site(r)}/{r.choice(WORDS)}'


def generate(n=60000, malicious_share=0.35, seed=42):
    """Return a list of (url, label) with label 1 = malicious."""
    r = random.Random(seed)
    rows = []
    for _ in range(n):
        bad = r.random() < malicious_share
        rows.append((malicious(r) if bad else benign(r), int(bad)))
    return rows
