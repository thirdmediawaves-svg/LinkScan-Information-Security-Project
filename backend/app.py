"""LinkScan – Flask REST API and web server.

One service does everything: it serves the website (../frontend) and answers the API under /api/.

Local run:   python app.py                 -> http://127.0.0.1:5000   (SQLite file, no setup needed)
Production:  gunicorn app:app              (Render start command; PostgreSQL on Neon through DATABASE_URL)

Endpoints
  POST /api/scan         {"url": "..."} -> verdict, risk_score, reasons, recommendations, features
  GET  /api/health       service, model, blacklist and database status
  GET  /api/model-info   training metrics of the loaded model
  GET  /api/stats        aggregate scan counts from the database (no URLs are exposed)
  POST /api/contact      {"name","email","topic","message"} -> stored in the database

Security controls implemented here (see the project report, chapter "Security of the application itself"):
  input validation, request-size limit, per-IP rate limiting, parameterised SQL, security response headers
  (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy), same-origin API by default, no fetching of submitted URLs.
"""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone

import joblib
import numpy as np
from flask import Flask, jsonify, request, send_from_directory

import features
from blacklist import Blacklist
from database import Database

HERE = os.path.dirname(os.path.abspath(__file__))
FRONTEND = os.environ.get('LINKSCAN_FRONTEND', os.path.join(HERE, '..', 'frontend'))
MODEL_PATH = os.environ.get('LINKSCAN_MODEL', os.path.join(HERE, 'linkscan_model.joblib'))
ALLOWED_ORIGINS = os.environ.get('LINKSCAN_CORS_ORIGINS', '')            # empty = same-origin only (most secure)
GSB_KEY = os.environ.get('GSB_API_KEY')                                  # optional Google Safe Browsing key
SAFE_BELOW, MALICIOUS_FROM = 0.30, 0.70                                  # verdict thresholds used across the project
CACHE_SECONDS = 3600
SCAN_LIMIT = (30, 60)                                                    # 30 scans per 60 seconds per IP address
CONTACT_LIMIT = (5, 600)                                                 # 5 messages per 10 minutes per IP address
TOPICS = {'General question', 'Report a bug', 'Feature suggestion', 'Report a malicious link'}
EMAIL_RE = re.compile(r'^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,24}$')

app = Flask(__name__, static_folder=FRONTEND, static_url_path='')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024                             # reject request bodies larger than 16 KB
db = Database()
blacklist = Blacklist()


def load_model():
    try:
        return joblib.load(MODEL_PATH) if os.path.exists(MODEL_PATH) else None
    except Exception:                                                    # noqa: BLE001 – damaged or incompatible file
        return None


bundle = load_model()


# ---------------------------------------------------------------- rate limiting
class RateLimiter:
    """Sliding-window limiter kept in memory. Enough for one small instance; it stops scripted abuse of the API."""

    def __init__(self):
        self.hits, self.lock = defaultdict(deque), threading.Lock()

    def allow(self, key, limit, window):
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self.hits) > 5000:                                    # keep memory bounded
                for k in [k for k, v in self.hits.items() if not v or v[-1] <= now - 900]:
                    self.hits.pop(k, None)
            return True


limiter = RateLimiter()


def client_ip():
    """Render puts the visitor address first in X-Forwarded-For; fall back to the socket address locally."""
    forwarded = request.headers.get('X-Forwarded-For', '')
    return (forwarded.split(',')[0].strip() or request.remote_addr or 'unknown')[:64]


# ---------------------------------------------------------------- response headers
CSP = ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
       "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
       "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")


@app.after_request
def add_headers(resp):
    resp.headers['Content-Security-Policy'] = CSP
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    resp.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    if request.headers.get('X-Forwarded-Proto', request.scheme) == 'https':
        resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    if ALLOWED_ORIGINS:
        resp.headers['Access-Control-Allow-Origin'] = ALLOWED_ORIGINS
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type'
        resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
    if request.path.startswith('/api/'):
        resp.headers['Cache-Control'] = 'no-store'
    return resp


def error(message, status):
    return jsonify({'error': message}), status


# ---------------------------------------------------------------- detection
def model_label():
    if not bundle:
        return None
    meta = bundle['meta']
    return {'name': bundle['name'], 'trained_on': meta['trained_on'], 'data_source': meta['data_source'], 'created_at': meta['created_at']}


def safe_browsing(url):
    """Optional second opinion from Google Safe Browsing. Silent no-op without GSB_API_KEY or on any error.
    Only the fixed Google endpoint is contacted; the submitted URL itself is never requested."""
    if not GSB_KEY:
        return None
    body = {'client': {'clientId': 'linkscan', 'clientVersion': '2.0'},
            'threatInfo': {'threatTypes': ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'], 'platformTypes': ['ANY_PLATFORM'],
                           'threatEntryTypes': ['URL'], 'threatEntries': [{'url': url}]}}
    req = urllib.request.Request('https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + GSB_KEY,
                                 data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            matches = json.loads(resp.read().decode()).get('matches')
        return matches[0]['threatType'].replace('_', ' ').lower() if matches else None
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError):
        return None


def verdict_for(prob):
    return 'safe' if prob < SAFE_BELOW else 'malicious' if prob >= MALICIOUS_FROM else 'suspicious'


def build_result(parts):
    extracted = features.extract(parts)
    summary, host = extracted['summary'], parts.hostname
    listed = blacklist.contains(host)
    gsb_threat = None if listed else safe_browsing(parts.geturl())
    prob = float(bundle['model'].predict_proba(np.array([extracted['vector']], dtype=float))[0][1]) if bundle else 0.0
    source = 'model'
    if listed or gsb_threat:
        prob, source = 1.0, 'blacklist' if listed else 'safe_browsing'
    policy = None
    if source == 'model':                                                # policy layer applied on top of the model estimate
        tricks = summary['at'] or summary['punycode'] or summary['brand']
        if summary['shortener']:                                         # the destination is hidden, so the text proves nothing either way
            prob, policy = min(max(prob, 0.40), 0.65), 'shortener'
        elif summary['trusted'] and not tricks:                          # reputation list of well-known domains
            prob, policy = prob * 0.35, 'trusted'
    score = max(1, min(100, round(prob * 100))) if source == 'model' else 100
    verdict = verdict_for(prob)
    details = features.explain(parts, summary, listed=listed,
                               threat_note=f'Google Safe Browsing reports: {gsb_threat}.' if gsb_threat else None)
    if source == 'model':
        note = bundle['meta'].get('warning')
        details.insert(0, {'sev': {'safe': 'ok', 'suspicious': 'med', 'malicious': 'high'}[verdict],
                           'title': f'Model estimate: {score}% likelihood of being malicious',
                           'detail': f'Predicted by {bundle["name"]} from {len(bundle["feature_names"])} URL features.'
                                     + (' The model was trained on synthetic demo data.' if note else '')})
    if policy == 'trusted':
        details.append({'sev': 'ok', 'title': f'Well-known domain ({summary["reg"]})',
                        'detail': 'The registered domain is on the reputation list, so the estimate was reduced. Pages hosted by users on a trusted service can still be harmful.'})
    if policy == 'shortener':
        details.append({'sev': 'med', 'title': 'Score held in the Suspicious range',
                        'detail': 'A shortened link shows nothing about its destination, so LinkScan neither clears nor condemns it.'})
    if not any(d['sev'] != 'ok' for d in details) and verdict == 'safe':
        details.append({'sev': 'ok', 'title': 'No suspicious URL patterns detected',
                        'detail': 'The address looks structurally normal. This does not prove the site is safe.'})
    path = '' if parts.path == '/' and not parts.query else parts.path
    return {
        'url': parts.geturl(), 'verdict': verdict.capitalize(), 'risk_score': score,
        'reasons': [d['title'] for d in details], 'details': details,
        'recommendations': features.recommendations(verdict, summary), 'features': summary,
        'parts': {'scheme': parts.scheme + '://', 'host': parts.netloc.split('@')[-1], 'path': path,
                  'query': ('?' + parts.query if parts.query else '') + ('#' + parts.fragment if parts.fragment else '')},
        'source': source, 'policy': policy, 'model': model_label(), 'cached': False,
        'scanned_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
    }


# ---------------------------------------------------------------- API
@app.post('/api/scan')
def scan():
    if not limiter.allow('scan:' + client_ip(), *SCAN_LIMIT):
        return error('Too many scans from this address. Please wait a minute and try again.', 429)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or 'url' not in data:
        return error('Send JSON like {"url": "https://example.com"}.', 400)
    if bundle is None:
        return error('Model file not found. Run "python train_model.py" first.', 503)
    try:
        parts = features.normalize(data['url'])
    except features.URLError as exc:
        return error(str(exc), 400)
    try:                                                                 # the database is optional: a scan never fails because of it
        cached = db.cached(parts.geturl(), CACHE_SECONDS) if db.ready else None
    except Exception:                                                    # noqa: BLE001
        cached = None
    if cached:
        cached['cached'] = True
        return jsonify(cached)
    result = build_result(parts)
    try:
        if db.ready or db.setup():
            db.save(result)
    except Exception:                                                    # noqa: BLE001
        pass
    return jsonify(result)


@app.get('/api/health')
def health():
    return jsonify({'status': 'ok', 'model_loaded': bundle is not None, 'model': model_label(),
                    'blacklist_size': len(blacklist), 'safe_browsing_enabled': bool(GSB_KEY),
                    'database': db.label, 'database_ready': db.ready, 'time': time.time()})


@app.get('/api/model-info')
def model_info():
    if not bundle:
        return error('No model loaded.', 503)
    return jsonify(bundle['meta'])


@app.get('/api/stats')
def stats():
    try:
        if not (db.ready or db.setup()):
            raise RuntimeError('database not ready')
        data = db.stats()
    except Exception:                                                    # noqa: BLE001
        return error('The database is not available right now.', 503)
    data['database'] = db.label
    return jsonify(data)


@app.post('/api/contact')
def contact():
    if not limiter.allow('contact:' + client_ip(), *CONTACT_LIMIT):
        return error('Too many messages from this address. Please try again later.', 429)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error('Send the form as JSON.', 400)
    name, email = str(data.get('name', '')).strip(), str(data.get('email', '')).strip()
    topic, message = str(data.get('topic', '')).strip(), str(data.get('message', '')).strip()
    if not 1 <= len(name) <= 80:
        return error('Enter your name (up to 80 characters).', 400)
    if not EMAIL_RE.match(email):
        return error('Enter a valid email address.', 400)
    if topic not in TOPICS:
        return error('Choose one of the listed topics.', 400)
    if not 10 <= len(message) <= 2000:
        return error('The message must be between 10 and 2000 characters.', 400)
    try:
        if not (db.ready or db.setup()):
            raise RuntimeError('database not ready')
        db.add_message(name, email, topic, message)
    except Exception:                                                    # noqa: BLE001
        return error('The message could not be saved right now. Please try again later.', 503)
    return jsonify({'status': 'saved'}), 201


@app.errorhandler(404)
def not_found(_):
    if request.path.startswith('/api/'):
        return error('Unknown API endpoint.', 404)
    return send_from_directory(app.static_folder, 'index.html'), 404


@app.errorhandler(405)
def bad_method(_):
    return error('Method not allowed for this endpoint.', 405)


@app.errorhandler(413)
def too_large(_):
    return error('The request is too large.', 413)


@app.route('/')
def index():
    return send_from_directory(app.static_folder, 'index.html')


if __name__ == '__main__':
    print(f'LinkScan  ->  http://127.0.0.1:5000   (model: {bundle["name"] if bundle else "NOT LOADED – run train_model.py"}, database: {db.label})')
    app.run(host='127.0.0.1', port=int(os.environ.get('PORT', 5000)), debug=False)
