"""LinkScan storage layer.

Production (Render):  PostgreSQL on Neon, selected automatically when the DATABASE_URL environment variable is set.
Local / tests:        SQLite file (linkscan.db), so the project also runs with no database server at all.

What is stored
  scans     every analysed URL with its verdict and score (used for the 1-hour result cache and for aggregate statistics)
  messages  contact-form messages
All queries are parameterised (no string concatenation), which prevents SQL injection.
"""
import json
import os
import sqlite3
import time
from contextlib import closing

DEFAULT_DB = os.path.join(os.path.dirname(__file__), 'linkscan.db')

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS scans (
        id {pk}, url TEXT NOT NULL, verdict TEXT NOT NULL, risk_score INTEGER NOT NULL,
        source TEXT NOT NULL, result_json TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL)""",
    'CREATE INDEX IF NOT EXISTS idx_scans_url ON scans(url)',
    'CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at)',
    """CREATE TABLE IF NOT EXISTS messages (
        id {pk}, name TEXT NOT NULL, email TEXT NOT NULL, topic TEXT NOT NULL, message TEXT NOT NULL,
        created_at DOUBLE PRECISION NOT NULL)""",
]


def _clean_url(url):
    """Accept the address formats Neon and Render hand out (postgres:// or postgresql://)."""
    url = (url or '').strip().strip('"').strip("'")
    if url.startswith('postgres://'):
        url = 'postgresql://' + url[len('postgres://'):]
    return url


class Database:
    def __init__(self, url=None, path=None):
        self.url = _clean_url(url if url is not None else os.environ.get('DATABASE_URL', ''))
        self.path = path or os.environ.get('LINKSCAN_DB', DEFAULT_DB)
        self.kind = 'postgresql' if self.url.startswith('postgresql://') else 'sqlite'
        self.ready, self.error = False, None
        self.setup()

    # ---- connection helpers -------------------------------------------------
    def _conn(self):
        if self.kind == 'postgresql':
            import psycopg                                   # imported lazily: not needed for SQLite
            return psycopg.connect(self.url, connect_timeout=10, autocommit=True)
        conn = sqlite3.connect(self.path, isolation_level=None)
        return conn

    def _sql(self, text):
        return text.replace('?', '%s') if self.kind == 'postgresql' else text

    def _run(self, text, params=(), fetch=None):
        with closing(self._conn()) as conn:
            cur = conn.cursor()
            cur.execute(self._sql(text), params)
            if fetch == 'one':
                return cur.fetchone()
            if fetch == 'all':
                return cur.fetchall()
            return None

    def setup(self):
        """Create the tables on first start. A failure here must not stop the scanner from working."""
        pk = 'BIGSERIAL PRIMARY KEY' if self.kind == 'postgresql' else 'INTEGER PRIMARY KEY AUTOINCREMENT'
        try:
            for statement in SCHEMA:
                self._run(statement.format(pk=pk))
            self.ready, self.error = True, None
        except Exception as exc:                             # noqa: BLE001 – report through /api/health instead of crashing
            self.ready, self.error = False, type(exc).__name__
        return self.ready

    @property
    def label(self):
        if self.kind == 'postgresql':
            return 'PostgreSQL (Neon)' if 'neon.tech' in self.url else 'PostgreSQL'
        return 'SQLite (local file)'

    # ---- scans --------------------------------------------------------------
    def save(self, result):
        self._run('INSERT INTO scans(url,verdict,risk_score,source,result_json,created_at) VALUES(?,?,?,?,?,?)',
                  (result['url'], result['verdict'].lower(), int(result['risk_score']), result['source'], json.dumps(result), time.time()))

    def cached(self, url, max_age=3600):
        row = self._run('SELECT result_json FROM scans WHERE url=? AND created_at>? ORDER BY id DESC LIMIT 1',
                        (url, time.time() - max_age), fetch='one')
        return json.loads(row[0]) if row else None

    def stats(self):
        rows = self._run('SELECT verdict, COUNT(*), COALESCE(SUM(risk_score),0) FROM scans GROUP BY verdict', fetch='all') or []
        by = {r[0]: int(r[1]) for r in rows}
        total = sum(by.values())
        score_sum = sum(float(r[2]) for r in rows)
        since = time.time() - 7 * 86400
        week = self._run('SELECT COUNT(*) FROM scans WHERE created_at>?', (since,), fetch='one')
        return {'total': total, 'safe': by.get('safe', 0), 'suspicious': by.get('suspicious', 0), 'malicious': by.get('malicious', 0),
                'average_risk': round(score_sum / total, 1) if total else 0.0, 'last_7_days': int(week[0]) if week else 0}

    # ---- contact messages ---------------------------------------------------
    def add_message(self, name, email, topic, message):
        self._run('INSERT INTO messages(name,email,topic,message,created_at) VALUES(?,?,?,?,?)',
                  (name, email, topic, message, time.time()))

    def message_count(self):
        row = self._run('SELECT COUNT(*) FROM messages', fetch='one')
        return int(row[0]) if row else 0
