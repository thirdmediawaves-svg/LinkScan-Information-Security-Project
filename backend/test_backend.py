"""Backend tests. Run from the backend folder:  python -m unittest -v test_backend"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.pop('DATABASE_URL', None)
os.environ['LINKSCAN_DB'] = os.path.join(tempfile.mkdtemp(), 'test.db')
import app as linkscan_app          # noqa: E402
import features                      # noqa: E402
from update_blacklist import hosts_from_text  # noqa: E402


class FeatureTests(unittest.TestCase):
    def test_vector_length_matches_names(self):
        self.assertEqual(len(features.vector_from_url('https://github.com')), len(features.FEATURE_NAMES))

    def test_adds_scheme_and_lowercases_host(self):
        self.assertEqual(features.normalize('GitHub.com/Features').geturl(), 'http://github.com/Features')

    def test_invalid_inputs(self):
        for bad in ['', '   ', 'a b.com', 'ftp://x.com', 'localhost', 'x' * 3000]:
            with self.assertRaises(features.URLError):
                features.normalize(bad)

    def test_brand_outside_domain(self):
        s = features.extract(features.normalize('http://paypal.com.secure-login.tk/signin'))['summary']
        self.assertEqual(s['brand'], 'paypal'); self.assertTrue(s['badTld'])

    def test_registered_domain_country_tld(self):
        self.assertEqual(features.registered_domain('www.uaf.edu.pk'), 'uaf.edu.pk')


class BlacklistTests(unittest.TestCase):
    def test_parent_domain_match(self):
        self.assertTrue(linkscan_app.blacklist.contains('login.evil-phish.test'))
        self.assertFalse(linkscan_app.blacklist.contains('github.com'))

    def test_feed_parser(self):
        self.assertEqual(hosts_from_text('# c\nhttp://A.example/x\nhttps://b.example:8080/y\n'), {'a.example', 'b.example'})


class APITests(unittest.TestCase):
    def setUp(self):
        self.c = linkscan_app.app.test_client()
        linkscan_app.limiter.hits.clear()                              # each test starts with a fresh rate-limit window

    def scan(self, url):
        return self.c.post('/api/scan', json={'url': url})

    def test_health(self):
        j = self.c.get('/api/health').get_json()
        self.assertEqual(j['status'], 'ok'); self.assertTrue(j['model_loaded'])

    def test_safe_url(self):
        j = self.scan('https://www.uaf.edu.pk').get_json()
        self.assertEqual(j['verdict'], 'Safe'); self.assertLess(j['risk_score'], 30)

    def test_malicious_url(self):
        j = self.scan('http://192.168.45.12/paypal/verify/login.php').get_json()
        self.assertEqual(j['verdict'], 'Malicious'); self.assertGreaterEqual(j['risk_score'], 70)
        self.assertTrue(j['reasons']); self.assertTrue(j['recommendations'])

    def test_blacklist_overrides_model(self):
        j = self.scan('https://evil-phish.test/account').get_json()
        self.assertEqual((j['verdict'], j['risk_score'], j['source']), ('Malicious', 100, 'blacklist'))

    def test_response_contract(self):
        j = self.scan('https://example.com').get_json()
        for key in ('url', 'verdict', 'risk_score', 'reasons'):
            self.assertIn(key, j)
        self.assertIn(j['verdict'], ('Safe', 'Suspicious', 'Malicious')); self.assertTrue(0 <= j['risk_score'] <= 100)

    def test_bad_requests(self):
        self.assertEqual(self.scan('not a url').status_code, 400)
        self.assertEqual(self.c.post('/api/scan', data='x').status_code, 400)
        self.assertEqual(self.c.post('/api/scan', json={'nourl': 1}).status_code, 400)
        self.assertEqual(self.c.get('/api/nothing').status_code, 404)

    def test_cache_and_stats(self):
        before = self.c.get('/api/stats').get_json()['total']
        first = self.scan('https://cache-test.example.org/page').get_json()
        second = self.scan('https://cache-test.example.org/page').get_json()
        self.assertFalse(first['cached']); self.assertTrue(second['cached'])
        stats = self.c.get('/api/stats').get_json()
        self.assertEqual(stats['total'], before + 1); self.assertIn('database', stats)

    def test_no_public_history_or_delete(self):
        # privacy: other visitors' URLs must not be listable or erasable through the API
        self.assertEqual(self.c.get('/api/history').status_code, 404)
        self.assertIn(self.c.delete('/api/history').status_code, (404, 405))

    def test_security_headers_and_frontend(self):
        h = self.c.get('/api/health').headers
        self.assertNotIn('Access-Control-Allow-Origin', h)          # same-origin only by default
        self.assertEqual(h['X-Frame-Options'], 'DENY'); self.assertEqual(h['X-Content-Type-Options'], 'nosniff')
        self.assertIn("default-src 'self'", h['Content-Security-Policy']); self.assertEqual(h['Cache-Control'], 'no-store')
        self.assertEqual(self.c.get('/').status_code, 200)

    def test_url_is_never_fetched_and_sql_is_parameterised(self):
        j = self.scan("https://example.com/a?id=1';DROP%20TABLE%20scans;--").get_json()
        self.assertIn(j['verdict'], ('Safe', 'Suspicious', 'Malicious'))
        self.assertGreaterEqual(self.c.get('/api/stats').get_json()['total'], 1)   # table still exists

    def test_contact_form(self):
        good = {'name': 'Tester', 'email': 'tester@example.com', 'topic': 'Report a bug', 'message': 'This is a test message.'}
        n = linkscan_app.db.message_count()
        self.assertEqual(self.c.post('/api/contact', json=good).status_code, 201)
        self.assertEqual(linkscan_app.db.message_count(), n + 1)
        for bad in ({**good, 'email': 'nope'}, {**good, 'message': 'short'}, {**good, 'topic': '<script>'}, {**good, 'name': ''}):
            self.assertEqual(self.c.post('/api/contact', json=bad).status_code, 400)

    def test_policy_layers(self):
        short = self.scan('http://bit.ly/3xYzAbC').get_json()
        self.assertEqual((short['verdict'], short['policy']), ('Suspicious', 'shortener'))
        known = self.scan('https://github.com/features').get_json()
        self.assertEqual((known['verdict'], known['policy']), ('Safe', 'trusted'))
        trick = self.scan('http://github.com@evil-site.xyz/login').get_json()      # a trusted name used as a decoy gets no discount
        self.assertNotEqual(trick['policy'], 'trusted'); self.assertNotEqual(trick['verdict'], 'Safe')

    def test_rate_limit(self):
        ip = {'X-Forwarded-For': '203.0.113.77'}
        codes = [self.c.post('/api/scan', json={'url': f'https://rl{i}.example.com'}, headers=ip).status_code
                 for i in range(linkscan_app.SCAN_LIMIT[0] + 3)]
        self.assertEqual(codes[0], 200); self.assertEqual(codes[-1], 429)

    def test_oversized_request_rejected(self):
        self.assertEqual(self.c.post('/api/scan', json={'url': 'https://example.com/' + 'a' * 40000}).status_code, 413)

    def test_prediction_speed(self):
        import time
        self.scan('https://warmup.example.com')
        t = time.perf_counter()
        for i in range(20):
            self.c.post('/api/scan', json={'url': f'https://speed{i}.example.com/p'}, headers={'X-Forwarded-For': f'198.51.100.{i}'})
        self.assertLess((time.perf_counter() - t) / 20, 1.0)       # NFR1: under one second


if __name__ == '__main__':
    unittest.main()
