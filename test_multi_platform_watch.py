import unittest
from unittest.mock import patch
import multi_platform_watch as watch


class MultiPlatformTests(unittest.TestCase):
    def test_yeswehack_credit_cost(self):
        self.assertEqual(watch.ywh_cost(4), "4 credits")
        self.assertEqual(watch.ywh_cost(0), "0 credits")
        self.assertEqual(watch.ywh_cost(None), "Not exposed / not applicable")
        self.assertEqual(watch.ywh_cost(True), "Not exposed / not applicable")

    def test_response_list_shapes(self):
        self.assertEqual(watch.items({"items": [1]}), [1])
        self.assertEqual(watch.items({"data": [2]}), [2])
        self.assertEqual(watch.items([3]), [3])

    def test_bugcrowd_api_host_allowlist(self):
        with patch.dict("os.environ", {"BUGCROWD_API_URL": watch.BC_EU}):
            self.assertEqual(watch.bc_base(), watch.BC_EU)
        with patch.dict("os.environ", {"BUGCROWD_API_URL": "https://attacker.invalid"}):
            with self.assertRaises(RuntimeError):
                watch.bc_base()

    def test_yeswehack_oauth_headers(self):
        env = {
            "YESWEHACK_CLIENT_ID": "id",
            "YESWEHACK_CLIENT_SECRET": "secret",
            "YESWEHACK_REFRESH_TOKEN": "refresh",
            "YESWEHACK_REDIRECT_URI": "https://example.invalid/callback",
            "YESWEHACK_APP_HEADER_NAME": "X-APP-KEY",
            "YESWEHACK_APP_HEADER_VALUE": "value",
        }

        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b'{"access_token":"access"}'

        with patch.dict("os.environ", env), patch("multi_platform_watch.urlopen", return_value=Response()) as opener:
            headers = watch.ywh_headers()
        self.assertEqual(headers["Authorization"], "Bearer access")
        self.assertEqual(headers["X-APP-KEY"], "value")
        self.assertIn("grant_type=refresh_token", opener.call_args.args[0].data.decode())

    def test_intigriti_activity_ids(self):
        payload = {"items": [{"programId": "p1"}, {"program": {"id": "p2"}}]}
        with patch("multi_platform_watch.get_json", return_value=payload):
            self.assertEqual(watch.inti_changed("token"), {"p1", "p2"})

    def test_platform_urls(self):
        self.assertIn("yeswehack.com/programs/", watch.url_for("YesWeHack", "demo"))
        self.assertIn("bugcrowd.com/engagements/", watch.url_for("Bugcrowd", "demo"))
        self.assertIn("intigriti.com/researcher/programs/", watch.url_for("Intigriti", "demo"))

    def test_bugcrowd_scope_fingerprint_ignores_order_and_timestamps(self):
        first = {'engagement_id':'x','last_updated_at':'2026-01-01T00:00:00Z','in_scope':[{'type':'url','value':'a'},{'type':'domain','value':'b'}],'out_of_scope':[{'value':'c'}],'vrt_exclusions':[]}
        second = {'engagement_id':'x','last_updated_at':'2026-02-01T00:00:00Z','in_scope':[{'type':'domain','value':'b'},{'type':'url','value':'a'}],'out_of_scope':[{'value':'c'}],'vrt_exclusions':[]}
        self.assertEqual(watch.fp(watch.stable_scope(first)), watch.fp(watch.stable_scope(second)))

    def test_bugcrowd_scope_fingerprint_detects_asset_change(self):
        first = {'in_scope':[{'type':'domain','value':'a'}],'out_of_scope':[],'vrt_exclusions':[]}
        second = {'in_scope':[{'type':'domain','value':'b'}],'out_of_scope':[],'vrt_exclusions':[]}
        self.assertNotEqual(watch.fp(watch.stable_scope(first)), watch.fp(watch.stable_scope(second)))

    def test_intigriti_records_response_shape(self):
        self.assertEqual(watch.items({'max_count': 2, 'records': [{'id': 'a'}, {'id': 'b'}]}), [{'id': 'a'}, {'id': 'b'}])

    def test_intigriti_programs_offset_pagination(self):
        first = [{'id': f'p{i}', 'handle': f'h{i}', 'name': f'Program {i}'} for i in range(50)]
        second = [{'id': 'p50', 'handle': 'h50', 'name': 'Program 50'}]
        calls = []
        def fake_get(base, path, headers=None, params=None):
            calls.append((path, params or {}))
            if path == '/v1/programs':
                if (params or {}).get('offset') == 0: return {'records': first, 'max_count': 51}
                return {'records': second, 'max_count': 51}
            if path == '/v1/programs/activities': return {'records': [], 'max_count': 0}
            if path.startswith('/v1/programs/'): return {'id': path.rsplit('/', 1)[-1], 'domains': {'content': []}, 'rules_of_engagement': None}
            raise AssertionError(path)
        state = {'platforms': {}}
        with patch('multi_platform_watch.get_json', side_effect=fake_get), patch('multi_platform_watch.state_save'):
            rows, errors, alerts = watch.run_intigriti(state, 'test-token')
        self.assertEqual(len(rows), 51)
        self.assertEqual(errors, 0)
        self.assertEqual(alerts, 0)
        self.assertIn(('/v1/programs', {'limit': 50, 'offset': 50}), calls)

    def test_bugcrowd_rejects_incomplete_scope_payload(self):
        with self.assertRaises(RuntimeError):
            watch.stable_scope({'in_scope': [], 'out_of_scope': []})

    def test_intigriti_forbidden_detail_is_remembered_and_not_retried(self):
        calls = []
        def fake_get(base, path, headers=None, params=None):
            calls.append(path)
            if path == '/v1/programs': return {'records':[{'id':'p1','handle':'demo','name':'Demo'}], 'max_count':1}
            if path == '/v1/programs/activities': return {'records':[], 'max_count':0}
            if path == '/v1/programs/p1': raise RuntimeError('HTTP 403 at /v1/programs/p1')
            raise AssertionError(path)
        state = {'platforms':{}}
        with patch('multi_platform_watch.get_json', side_effect=fake_get), patch('multi_platform_watch.state_save'), patch('multi_platform_watch.send'):
            rows, errors, alerts = watch.run_intigriti(state, 'token')
            self.assertEqual(errors, 0)
            self.assertEqual(alerts, 0)
            self.assertEqual(state['platforms']['intigriti']['p1']['detail'], 'forbidden')
            calls.clear()
            rows, errors, alerts = watch.run_intigriti(state, 'token')
        self.assertEqual(errors, 0)
        self.assertNotIn('/v1/programs/p1', calls)

if __name__ == "__main__":
    unittest.main()
