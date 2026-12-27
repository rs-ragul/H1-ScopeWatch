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


if __name__ == "__main__":
    unittest.main()
