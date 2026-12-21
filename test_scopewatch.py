import unittest
from unittest.mock import Mock, patch
from scopewatch import snapshot, changes, scan_exit_code, fetch_signal_requirement, format_scope_alert, Client


def asset(id, **attrs):
    return {"id": id, "attributes": {"asset_identifier": "example.invalid", "asset_type": "URL", "eligible_for_submission": True, "eligible_for_bounty": False, **attrs}}


class DiffTests(unittest.TestCase):
    def test_new(self):
        self.assertIn("NEW IN-SCOPE", changes({}, [asset(1)])[0][0])
    def test_unchanged(self):
        self.assertFalse(changes(snapshot([asset(1)]), [asset(1)])[0])
    def test_bounty(self):
        self.assertIn("NOW BOUNTY", changes(snapshot([asset(1)]), [asset(1, eligible_for_bounty=True)])[0][0])
    def test_out_of_scope(self):
        self.assertFalse(changes({}, [asset(1, eligible_for_submission=False)])[0])
    def test_scope_transition(self):
        self.assertIn("NOW IN SCOPE", changes(snapshot([asset(1, eligible_for_submission=False)]), [asset(1)])[0][0])
    def test_instruction_change(self):
        self.assertIn("SCOPE DETAILS CHANGED", changes(snapshot([asset(1)]), [asset(1, instruction="New rule")])[0][0])


class ScanStatusTests(unittest.TestCase):
    def test_single_fetch_error_is_warning(self):
        self.assertEqual(scan_exit_code(435, 1, 0), 0)

    def test_large_failure_is_error(self):
        self.assertEqual(scan_exit_code(100, 6, 0), 1)

    def test_notification_failure_is_error(self):
        self.assertEqual(scan_exit_code(435, 1, 1), 1)

    def test_empty_scan_is_error(self):
        self.assertEqual(scan_exit_code(0, 0, 0), 1)


class SignalAlertTests(unittest.TestCase):
    def detail(self, value, wrapped=False):
        resource = {"attributes": {"handle": "example", "state": "public_mode",
                                  "submission_requirements": {"signal_requirement": value}}}
        return {"data": resource} if wrapped else resource

    def test_real_response_and_documented_wrapper(self):
        for wrapped in (False, True):
            for value, expected in ((1, "1.0"), (0, "0.0"), (-1, "-1.0"), (None, "No requirement"), (1.5, "1.5")):
                with self.subTest(wrapped=wrapped, value=value):
                    client = Mock()
                    client.get.return_value = self.detail(value, wrapped)
                    self.assertEqual(fetch_signal_requirement(client, "example"), expected)
                    client.get.assert_called_once_with("https://api.hackerone.com/v1/hackers/programs/example", attempts=1, timeout=10)

    def test_missing_and_invalid_not_no_requirement(self):
        client = Mock()
        for response in ({}, {"attributes": {"handle": "example", "state": "public_mode"}},
                         self.detail(True), self.detail(99), self.detail("0")):
            client.get.return_value = response
            self.assertEqual(fetch_signal_requirement(client, "example"), "Unavailable")

    def test_no_private_data(self):
        client = Mock()
        response = self.detail(1)
        response["attributes"]["state"] = "private_mode"
        client.get.return_value = response
        self.assertEqual(fetch_signal_requirement(client, "example"), "Unavailable")

    def test_failure_does_not_block_alert(self):
        client = Mock()
        client.get.side_effect = RuntimeError("API unavailable")
        result = format_scope_alert(client, {"handle": "example", "offers_bounties": True}, ["NEW IN-SCOPE ASSET"])
        self.assertIn("Minimum Signal: Unavailable", result)
        self.assertIn("NEW IN-SCOPE ASSET", result)
        self.assertIn("https://hackerone.com/example", result)

    def test_signal_once_in_batched_alert(self):
        client = Mock()
        client.get.return_value = self.detail(0)
        result = format_scope_alert(client, {"handle": "example", "offers_bounties": False}, ["Change A", "Change B"])
        self.assertEqual(result.count("Minimum Signal:"), 1)
        self.assertIn("Minimum Signal: 0.0", result)
        self.assertIn("Change A\n\nChange B", result)
        client.get.assert_called_once()

    def test_lookup_single_attempt_no_retry_delay(self):
        from urllib.error import URLError
        with patch.dict("os.environ", {"H1_API_USERNAME": "dummy", "H1_API_TOKEN": "dummy"}):
            client = Client()
        with patch("scopewatch.urlopen", side_effect=URLError("offline")) as request, patch("scopewatch.time.sleep") as sleep:
            self.assertEqual(fetch_signal_requirement(client, "example"), "Unavailable")
            request.assert_called_once()
            sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
