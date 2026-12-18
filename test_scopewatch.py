import unittest
from scopewatch import snapshot, changes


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


if __name__ == "__main__":
    unittest.main()
