import unittest

from memory_governor import MemoryGovernor
from retention_policy import RetentionPolicy, governed_retrieve


class RetentionPolicyTests(unittest.TestCase):
    def test_provenance_filter(self):
        g = MemoryGovernor()
        g.remember("trusted", scope="x", provenance="user", now=100)
        g.remember("other", scope="x", provenance="external", now=101)
        policy = RetentionPolicy(allowed_provenances=frozenset({"user"}))
        rows = governed_retrieve(g, scope="x", policy=policy, now=102)
        self.assertEqual([r.text for r in rows], ["trusted"])

    def test_max_age_filter(self):
        g = MemoryGovernor()
        g.remember("old", scope="x", provenance="user", now=100)
        g.remember("fresh", scope="x", provenance="user", now=190)
        policy = RetentionPolicy(max_age_seconds=50)
        rows = governed_retrieve(g, scope="x", policy=policy, now=200)
        self.assertEqual([r.text for r in rows], ["fresh"])

    def test_sensitive_memory_requires_explicit_policy(self):
        g = MemoryGovernor()
        g.remember("private", scope="x", provenance="user", sensitivity="private", now=100)
        self.assertEqual(
            governed_retrieve(g, scope="x", policy=RetentionPolicy(), now=101),
            [],
        )


    def test_policy_rejects_invalid_age_configuration(self):
        for invalid in (-1, float("nan"), float("inf"), True):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "max_age_seconds"):
                    RetentionPolicy(max_age_seconds=invalid)

    def test_policy_rejects_malformed_allowlists(self):
        with self.assertRaisesRegex(ValueError, "allowed_sensitivities"):
            RetentionPolicy(allowed_sensitivities="normal")
        with self.assertRaisesRegex(ValueError, "allowed_sensitivities"):
            RetentionPolicy(allowed_sensitivities=("normal", " "))
        with self.assertRaisesRegex(ValueError, "allowed_provenances"):
            RetentionPolicy(allowed_provenances=frozenset({"user", ""}))

    def test_future_dated_memory_is_not_retained(self):
        g = MemoryGovernor()
        g.remember("future", scope="x", provenance="user", now=300)
        policy = RetentionPolicy(max_age_seconds=50)
        self.assertEqual(governed_retrieve(g, scope="x", policy=policy, now=200), [])

    def test_policy_rejects_invalid_evaluation_time(self):
        g = MemoryGovernor()
        g.remember("memory", scope="x", provenance="user", now=100)
        policy = RetentionPolicy()
        for invalid in (float("nan"), float("inf"), True):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "now"):
                    governed_retrieve(g, scope="x", policy=policy, now=invalid)


if __name__ == "__main__":
    unittest.main()
