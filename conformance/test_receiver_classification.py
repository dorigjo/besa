import copy
import unittest

from verify_receiver_audit import (bounded_text, check_classification, delegation_constraints_narrow,
                                   grant, identifiers, js_order, validate_action_shape, validate_receiver_policy)
from check_pre_execution_v1 import digest


class ClassificationTests(unittest.TestCase):
    def test_action_shape_rejects_malformed_signed_fields(self):
        action = {"artifactVersion": 1, "principalId": "principal", "agentId": "agent", "authority": "issuer",
                  "tool": "publish", "operation": "write", "resource": "staging", "requestHash": "a" * 64,
                  "contextHash": "b" * 64, "scopes": ["write"], "constraints": {"env": "staging"},
                  "expiresAt": "2026-12-15T12:00:00.000Z", "nonce": "n" * 16, "riskClass": "medium"}
        validate_action_shape(action)
        for field, value in (("principalId", " principal"), ("agentId", "e\u0301"), ("authority", "x" * 513),
                             ("tool", "bad name"), ("operation", "!write"), ("resource", "a\x00b"),
                             ("requestHash", "A" * 64), ("contextHash", "short"), ("nonce", "short"),
                             ("scopes", ["write", "write"]), ("constraints", {"x": " bad"}),
                             ("expiresAt", "2026-02-30T12:00:00.000Z"), ("riskClass", "unknown"),
                             ("artifactVersion", True)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_action_shape(dict(action, **{field: value}))

    def setUp(self):
        self.action = {"tool": "publish", "operation": "write", "resource": "staging",
                       "riskClass": "medium", "scopes": ["write"], "constraints": {"env": "staging"}}
        self.policy = {"version": 1, "policyId": "classification:v1", "defaultOutcome": "DENY",
                       "rules": [{"ruleId": "staging", "tools": ["publish"], "operations": ["write"],
                                  "resources": ["staging"], "allowedScopes": ["write"], "maxRisk": "medium",
                                  "exactConstraints": {"env": "staging"}, "maximumConstraints": {},
                                  "outcome": "ALLOW"}]}

    def context(self, policy):
        return {"besaClassificationPolicy": {"version": 1, "policyId": policy["policyId"],
                "policyHash": digest("besa:action-classification-policy:v1", policy)}}

    def test_allowed_and_substituted(self):
        context = self.context(self.policy)
        check_classification(self.policy, context, self.action)
        changed = copy.deepcopy(self.policy)
        changed["rules"][0]["outcome"] = "DENY"
        with self.assertRaisesRegex(ValueError, "CLASSIFICATION_POLICY_BINDING_MISMATCH"):
            check_classification(changed, context, self.action)

    def test_denial_approval_and_unmatched_fail_closed(self):
        for outcome in ("DENY", "REQUIRE_APPROVAL", "ALLOW"):
            policy = copy.deepcopy(self.policy)
            policy["rules"][0]["outcome"] = outcome
            action = dict(self.action, resource="production") if outcome == "ALLOW" else self.action
            with self.assertRaisesRegex(ValueError, "CLASSIFICATION_DENIED"):
                check_classification(policy, self.context(policy), action)

    def test_unicode_order_and_fractional_limits(self):
        self.assertEqual(sorted(["\ue000", "😀"], key=js_order), ["😀", "\ue000"])
        self.assertTrue(bounded_text("Prüfung", 8))
        for value in ("e\u0301", "\ufeffx", "x\x00", "😀"):
            self.assertFalse(bounded_text(value, 1))
        policy = copy.deepcopy(self.policy)
        policy["rules"][0]["maximumConstraints"] = {"amount": 1.5}
        action = dict(self.action, constraints={"env": "staging", "amount": 1.25})
        check_classification(policy, self.context(policy), action)
        action["constraints"]["amount"] = 1.75
        with self.assertRaisesRegex(ValueError, "CLASSIFICATION_DENIED"):
            check_classification(policy, self.context(policy), action)

    def test_numeric_grant_and_attenuation(self):
        parent = {"constraints": {"exact": {"env": "staging"}, "maximums": {"amount": 1.5}}}
        child = {"constraints": {"exact": {"env": "staging"}, "maximums": {"amount": 1.25}}}
        delegation_constraints_narrow(parent, child)
        action = {"constraints": {"env": "staging", "amount": 1.25}}
        grant(action, action["constraints"], child["constraints"])
        action["constraints"]["amount"] = 1.3
        with self.assertRaisesRegex(ValueError, "CONSTRAINT_MISMATCH"):
            grant(action, action["constraints"], child["constraints"])
        child["constraints"]["maximums"]["amount"] = 1.6
        with self.assertRaisesRegex(ValueError, "DELEGATION_WIDENING"):
            delegation_constraints_narrow(parent, child)

    def test_resource_order_matches_utf16_and_accepts_full_receiver_bounds(self):
        policy = copy.deepcopy(self.policy)
        resources = ["😀", "\ue000"] + [f"resource:{i:03}" for i in range(254)]
        policy["rules"][0]["resources"] = sorted(resources, key=js_order)
        action = dict(self.action, resource="😀")
        check_classification(policy, self.context(policy), action)
        policy["rules"][0]["resources"] = sorted(resources)
        with self.assertRaisesRegex(ValueError, "CLASSIFICATION_POLICY_INVALID"):
            check_classification(policy, self.context(policy), action)

    def test_receiver_authorization_policy_rejects_malformed_but_matching_rules(self):
        policy = {"version": 1, "policyId": "policy:v1", "delegationRequired": True,
                  "rules": [{"ruleId": "publish", "principals": ["principal"], "agents": ["agent"],
                             "tools": ["publish"], "operations": ["write"], "resources": ["staging"],
                             "allowedScopes": ["write"], "maxRisk": "medium",
                             "constraints": {"exact": {"env": "staging"}, "maximums": {}}}]}
        validate_receiver_policy(policy)
        for field, value in (("ruleId", "invalid name"), ("tools", ["publish", "publish"]),
                             ("resources", ["staging", "production"]), ("maxRisk", "unknown"),
                             ("constraints", {"exact": {}, "maximums": {"amount": -1}})):
            changed = copy.deepcopy(policy)
            changed["rules"][0][field] = value
            with self.assertRaises(ValueError):
                validate_receiver_policy(changed)

    def test_action_and_policy_list_bounds_are_distinct(self):
        self.assertEqual(identifiers([], 64, 256, allow_empty=True), set())
        values = [f"scope:{i:03}" for i in range(256)]
        self.assertEqual(len(identifiers(values, 256)), 256)
        for invalid in (values[:65], ["z", "a"], ["x", "x"], ["x\ufeff"]):
            with self.assertRaises(ValueError):
                identifiers(invalid, 64, 256, allow_empty=True)


if __name__ == "__main__":
    unittest.main()
