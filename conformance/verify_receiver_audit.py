"""Independent historical audit of the bounded receiver proof profile."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import unicodedata

from canonical_v1 import canonical as canonical_ascii, parse
from check_pre_execution_v1 import digest, require, verify


def js_order(value):
    return value.encode("utf-16-be")


def bounded_text(value, limit):
    # ECMAScript trim differs from Python strip for several Unicode spaces.
    spaces = "\u0009\u000a\u000b\u000c\u000d\u0020\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
    return (isinstance(value, str) and 0 < len(value.encode("utf-16-be")) // 2 <= limit
            and value == value.strip(spaces) and value == unicodedata.normalize("NFC", value)
            and not re.search(r"[\x00-\x1f\x7f]", value))


def load(path):
    with Path(path).open("rb") as source:
        raw = source.read(1_048_577)
    require(len(raw) <= 1_048_576, "INPUT_SIZE")
    return parse(raw)


def fields(value, names):
    require(isinstance(value, dict) and set(value) == set(names.split()), "UNSUPPORTED_FIELDS")


def matches(value, expected, reason):
    require(all(key in value and canonical_ascii(value[key]) == canonical_ascii(want)
                for key, want in expected.items()), reason)


def identifiers(values, limit=128, text_limit=2048, allow_empty=False):
    require(isinstance(values, list) and (allow_empty or len(values) > 0) and len(values) <= limit and
            all(bounded_text(v, text_limit) for v in values) and
            values == sorted(set(values), key=js_order), "INVALID_IDENTIFIER_LIST")
    return set(values)


def utc(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value),
            "INVALID_TIMESTAMP")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def key_bytes(value):
    decoded = base64.b64decode(value, validate=True)
    require(base64.b64encode(decoded).decode("ascii") == value, "INVALID_BASE64")
    return decoded


def signed(openssl, value, domain, name, store, issued, verification_time, trusted=True):
    matches(value, {"artifactVersion": 1, "algorithm": "ed25519"}, "UNSUPPORTED_SIGNATURE")
    key = key_bytes(value[name])
    key_id = hashlib.sha256(key).hexdigest()
    require(len(key) == 44 and key.startswith(bytes.fromhex("302a300506032b6570032100")),
            "INVALID_ED25519_KEY")
    require(value[name + "Id"] == key_id, "KEY_FINGERPRINT_MISMATCH")
    if trusted:
        fields(store, "version keys")
        matches(store, {"version": 1}, "UNSUPPORTED_TRUST_STORE")
        anchors = [item for item in store["keys"] if item.get("publicKeyId") == key_id]
        require(len(anchors) == 1, "UNTRUSTED_SIGNER")
        anchor = anchors[0]
        fields(anchor, "publicKey publicKeyId addedAt status")
        matches(anchor, {"publicKey": value[name], "status": "active"}, "UNTRUSTED_SIGNER")
        require(utc(anchor["addedAt"]) <= utc(value[issued]), "SIGNER_TIME_INVALID")
    require(utc(value[issued]) <= verification_time, "SIGNER_TIME_INVALID")
    signature = key_bytes(value["signature"])
    body = {k: v for k, v in value.items() if k != "signature"}
    require(len(signature) == 64 and verify(openssl, key, ("besa:" + domain + ":v1\0").encode("ascii")
            + canonical_ascii(body), signature), "SIGNATURE_INVALID")


def grant(action, parameters, constraints):
    fields(constraints, "exact maximums")
    matches(action["constraints"], constraints["exact"], "CONSTRAINT_MISMATCH")
    matches(parameters, action["constraints"], "ARGUMENT_MISMATCH")
    require(all(key in action["constraints"] and type(action["constraints"][key]) in (int, float)
                and action["constraints"][key] <= maximum for key, maximum in constraints["maximums"].items()),
            "CONSTRAINT_MISMATCH")


def validate_receiver_policy(policy):
    # This independent verifier supports the single-rule delegated profile only.
    fields(policy, "version policyId delegationRequired rules")
    matches(policy, {"version": 1, "delegationRequired": True}, "UNSUPPORTED_POLICY")
    require(len(canonical_ascii(policy)) <= 262_144 and bounded_text(policy["policyId"], 512)
            and isinstance(policy["rules"], list) and len(policy["rules"]) == 1, "UNSUPPORTED_POLICY")
    rule = policy["rules"][0]
    fields(rule, "ruleId principals agents tools operations resources allowedScopes maxRisk constraints")
    name = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}"
    require(isinstance(rule["ruleId"], str) and re.fullmatch(name, rule["ruleId"]) and
            rule["maxRisk"] in ("low", "medium", "high"), "UNSUPPORTED_POLICY")
    for field in ("principals", "agents", "tools", "operations", "resources", "allowedScopes"):
        values = rule[field]
        require(isinstance(values, list) and 0 < len(values) <= 256 and
                all(bounded_text(v, 2048) for v in values) and
                (field not in ("tools", "operations") or all(re.fullmatch(name, v) for v in values)) and
                values == sorted(set(values), key=js_order), "UNSUPPORTED_POLICY")
    fields(rule["constraints"], "exact maximums")
    exact, maximums = rule["constraints"]["exact"], rule["constraints"]["maximums"]
    require(isinstance(exact, dict) and isinstance(maximums, dict) and
            all(bounded_text(k, 256) for k in exact) and
            all(bounded_text(k, 256) and type(v) in (int, float) and v >= 0
                for k, v in maximums.items()), "UNSUPPORTED_POLICY")
    for value in exact.values():
        validate_constraint_json(value)
    return rule


def check_classification(policy, context, action):
    fields(policy, "version policyId defaultOutcome rules")
    matches(policy, {"version": 1, "defaultOutcome": "DENY"}, "CLASSIFICATION_POLICY_INVALID")
    require(bounded_text(policy["policyId"], 2048),
            "CLASSIFICATION_POLICY_INVALID")
    matches(context.get("besaClassificationPolicy", {}), {
        "version": 1, "policyId": policy["policyId"],
        "policyHash": digest("besa:action-classification-policy:v1", policy),
    }, "CLASSIFICATION_POLICY_BINDING_MISMATCH")
    fields(context["besaClassificationPolicy"], "version policyId policyHash")
    rules = policy["rules"]
    require(isinstance(rules, list) and 0 < len(rules) <= 256, "CLASSIFICATION_POLICY_INVALID")
    ids, outcomes = [], []
    risks = ["low", "medium", "high"]
    for rule in rules:
        fields(rule, "ruleId tools operations resources allowedScopes maxRisk exactConstraints maximumConstraints outcome")
        require(isinstance(rule["ruleId"], str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", rule["ruleId"])
                and rule["outcome"] in ("ALLOW", "DENY", "REQUIRE_APPROVAL")
                and rule["maxRisk"] in risks, "CLASSIFICATION_POLICY_INVALID")
        ids.append(rule["ruleId"])
        for field in ("tools", "operations", "resources"):
            values = rule[field]
            require(isinstance(values, list) and 0 < len(values) <= 256 and
                    all(bounded_text(v, 2048) for v in values) and
                    (field == "resources" or all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", v)
                                                 for v in values)) and
                    values == sorted(set(values), key=js_order), "CLASSIFICATION_POLICY_INVALID")
        scopes = rule["allowedScopes"]
        require(isinstance(scopes, list) and len(scopes) <= 256 and
                all(bounded_text(s, 2048) for s in scopes) and
                scopes == sorted(set(scopes), key=js_order), "CLASSIFICATION_POLICY_INVALID")
        exact, maximums = rule["exactConstraints"], rule["maximumConstraints"]
        require(isinstance(exact, dict) and isinstance(maximums, dict) and
                all(bounded_text(k, 2048) for k in exact) and
                all(bounded_text(k, 2048) and type(v) in (int, float) and v >= 0
                    for k, v in maximums.items()),
                "CLASSIFICATION_POLICY_INVALID")
        constraints = action["constraints"]
        if (action["tool"] in rule["tools"] and action["operation"] in rule["operations"] and
                action["resource"] in rule["resources"] and risks.index(action["riskClass"]) <= risks.index(rule["maxRisk"]) and
                set(action["scopes"]) <= set(scopes) and
                all(k in constraints and canonical_ascii(constraints[k]) == canonical_ascii(v) for k, v in exact.items()) and
                all(k in constraints and type(constraints[k]) in (int, float) and constraints[k] <= v for k, v in maximums.items())):
            outcomes.append(rule["outcome"])
    require(ids == sorted(set(ids), key=js_order), "CLASSIFICATION_POLICY_INVALID")
    require(bool(outcomes) and all(outcome == "ALLOW" for outcome in outcomes), "CLASSIFICATION_DENIED")


def delegation_constraints_narrow(parent, child):
    parent_constraints, child_constraints = parent["constraints"], child["constraints"]
    fields(parent_constraints, "exact maximums")
    fields(child_constraints, "exact maximums")
    require(all(key in child_constraints["exact"] and
                canonical_ascii(child_constraints["exact"][key]) == canonical_ascii(value)
                for key, value in parent_constraints["exact"].items()), "DELEGATION_WIDENING")
    require(all(key in child_constraints["maximums"] and
                type(child_constraints["maximums"][key]) in (int, float) and
                child_constraints["maximums"][key] <= value
                for key, value in parent_constraints["maximums"].items()), "DELEGATION_WIDENING")


def validate_constraint_json(value, depth=0):
    require(depth <= 64, "INVALID_DELEGATION_CONSTRAINTS")
    if isinstance(value, str):
        require(bounded_text(value, 16_384),
                "INVALID_DELEGATION_CONSTRAINTS")
    elif isinstance(value, list):
        for item in value:
            validate_constraint_json(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            require(bounded_text(key, 256),
                    "INVALID_DELEGATION_CONSTRAINTS")
            validate_constraint_json(item, depth + 1)
    elif type(value) in (int, float):
        pass  # The strict JSON parser already checked finite binary64 values.
    else:
        require(value is None or type(value) is bool, "INVALID_DELEGATION_CONSTRAINTS")


def validate_action_shape(action):
    # The bounded receiver profile requires contextHash even though the base API permits omission.
    fields(action, "artifactVersion principalId agentId authority tool operation resource requestHash scopes constraints expiresAt nonce riskClass contextHash")
    require(len(canonical_ascii(action)) <= 65_536 and type(action["artifactVersion"]) is int and
            action["artifactVersion"] == 1, "INVALID_ACTION")
    require(all(bounded_text(action[k], 512) for k in ("principalId", "agentId", "authority")) and
            bounded_text(action["resource"], 2048), "INVALID_ACTION")
    require(all(isinstance(action[k], str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", action[k])
                for k in ("tool", "operation")), "INVALID_ACTION")
    require(all(isinstance(action[k], str) and re.fullmatch(r"[a-f0-9]{64}", action[k])
                for k in ("requestHash", "contextHash")) and \
            isinstance(action["nonce"], str) and re.fullmatch(r"[A-Za-z0-9_-]{16,128}", action["nonce"]) and
            action["riskClass"] in ("low", "medium", "high") and isinstance(action["constraints"], dict), "INVALID_ACTION")
    identifiers(action["scopes"], 64, 256, allow_empty=True)
    validate_constraint_json(action["constraints"])
    utc(action["expiresAt"])


def validate_delegation_shape(delegation):
    require(delegation["artifactVersion"] == 1 and
            isinstance(delegation["delegationId"], str) and
            re.fullmatch(r"dlg_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                         delegation["delegationId"]), "INVALID_DELEGATION")
    for field in ("issuerId", "subjectId"):
        value = delegation[field]
        require(bounded_text(value, 512),
                "INVALID_DELEGATION_IDENTITY")
    for field in ("allowedOperations", "allowedResources", "scopes"):
        values = delegation[field]
        require(isinstance(values, list) and 0 < len(values) <= 128 and
                all(bounded_text(item, 2048) for item in values) and values == sorted(values, key=js_order) and
                len(values) == len(set(values)), "INVALID_DELEGATION_LIST")
        if field == "allowedOperations":
            require(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", item) for item in values),
                    "INVALID_DELEGATION_LIST")
    constraints = delegation["constraints"]
    fields(constraints, "exact maximums")
    require(isinstance(constraints["exact"], dict) and isinstance(constraints["maximums"], dict),
            "INVALID_DELEGATION_CONSTRAINTS")
    validate_constraint_json(constraints["exact"])
    for key, maximum in constraints["maximums"].items():
        require(bounded_text(key, 256) and type(maximum) in (int, float) and maximum >= 0,
                "INVALID_DELEGATION_CONSTRAINTS")
    for field in ("issuedAt", "notBefore", "expiresAt"):
        utc(delegation[field])
    parent_hash = delegation["parentDelegationHash"]
    require(parent_hash is None or (isinstance(parent_hash, str) and
            re.fullmatch(r"[a-f0-9]{64}", parent_hash)), "INVALID_DELEGATION_PARENT")


def verify_delegation_chain(openssl, chain, trust_store, verification_time, authority_time, admission_time):
    require(isinstance(chain, list) and 0 < len(chain) <= 64, "INVALID_DELEGATION_CHAIN")
    fields(trust_store, "version keys")
    matches(trust_store, {"version": 1}, "UNSUPPORTED_TRUST_STORE")
    revoked = {item.get("publicKeyId") for item in trust_store["keys"]
               if isinstance(item, dict) and item.get("status") == "revoked"}
    required = ("artifactVersion delegationId issuerId issuerPublicKey issuerPublicKeyId subjectId "
                "subjectPublicKey subjectPublicKeyId allowedOperations allowedResources scopes constraints "
                "issuedAt notBefore expiresAt parentDelegationHash algorithm signature")
    for index, delegation in enumerate(chain):
        fields(delegation, required)
        require(len(canonical_ascii(delegation)) <= 131_072, "DELEGATION_TOO_LARGE")
        validate_delegation_shape(delegation)
        signed(openssl, delegation, "delegation", "issuerPublicKey", trust_store,
               "issuedAt", verification_time, trusted=(index == 0))
        subject = key_bytes(delegation["subjectPublicKey"])
        require(len(subject) == 44 and subject.startswith(bytes.fromhex("302a300506032b6570032100")),
                "INVALID_ED25519_KEY")
        matches(delegation, {"subjectPublicKeyId": hashlib.sha256(subject).hexdigest()},
                "DELEGATION_IDENTITY_MISMATCH")
        require(delegation["issuerPublicKeyId"] not in revoked and
                delegation["subjectPublicKeyId"] not in revoked, "DELEGATION_KEY_REVOKED")
        issued, not_before, expiry = (utc(delegation[name]) for name in ("issuedAt", "notBefore", "expiresAt"))
        require(issued <= admission_time and issued <= expiry and not_before < expiry and
                not_before <= authority_time < expiry,
                "DELEGATION_TIME_INVALID")
        if index == 0:
            matches(delegation, {"parentDelegationHash": None}, "DELEGATION_ROOT_INVALID")
            continue
        parent = chain[index - 1]
        matches(delegation, {
            "parentDelegationHash": digest("besa:delegation-artifact:v1", parent),
            "issuerId": parent["subjectId"],
            "issuerPublicKey": parent["subjectPublicKey"],
            "issuerPublicKeyId": parent["subjectPublicKeyId"],
        }, "DELEGATION_PARENT_MISMATCH")
        require(set(delegation["allowedOperations"]) <= set(parent["allowedOperations"]) and
                set(delegation["allowedResources"]) <= set(parent["allowedResources"]) and
                set(delegation["scopes"]) <= set(parent["scopes"]) and
                utc(delegation["issuedAt"]) >= utc(parent["issuedAt"]) and
                utc(delegation["notBefore"]) >= utc(parent["notBefore"]) and
                utc(delegation["expiresAt"]) <= utc(parent["expiresAt"]), "DELEGATION_WIDENING")
        delegation_constraints_narrow(parent, delegation)
    leaf = chain[-1]
    chain_hash = digest("besa:delegation-chain:v1",
                        [digest("besa:delegation-artifact:v1", item) for item in chain])
    return leaf, chain_hash


def check_authority_window(action, authority, leaf, issued):
    # Historical admission must have occurred while the authority was active,
    # and the action must not outlive either the authority or its delegation.
    require(utc(authority["issuedAt"]) <= issued and
            utc(authority["notBefore"]) <= issued < utc(authority["expiresAt"]) and
            utc(action["expiresAt"]) <= utc(authority["expiresAt"]) and
            utc(action["expiresAt"]) <= utc(leaf["expiresAt"]), "AUTHORITY_TIME_INVALID")


def verify_bundle(openssl, bundle, trust, at):
    fields(bundle, "format admission execution")
    matches(bundle, {"format": "besa-cross-operator-proof-bundle-v2"}, "UNSUPPORTED_BUNDLE")
    trust_fields = "policy audience executorId trustStore authorityTrustStore delegationTrustStore recorderPublicKeyId executionTrustStore"
    fields(trust, trust_fields + (" maxAdmissionTtlMs" if "maxAdmissionTtlMs" in trust else "") +
           (" classificationPolicy" if "classificationPolicy" in trust else ""))
    fields(bundle["admission"], "input receipt")
    input_, receipt = bundle["admission"]["input"], bundle["admission"]["receipt"]
    fields(input_, "request authority delegationChain")
    request, authority = input_["request"], input_["authority"]
    fields(request, "requestVersion action parameters context audience policy requestedAt")
    action, parameters = request["action"], request["parameters"]
    validate_action_shape(action)
    matches(action, {"artifactVersion": 1, "requestHash": digest("besa:request:v1", parameters),
                     "contextHash": digest("besa:request:v1", request["context"])}, "ARGUMENT_OR_CONTEXT_MISMATCH")
    require(isinstance(parameters, dict) and isinstance(action["constraints"], dict)
            and re.fullmatch(r"[A-Za-z0-9_-]{16,128}", action["nonce"]), "INVALID_ACTION")
    require(request["audience"] == trust["audience"] == authority["audience"] == receipt["audience"], "AUDIENCE_MISMATCH")
    require(request["context"]["executorId"] == trust["executorId"], "EXECUTOR_MISMATCH")
    if "classificationPolicy" in trust:
        check_classification(trust["classificationPolicy"], request["context"], action)
    policy = trust["policy"]
    rule = validate_receiver_policy(policy)
    risks = ["low", "medium", "high"]
    require(risks.index(action["riskClass"]) <= risks.index(rule["maxRisk"]), "POLICY_RISK_DENIED")
    for field, permitted in (("principalId", "principals"), ("agentId", "agents"), ("tool", "tools"),
                             ("operation", "operations"), ("resource", "resources")):
        require(action[field] in identifiers(rule[permitted], 256), "POLICY_DENIED")
    scopes = identifiers(action["scopes"], 64, 256, allow_empty=True)
    require(scopes <= identifiers(rule["allowedScopes"], 256), "POLICY_SCOPE_DENIED")
    grant(action, parameters, rule["constraints"])
    policy_hash = digest("besa:action-policy:v1", policy)
    matches(request, {"requestVersion": 1, "policy": {"version": 1, "id": policy["policyId"], "hash": policy_hash}},
            "POLICY_MISMATCH")

    leaf, chain_hash = verify_delegation_chain(
        openssl, input_["delegationChain"], trust["delegationTrustStore"], at,
        utc(authority["issuedAt"]), utc(receipt["issuedAt"]))
    root = input_["delegationChain"][0]
    matches(root, {"issuerId": action["principalId"]}, "DELEGATION_IDENTITY_MISMATCH")
    matches(leaf, {"subjectId": action["agentId"]}, "DELEGATION_IDENTITY_MISMATCH")
    fields(authority, "artifactVersion mechanism principalId agentId issuer audience tools operations resources scopes constraints notBefore expiresAt assertionDigest delegationChainHash normalizerId publicKey publicKeyId issuedAt algorithm signature")
    signed(openssl, authority, "external-authority", "publicKey", trust["authorityTrustStore"], "issuedAt", at)
    matches(authority, {"mechanism": "besa-delegation", "issuer": action["authority"],
                        "principalId": action["principalId"], "agentId": action["agentId"], "tools": [action["tool"]],
                        "operations": leaf["allowedOperations"], "resources": leaf["allowedResources"], "scopes": leaf["scopes"],
                        "constraints": leaf["constraints"], "notBefore": leaf["notBefore"], "expiresAt": leaf["expiresAt"],
                        "delegationChainHash": chain_hash, "assertionDigest": chain_hash}, "DELEGATED_AUTHORITY_MISMATCH")
    require(action["operation"] in identifiers(leaf["allowedOperations"])
            and action["resource"] in identifiers(leaf["allowedResources"])
            and scopes <= identifiers(leaf["scopes"]), "DELEGATION_SCOPE_DENIED")
    grant(action, parameters, leaf["constraints"])

    fields(receipt, "artifactVersion receiptId requestDigest actionHash principalId agentId audience authorityHash assertionDigest delegationChainHash policyId policyVersion policyHash decision reasonCode issuedAt expiresAt nonce issuerId issuerPublicKey issuerPublicKeyId algorithm capability signature")
    signed(openssl, receipt, "pre-execution-admission", "issuerPublicKey", trust["trustStore"], "issuedAt", at)
    issued, expiry = utc(receipt["issuedAt"]), utc(action["expiresAt"])
    check_authority_window(action, authority, leaf, issued)
    if "maxAdmissionTtlMs" in trust:
        limit = trust["maxAdmissionTtlMs"]
        require(type(limit) is int and 0 < limit <= 9007199254740991, "SCHEMA_ADMISSION_TTL_INVALID")
        require((expiry - utc(request["requestedAt"])).total_seconds() * 1000 <= limit, "ADMISSION_TTL_EXCEEDED")
    require(utc(input_["delegationChain"][0]["issuedAt"]) <= utc(authority["issuedAt"]) <= issued
            and utc(leaf["issuedAt"]) <= utc(authority["issuedAt"])
            and utc(leaf["notBefore"]) <= utc(authority["issuedAt"])
            and utc(request["requestedAt"]) <= issued < expiry <= utc(authority["expiresAt"]), "ADMISSION_TIME_INVALID")
    common = {key: action[key] for key in ("principalId", "agentId", "nonce", "expiresAt")}
    common.update(actionHash=digest("besa:action-envelope:v1", action), delegationChainHash=chain_hash,
                  policyId=policy["policyId"], decision="allow", reasonCode="ACTION_ALLOWED")
    matches(receipt, {**common, "policyVersion": 1, "policyHash": policy_hash, "assertionDigest": chain_hash,
                      "requestDigest": digest("besa:pre-execution-request:v1", request),
                      "authorityHash": digest("besa:external-authority-artifact:v1", authority)}, "ADMISSION_LINK_MISMATCH")
    cap = receipt["capability"]
    fields(cap, "artifactVersion capabilityId actionHash principalId agentId authority tool operation resource constraintsHash expiresAt nonce policyId delegationChainHash decision reasonCode issuerId issuerPublicKey issuerPublicKeyId issuedAt algorithm signature")
    signed(openssl, cap, "action-capability", "issuerPublicKey", trust["trustStore"], "issuedAt", at)
    matches(cap, {**common, **{k: action[k] for k in ("authority", "tool", "operation", "resource")},
                  **{k: receipt[k] for k in ("issuerId", "issuerPublicKey", "issuerPublicKeyId", "issuedAt")},
                  "constraintsHash": digest("besa:action-constraints:v1", action["constraints"])}, "CAPABILITY_LINK_MISMATCH")

    execution = bundle["execution"]
    fields(execution, "result evidence")
    evidence = execution["evidence"]
    fields(evidence, "artifactVersion evidenceId actionHash capabilityHash delegationChainHash receiptHash resultHash outcome executorId startedAt completedAt recorderId recorderPublicKey recorderPublicKeyId recordedAt algorithm signature")
    signed(openssl, evidence, "action-evidence", "recorderPublicKey", trust["executionTrustStore"], "recordedAt", at)
    require(issued <= utc(evidence["startedAt"]) < expiry and utc(evidence["startedAt"]) <= utc(evidence["completedAt"])
            <= utc(evidence["recordedAt"]) <= at, "EXECUTION_TIME_INVALID")
    matches(evidence, {"actionHash": common["actionHash"], "delegationChainHash": chain_hash,
                       "receiptHash": digest("besa:pre-execution-receipt-artifact:v1", receipt),
                       "capabilityHash": digest("besa:action-capability-artifact:v1", cap),
                       "resultHash": digest("besa:execution-result:v1", execution["result"]),
                       "executorId": trust["executorId"], "recorderPublicKeyId": trust["recorderPublicKeyId"]}, "EVIDENCE_LINK_MISMATCH")
    require(evidence["outcome"] in ("succeeded", "failed"), "UNSUPPORTED_OUTCOME")
    return {"valid": True, "scope": "historical-receiver-profile", "outcome": evidence["outcome"],
            "authorizedNow": False, "externalEffectVerified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle")
    parser.add_argument("trust")
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    try:
        result = verify_bundle(args.openssl, load(args.bundle), load(args.trust), datetime.now(timezone.utc))
    except (ValueError, LookupError, TypeError, AttributeError, RecursionError, OSError, subprocess.SubprocessError) as error:
        details = error.args[0] if error.args else ""
        reason = details if isinstance(details, str) and re.fullmatch(r"[A-Z][A-Z_]{1,63}", details) else "INVALID_INPUT"
        print(json.dumps({"valid": False, "reasonCode": reason, "authorizedNow": False}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
