"""Public smoke tests for Azure RBAC evaluation."""

from __future__ import annotations

import pytest

from azrbac import (
    STAGES,
    apply_denies,
    check_scope,
    decide,
    expand_actions,
    parse_assignments,
    parse_definitions,
    profile,
    run_check,
)

PRINCIPAL = "user-1"
SUB = "/subscriptions/sub1"
RG = SUB + "/resourcegroups/rg1"
OBJ = RG + "/providers/Microsoft.Storage/storageAccounts/acct1"
READ = "Microsoft.Storage/storageAccounts/read"


def definition(
    ident="role-reader",
    name="Storage Reader",
    actions=("Microsoft.Storage/*/read",),
    not_actions=(),
    data_actions=(),
    not_data_actions=(),
):
    return {
        "id": ident,
        "name": name,
        "actions": list(actions),
        "not_actions": list(not_actions),
        "data_actions": list(data_actions),
        "not_data_actions": list(not_data_actions),
    }


def assignment(ident="ra-1", principal=PRINCIPAL, role="role-reader", scope=RG):
    return {"id": ident, "principal": principal, "role": role, "scope": scope}


def deny(ident="da-1", principals=(PRINCIPAL,), exclude=(), actions=("Microsoft.Storage/*",), scope=SUB):
    return {
        "id": ident,
        "principals": list(principals),
        "exclude_principals": list(exclude),
        "actions": list(actions),
        "scope": scope,
    }


def request(action=READ, scope=OBJ, principal=PRINCIPAL, data=False):
    return {"principal": principal, "action": action, "scope": scope, "is_data_action": data}


def test_profile_and_definitions():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["max_definitions"] == 6 and front["max_denies"] == 4

    parsed = parse_definitions([definition("role-z"), definition("role-a", actions=("Microsoft.Compute/*",))])
    assert sorted(parsed["definitions"]) == ["role-a", "role-z"]
    assert parsed["state"] == "definitions" and parsed["stages"] == ["definitions"]

    with pytest.raises(ValueError):
        parse_definitions([definition("role-a"), definition("role-a")])
    with pytest.raises(ValueError):
        parse_definitions([definition("Role-A")])
    with pytest.raises(ValueError):
        parse_definitions([definition(actions=())])
    with pytest.raises(ValueError):
        parse_definitions([definition("role-a", actions=tuple("Microsoft.X/%d" % index for index in range(7)))])
    with pytest.raises(ValueError):
        parse_definitions([dict(definition(), extra=1)])


def test_wildcards_and_not_actions():
    allowed = run_check([definition()], [assignment()], [], request())
    assert allowed["decision"] == "Allow" and allowed["decided_by"] == ["role-reader"]
    assert allowed["state"] == "checked" and allowed["stages"] == list(STAGES)

    guard = definition(
        actions=("Microsoft.Storage/*",),
        not_actions=("Microsoft.Storage/storageAccounts/write",),
    )
    write = request(action="Microsoft.Storage/storageAccounts/write")
    assert run_check([guard], [assignment()], [], write)["decision"] == "Deny"
    assert run_check([guard], [assignment()], [], request())["decision"] == "Allow"


def test_data_actions_and_scope_boundaries():
    blob = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
    role = definition(actions=("Microsoft.Storage/storageAccounts/read",), data_actions=(blob,))
    assert run_check([role], [assignment()], [], request(action=blob, data=True))["decision"] == "Allow"
    assert run_check([role], [assignment()], [], request(action=READ, data=True))["decision"] == "Deny"
    assert run_check([role], [assignment()], [], request())["decision"] == "Allow"

    sibling = request(
        scope="/subscriptions/sub10/resourcegroups/rg1/providers/Microsoft.Storage/storageAccounts/acct"
    )
    assert run_check([definition()], [assignment(scope=SUB)], [], sibling)["decision"] == "Deny"
    inside = request(scope=SUB + "/resourcegroups/rg1/providers/Microsoft.Storage/storageAccounts/acct1")
    assert run_check([definition()], [assignment(scope=SUB)], [], inside)["decision"] == "Allow"


def test_deny_precedence_and_exclusions():
    blocked = run_check([definition()], [assignment()], [deny()], request())
    assert blocked["decision"] == "Deny" and blocked["decided_by"] == ["da-1"]
    assert blocked["denied"] == ["da-1"]

    excluded = deny(exclude=(PRINCIPAL,))
    assert run_check([definition()], [assignment()], [excluded], request())["decision"] == "Allow"

    stranger = deny(principals=("user-2",))
    assert run_check([definition()], [assignment()], [stranger], request())["decision"] == "Allow"

    other_action = deny(actions=("Microsoft.Compute/*",))
    assert run_check([definition()], [assignment()], [other_action], request())["decision"] == "Allow"


def test_scope_case_ordering_and_refusals():
    upper = assignment(scope="/Subscriptions/SUB1")
    assert run_check([definition()], [upper], [], request())["decision"] == "Allow"

    zed = definition("role-z", actions=("Microsoft.Storage/*",))
    alpha = definition("role-a", actions=("Microsoft.Storage/*",))
    grants = [assignment("ra-2", role="role-z"), assignment("ra-1", role="role-a")]
    out = run_check([zed, alpha], grants, [], request())
    assert out["decided_by"] == ["role-a", "role-z"]
    assert out["granted"] == ["role-a", "role-z"]

    refused = run_check([definition()], [assignment()], [], {"principal": PRINCIPAL})
    assert refused["stage"] == "scope" and refused["stages"] == list(STAGES[:3])
    assert refused["decision"] == "" and refused["granted"] == []

    parsed = parse_definitions([definition()])
    bound = parse_assignments(parsed, [assignment()], [deny()])
    scoped = check_scope(bound, request())
    expanded = expand_actions(scoped)
    assert expanded["granted"] == [{"role": "role-reader", "assignment": "ra-1"}]
    blocked = apply_denies(expanded)
    assert blocked["denied"] == [{"id": "da-1"}]
    assert decide(blocked)["decision"] == "Deny"