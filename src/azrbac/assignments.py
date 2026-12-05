"""Azure RBAC: role definitions, assignments, scope containment and deny assignments."""

from __future__ import annotations

import re

ERROR = "invalid azure rbac request"
STAGES = ("definitions", "assignments", "scope", "actions", "deny", "verdict")
MAX_DEFINITIONS = 6
MAX_ASSIGNMENTS = 6
MAX_DENIES = 4
MAX_PATTERNS = 6
MAX_SCOPE = 200


def _text(value, limit=128):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _items(raw, limit, minimum=1):
    if not isinstance(raw, (list, tuple)) or not minimum <= len(raw) <= limit:
        raise ValueError(ERROR)
    return sorted(_text(item, MAX_SCOPE) for item in raw)


def _like(pattern, value, fold=False):
    out = []
    for char in pattern:
        if char == "*":
            out.append(".*")
        else:
            out.append(re.escape(char))
    flags = re.IGNORECASE if fold else 0
    return re.fullmatch("".join(out), value, flags) is not None


def _action_match(pattern, action):
    # Action names are case-insensitive and '*' may occur anywhere and match
    # any run of characters, including '/' (the regex '.' class covers '/').
    return _like(pattern, action, fold=True)


def _normalize_scope(text):
    scope = _text(text, MAX_SCOPE)
    if not scope.startswith("/"):
        raise ValueError(ERROR)
    if len(scope) > 1:
        scope = scope.rstrip("/")
    return scope


def _covers(scope, target):
    # Case-insensitive hierarchical containment after dropping trailing
    # slashes: equal scopes, or the request sits one or more segments below
    # the assignment scope (the next character must be '/'). A shared prefix
    # with a different following segment does not cover.
    left = scope.lower().rstrip("/")
    right = target.lower()
    if left == "":  # root scope "/" covers every absolute scope
        return right.startswith("/")
    return right == left or right.startswith(left + "/")


def _principal_hit(patterns, principal):
    for pattern in patterns:
        # A bare '*' (and wildcard patterns generally) match any subject;
        # otherwise the subject is compared exactly, case-sensitively.
        if pattern == "*" or _like(pattern, principal, fold=False):
            return True
    return False


def _role_permits(role, request):
    action = request["action"]
    if request["is_data_action"]:
        includes = role["data_actions"]
        excludes = role["not_data_actions"]
    else:
        includes = role["actions"]
        excludes = role["not_actions"]
    # The formal and data tables are judged independently; a hit in the
    # matching exclusion table voids the role's grant for this request.
    if not any(_action_match(pattern, action) for pattern in includes):
        return False
    if any(_action_match(pattern, action) for pattern in excludes):
        return False
    return True


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "stages": list(STAGES),
        "max_definitions": MAX_DEFINITIONS,
        "max_assignments": MAX_ASSIGNMENTS,
        "max_denies": MAX_DENIES,
        "max_patterns": MAX_PATTERNS,
        "max_scope": MAX_SCOPE,
    }


def parse_definitions(definitions):
    """Validate role definitions and index them by identifier."""
    if not isinstance(definitions, (list, tuple)) or not 1 <= len(definitions) <= MAX_DEFINITIONS:
        raise ValueError(ERROR)
    table = {}
    for item in definitions:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        allowed = {"id", "name", "actions", "not_actions", "data_actions", "not_data_actions"}
        if set(item) != allowed:
            raise ValueError(ERROR)
        ident = _text(item["id"], 32)
        if not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", ident):
            raise ValueError(ERROR)
        if ident in table:
            raise ValueError(ERROR)
        _text(item["name"], 64)
        table[ident] = {
            "id": ident,
            "name": item["name"],
            "actions": _items(item["actions"], MAX_PATTERNS),
            "not_actions": _items(item["not_actions"], MAX_PATTERNS, 0),
            "data_actions": _items(item["data_actions"], MAX_PATTERNS, 0),
            "not_data_actions": _items(item["not_data_actions"], MAX_PATTERNS, 0),
        }
    return {
        "state": "definitions",
        "stage": "definitions",
        "stages": list(STAGES[:1]),
        "definitions": table,
    }


def parse_assignments(state, assignments, denies):
    """Validate assignments and deny assignments against the role table."""
    if state.get("state") != "definitions":
        return state
    if not isinstance(assignments, (list, tuple)) or not 1 <= len(assignments) <= MAX_ASSIGNMENTS:
        raise ValueError(ERROR)
    if not isinstance(denies, (list, tuple)) or len(denies) > MAX_DENIES:
        raise ValueError(ERROR)
    parsed = []
    seen = set()
    for item in assignments:
        if not isinstance(item, dict) or set(item) != {"id", "principal", "role", "scope"}:
            raise ValueError(ERROR)
        ident = _text(item["id"], 16)
        if not re.fullmatch(r"ra-[0-9]{1,6}", ident):
            raise ValueError(ERROR)
        if ident in seen:
            raise ValueError(ERROR)
        seen.add(ident)
        role = _text(item["role"], 32)
        if role not in state["definitions"]:
            raise ValueError(ERROR)
        parsed.append(
            {
                "id": ident,
                "principal": _text(item["principal"], 64),
                "role": role,
                "scope": _normalize_scope(item["scope"]),
            }
        )
    blocked = []
    for item in denies:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        allowed = {"id", "principals", "exclude_principals", "actions", "scope"}
        if set(item) != allowed:
            raise ValueError(ERROR)
        ident = _text(item["id"], 16)
        if not re.fullmatch(r"da-[0-9]{1,6}", ident):
            raise ValueError(ERROR)
        blocked.append(
            {
                "id": ident,
                "principals": _items(item["principals"], 4),
                "exclude_principals": _items(item["exclude_principals"], 4, 0),
                "actions": _items(item["actions"], 4),
                "scope": _normalize_scope(item["scope"]),
            }
        )
    out = dict(state)
    out["assignments"] = parsed
    out["denies"] = blocked
    out["state"] = "assignments"
    out["stage"] = "assignments"
    out["stages"] = list(STAGES[:2])
    return out


def check_scope(state, request):
    """Keep assignments and denies whose scope and principal cover the request."""
    if state.get("state") != "assignments":
        return state
    if not isinstance(request, dict) or set(request) != {"principal", "action", "scope", "is_data_action"}:
        raise ValueError(ERROR)
    principal = _text(request["principal"], 64)
    action = _text(request["action"], MAX_SCOPE)
    if not action.startswith("Microsoft."):
        raise ValueError(ERROR)
    scope = _normalize_scope(request["scope"])
    if not isinstance(request["is_data_action"], bool):
        raise ValueError(ERROR)
    normalized = {
        "principal": principal,
        "action": action,
        "scope": scope,
        "is_data_action": request["is_data_action"],
    }
    candidates = [
        item
        for item in state["assignments"]
        if _covers(item["scope"], scope) and _principal_hit([item["principal"]], principal)
    ]
    denies = [item for item in state["denies"] if _covers(item["scope"], scope)]
    out = dict(state)
    out["request"] = normalized
    out["candidates"] = candidates
    out["scoped_denies"] = denies
    out["state"] = "scope"
    out["stage"] = "scope"
    out["stages"] = list(STAGES[:3])
    return out


def expand_actions(state):
    """Expand the granted roles for the requested action kind."""
    if state.get("state") != "scope":
        return state
    request = state["request"]
    granted = []
    for item in state["candidates"]:
        role = state["definitions"][item["role"]]
        if _role_permits(role, request):
            granted.append({"role": item["role"], "assignment": item["id"]})
    out = dict(state)
    out["granted"] = granted
    out["state"] = "actions"
    out["stage"] = "actions"
    out["stages"] = list(STAGES[:4])
    return out


def apply_denies(state):
    """Keep the deny assignments that match the principal and the action."""
    if state.get("state") != "actions":
        return state
    request = state["request"]
    denied = []
    for item in state["scoped_denies"]:
        # An explicit exclusion of the requesting principal neutralizes the
        # whole deny assignment, regardless of its action/scope match.
        if _principal_hit(item["exclude_principals"], request["principal"]):
            continue
        if not _principal_hit(item["principals"], request["principal"]):
            continue
        if any(_action_match(pattern, request["action"]) for pattern in item["actions"]):
            denied.append({"id": item["id"]})
    out = dict(state)
    out["denied"] = denied
    out["state"] = "deny"
    out["stage"] = "deny"
    out["stages"] = list(STAGES[:5])
    return out


def decide(state):
    """Settle the verdict: deny assignments precede every role grant."""
    if state.get("state") != "deny":
        return state
    grants = sorted({item["role"] for item in state["granted"]})
    blocks = sorted({item["id"] for item in state["denied"]})
    out = dict(state)
    if blocks:
        # Deny wins over any number of role grants, independent of order.
        out["decision"], out["reason"], out["decided_by"] = "Deny", "denied", blocks
    elif grants:
        out["decision"], out["reason"], out["decided_by"] = "Allow", "allowed", grants
    else:
        # Neither grant nor deny: implicit refusal.
        out["decision"], out["reason"], out["decided_by"] = "Deny", "implicit_deny", []
    out["state"] = "decided"
    out["stage"] = "verdict"
    out["stages"] = list(STAGES)
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "decision": "",
        "decided_by": [],
        "granted": [],
        "denied": [],
        "principal": "",
        "action": "",
    }


def run_check(definitions, assignments, denies, request):
    """Walk definitions, assignments, scope, actions, deny and verdict."""
    try:
        parsed = parse_definitions(definitions)
    except ValueError:
        return _reject("definitions", "definitions_malformed")
    try:
        bound = parse_assignments(parsed, assignments, denies)
    except ValueError:
        return _reject("assignments", "assignments_malformed")
    try:
        scoped = check_scope(bound, request)
    except ValueError:
        return _reject("scope", "request_malformed")
    try:
        expanded = expand_actions(scoped)
    except ValueError:
        return _reject("actions", "actions_refused")
    try:
        blocked = apply_denies(expanded)
    except ValueError:
        return _reject("deny", "deny_refused")
    try:
        decided = decide(blocked)
    except ValueError:
        return _reject("verdict", "decision_refused")
    return {
        "state": "checked",
        "stage": "verdict",
        "reason": decided["reason"],
        "stages": list(STAGES),
        "decision": decided["decision"],
        "decided_by": list(decided["decided_by"]),
        "granted": sorted({item["role"] for item in decided["granted"]}),
        "denied": sorted({item["id"] for item in decided["denied"]}),
        "principal": decided["request"]["principal"],
        "action": decided["request"]["action"],
    }