"""Minimal Content-Security-Policy parser and weakness analysis.

Covers the directives that decide whether a policy stops script injection and
framing. It is not a full CSP evaluator (see README, Limitations).
"""

from __future__ import annotations

from typing import Dict, List, Optional, Set

Policy = Dict[str, List[str]]

_BROAD_SOURCES = {"*", "http:", "https:", "data:", "blob:", "filesystem:"}


def parse_policy(value: str) -> Policy:
    policy: Policy = {}
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in policy:  # the first occurrence of a directive wins
            policy[name] = [token.lower() if token.startswith("'") else token for token in tokens[1:]]
    return policy


def _effective(policy: Policy, directive: str) -> Optional[List[str]]:
    if directive in policy:
        return policy[directive]
    return policy.get("default-src")


def _has_nonce_or_hash(sources: List[str]) -> bool:
    return any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources
    )


def weaknesses(policy: Policy) -> Set[str]:
    """Return the ids of the weaknesses present in one policy."""
    found: Set[str] = set()

    script = _effective(policy, "script-src")
    if script is None:
        found.add("CSP-NO-SCRIPT-RESTRICTION")
    else:
        strict_dynamic = "'strict-dynamic'" in script
        trusted = _has_nonce_or_hash(script)
        # Browsers ignore 'unsafe-inline' when a nonce or hash is present.
        if "'unsafe-inline'" in script and not trusted:
            found.add("CSP-UNSAFE-INLINE")
        if "'unsafe-eval'" in script:
            found.add("CSP-UNSAFE-EVAL")
        # With 'strict-dynamic' (and a nonce/hash) host and scheme sources are ignored.
        if not (strict_dynamic and trusted):
            if any(s.lower() in _BROAD_SOURCES for s in script):
                found.add("CSP-BROAD-SCRIPT-SOURCE")

    obj = _effective(policy, "object-src")
    if obj is None or [s for s in obj if s != "'none'"]:
        found.add("CSP-OBJECT-SRC")

    if "base-uri" not in policy:  # base-uri does not fall back to default-src
        found.add("CSP-NO-BASE-URI")
    if "frame-ancestors" not in policy:  # neither does frame-ancestors
        found.add("CSP-NO-FRAME-ANCESTORS")
    if "form-action" not in policy:
        found.add("CSP-NO-FORM-ACTION")
    return found


def effective_weaknesses(policies: List[Policy]) -> Set[str]:
    """Weaknesses that survive every enforced policy.

    A browser enforces all policies at once, so a gap only matters if no
    policy closes it.
    """
    if not policies:
        return set()
    result = weaknesses(policies[0])
    for policy in policies[1:]:
        result &= weaknesses(policy)
    return result
