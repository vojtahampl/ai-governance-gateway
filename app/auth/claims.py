"""Claim extraction tolerant to IdP shape differences (POZ-03).

Entra ID, Keycloak and Okta disagree on where roles and scopes live:

* roles — Entra: top-level ``roles`` (list); Keycloak: ``realm_access.roles``
  (nested list); Okta: commonly ``groups`` (list).
* scopes — Entra: ``scp`` (space-delimited string); generic OIDC/Keycloak:
  ``scope`` (space-delimited string); some IdPs emit lists.

The gateway therefore reads BOTH through a configurable claim path where
dots walk nested objects, and normalizes the value to a list of strings.
A missing claim is an empty list — never an error here; the CALLER decides
what an empty result means (deny, fall back, 403).
"""

from __future__ import annotations

from typing import Any


def claim_values(claims: dict[str, Any], path: str) -> list[str]:
    """Resolve a dot-path claim and normalize its value to a string list.

    Strings are split on whitespace and commas (covers ``scp``/``scope``
    space-delimited conventions and comma-joined role strings). Lists keep
    their elements, stringified. Anything else (missing key, non-container
    value mid-path) yields ``[]``.
    """
    node: Any = claims
    for part in path.split("."):
        if not isinstance(node, dict):
            return []
        node = node.get(part)
    if node is None:
        return []
    if isinstance(node, str):
        return [item for chunk in node.split() for item in chunk.split(",") if item]
    if isinstance(node, list):
        return [str(item) for item in node]
    return []
