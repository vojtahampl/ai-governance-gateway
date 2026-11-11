"""Claim extraction across IdP shapes (POZ-03): Entra, Keycloak, Okta.

The gateway must not silently lose roles/scopes when the IdP is not Entra —
that was finding SEC-02 (claim names hardcoded to the Entra shape).
"""

from app.auth.claims import claim_values

ENTRA = {"roles": ["gateway_admin", "viewer"], "scp": "posture.read openid"}
KEYCLOAK = {
    "realm_access": {"roles": ["gateway_admin"]},
    "scope": "openid posture.read",
}
OKTA = {"groups": ["gateway_admin"]}


def test_entra_roles_default_path():
    assert claim_values(ENTRA, "roles") == ["gateway_admin", "viewer"]


def test_entra_scp_space_delimited_string():
    assert claim_values(ENTRA, "scp") == ["posture.read", "openid"]


def test_keycloak_nested_realm_access_roles():
    assert claim_values(KEYCLOAK, "realm_access.roles") == ["gateway_admin"]


def test_keycloak_scope_claim():
    assert "posture.read" in claim_values(KEYCLOAK, "scope")


def test_okta_groups():
    assert claim_values(OKTA, "groups") == ["gateway_admin"]


def test_missing_claim_is_empty_never_error():
    assert claim_values(ENTRA, "realm_access.roles") == []
    assert claim_values({}, "roles") == []


def test_path_through_non_dict_is_empty():
    assert claim_values({"realm_access": "oops"}, "realm_access.roles") == []


def test_comma_joined_string_roles():
    assert claim_values({"roles": "admin,viewer"}, "roles") == ["admin", "viewer"]


def test_non_string_list_items_are_stringified():
    assert claim_values({"roles": [1, "x"]}, "roles") == ["1", "x"]
