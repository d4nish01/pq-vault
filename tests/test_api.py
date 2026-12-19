import base64

from conftest import CLIENT_ID, CLIENT_SECRET


def auth(client, scope=None):
    payload = {"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}
    if scope:
        payload["scope"] = scope
    response = client.post("/v1/token", json=payload)
    assert response.status_code == 200, response.text
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_health(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_jwks_publishes_both_halves(client):
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    assert {key["kty"] for key in keys} == {"AKP", "OKP"}
    for key in keys:
        assert "priv" not in key and "d" not in key
    akp = next(key for key in keys if key["kty"] == "AKP")
    assert akp["alg"] == "ML-DSA-65"
    assert len(base64.urlsafe_b64decode(akp["pub"] + "==")) == 1952


def test_token_endpoint_issues_a_hybrid_token(client):
    response = client.post(
        "/v1/token", json={"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}
    )
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["alg"] == "Ed25519+ML-DSA-65"
    assert set(body["scope"].split()) == {"admin", "secrets:read", "secrets:write", "secrets:list"}


def test_bad_client_secret_is_rejected(client):
    response = client.post(
        "/v1/token", json={"client_id": CLIENT_ID, "client_secret": "nope"}
    )
    assert response.status_code == 401


def test_scope_escalation_is_refused(client):
    response = client.post(
        "/v1/token",
        json={"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "scope": "admin root"},
    )
    assert response.status_code == 403


def test_unknown_algorithm_is_refused(client):
    response = client.post(
        "/v1/token",
        json={"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "alg": "HS256"},
    )
    assert response.status_code == 400


def test_secret_lifecycle(client):
    headers = auth(client)
    assert client.put(
        "/v1/secrets/db/password", json={"value": "hunter2", "note": "demo"}, headers=headers
    ).json() == {"name": "db/password", "version": 1}
    fetched = client.get("/v1/secrets/db/password", headers=headers).json()
    assert fetched["value"] == "hunter2" and fetched["version"] == 1
    assert client.get("/v1/secrets", headers=headers).json()["secrets"][0]["name"] == "db/password"
    assert client.delete("/v1/secrets/db/password", headers=headers).json() == {
        "deleted": "db/password"
    }
    assert client.get("/v1/secrets/db/password", headers=headers).status_code == 404


def test_requests_without_a_token_are_refused(client):
    assert client.get("/v1/secrets").status_code == 401
    assert client.put("/v1/secrets/x", json={"value": "y"}).status_code == 401


def test_scope_is_enforced_per_route(client):
    headers = auth(client, scope="secrets:read")
    assert client.get("/v1/secrets", headers=headers).status_code == 403
    assert client.put("/v1/secrets/x", json={"value": "y"}, headers=headers).status_code == 403
    assert client.get("/v1/audit", headers=headers).status_code == 403


def test_sealed_secret_can_be_stored_over_the_api(client, tmp_path):
    headers = auth(client)
    public = client.get("/v1/vault/public-key").json()
    assert public["algorithm"] == "X25519+ML-KEM-768"
    client.put("/v1/secrets/db/password", json={"value": "hunter2"}, headers=headers)
    sealed = client.post(
        "/v1/secrets/export",
        json={"name": "db/password", "x25519": public["x25519"], "mlkem": public["mlkem"]},
        headers=headers,
    ).json()["sealed"]
    client.delete("/v1/secrets/db/password", headers=headers)
    assert client.put(
        "/v1/secrets/db/password", json={"sealed": sealed}, headers=headers
    ).json()["version"] == 1
    assert client.get("/v1/secrets/db/password", headers=headers).json()["value"] == "hunter2"


def test_a_tampered_sealed_blob_is_refused(client):
    headers = auth(client)
    public = client.get("/v1/vault/public-key").json()
    client.put("/v1/secrets/a", json={"value": "x"}, headers=headers)
    sealed = client.post(
        "/v1/secrets/export",
        json={"name": "a", "x25519": public["x25519"], "mlkem": public["mlkem"]},
        headers=headers,
    ).json()["sealed"]
    tampered = sealed[:-6] + ("AAAAAA" if not sealed.endswith("AAAAAA") else "BBBBBB")
    assert client.put("/v1/secrets/a", json={"sealed": tampered}, headers=headers).status_code == 400


def test_both_value_and_sealed_is_refused(client):
    headers = auth(client)
    response = client.put(
        "/v1/secrets/a", json={"value": "x", "sealed": "y"}, headers=headers
    )
    assert response.status_code == 400


def test_revocation_invalidates_a_live_token(client):
    headers = auth(client)
    token = headers["Authorization"].split(" ", 1)[1]
    assert client.post("/v1/token/revoke", json={"token": token}, headers=headers).status_code == 200
    assert client.get("/v1/secrets", headers=headers).status_code == 401


def test_rotation_keeps_old_tokens_working(client):
    headers = auth(client)
    rotated = client.post("/v1/admin/rotate", headers=headers).json()
    assert rotated["published_keys"] == 4
    assert client.get("/v1/secrets", headers=headers).status_code == 200
    assert len(client.get("/.well-known/jwks.json").json()["keys"]) == 4


def test_delegation_endpoint(client):
    full = auth(client)
    client.put("/v1/secrets/a", json={"value": "x"}, headers=full)
    headers = auth(client, scope="secrets:read")
    response = client.post(
        "/v1/token/delegate",
        json={"subject": "agent-7", "scope": "secrets:read", "ttl": 60},
        headers=headers,
    )
    body = response.json()
    assert body["scope"] == "secrets:read"
    assert body["act"] == {"sub": CLIENT_ID}
    child = {"Authorization": "Bearer " + body["access_token"]}
    assert client.get("/v1/secrets/a", headers=child).status_code == 200
    assert client.put("/v1/secrets/b", json={"value": "y"}, headers=child).status_code == 403


def test_audit_endpoint_reports_an_intact_chain(client):
    headers = auth(client)
    client.put("/v1/secrets/a", json={"value": "x"}, headers=headers)
    body = client.get("/v1/audit", headers=headers).json()
    assert body["intact"] is True
    assert any(entry["action"] == "secret.put" for entry in body["entries"])


def test_invalid_secret_name_is_a_client_error(client):
    headers = auth(client)
    assert client.put("/v1/secrets/bad name!", json={"value": "x"}, headers=headers).status_code == 400
