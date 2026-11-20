def _register_and_login(client, email: str) -> None:
    credentials = {"email": email, "password": "a-safe-long-passphrase"}
    assert client.post("/api/v1/auth/register", json=credentials).status_code == 201
    assert client.post("/api/v1/auth/login", json=credentials).status_code == 200


def test_project_create_list_update_and_archive(client):
    _register_and_login(client, "project-owner@example.com")

    created = client.post(
        "/api/v1/projects",
        json={"name": "  inventory  ", "repository_url": "https://github.com/acme/service"},
    )
    assert created.status_code == 201
    project = created.json()
    project_id = project["id"]
    assert project["name"] == "inventory"
    assert "owner_id" not in project

    listed = client.get("/api/v1/projects")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [project_id]

    updated = client.patch(
        f"/api/v1/projects/{project_id}",
        json={"name": "renamed inventory", "repository_url": None},
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "renamed inventory"
    assert updated.json()["repository_url"] is None

    archived = client.delete(f"/api/v1/projects/{project_id}")
    assert archived.status_code == 204
    assert client.get("/api/v1/projects").json() == []
    assert client.get(f"/api/v1/projects/{project_id}").status_code == 404


def test_project_endpoints_require_authentication(client):
    assert client.get("/api/v1/projects").status_code == 401
    assert client.post("/api/v1/projects", json={"name": "private"}).status_code == 401


def test_project_owner_cannot_access_another_users_project(client):
    _register_and_login(client, "first-owner@example.com")
    project = client.post("/api/v1/projects", json={"name": "first owner's project"}).json()
    project_id = project["id"]

    assert client.post("/api/v1/auth/logout").status_code == 204
    _register_and_login(client, "second-owner@example.com")

    assert client.get(f"/api/v1/projects/{project_id}").status_code == 404
    assert client.patch(f"/api/v1/projects/{project_id}", json={"name": "stolen"}).status_code == 404
    assert client.delete(f"/api/v1/projects/{project_id}").status_code == 404
    assert client.get("/api/v1/projects").json() == []


def test_project_rejects_invalid_repository_urls(client):
    _register_and_login(client, "url-owner@example.com")
    for url in (
        "http://github.com/acme/repo",
        "https://user:password@github.com/acme/repo",
        "https://github.com/acme/repo?token=secret",
    ):
        response = client.post(
            "/api/v1/projects",
            json={"name": "bad url", "repository_url": url},
        )
        assert response.status_code == 422
