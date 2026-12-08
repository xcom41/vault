# tests/test_admin_access.py
def test_admin_access_without_login(client):
    response = client.get("/web/admin", follow_redirects=False)
    assert response.status_code == 303
    assert "/web/login" in response.headers["location"]


def test_admin_access_with_regular_user(client, test_user):
    # Логинимся как обычный юзер (используем код из test_web_login_flow)
    login_page = client.get("/web/login")
    import re
    match = re.search(r'name="csrf_token" value="([^"]+)"', login_page.text)
    csrf_token = match.group(1) if match else ""

    client.post("/web/login", data={
        "email": "test@example.com",
        "password": "password123",
        "csrf_token": csrf_token
    })

    response = client.get("/web/admin")
    # Должен быть 403, так как не админ
    assert response.status_code == 403


def test_admin_access_with_admin(client, test_admin):
    login_page = client.get("/web/login")
    import re
    match = re.search(r'name="csrf_token" value="([^"]+)"', login_page.text)
    csrf_token = match.group(1) if match else ""

    client.post("/web/login", data={
        "email": "admin@example.com",
        "password": "adminpassword",
        "csrf_token": csrf_token
    })

    response = client.get("/web/admin")
    assert response.status_code == 200
    assert "Дашборд" in response.text