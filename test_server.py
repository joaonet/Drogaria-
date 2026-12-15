import base64
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import server


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="drogamarys-python-")
        self.env_keys = (
            "INITIAL_MANAGER_USERNAME",
            "INITIAL_MANAGER_EMAIL",
            "INITIAL_MANAGER_PHONE",
            "INITIAL_MANAGER_PASSWORD",
            "NODE_ENV",
            "APP_BASE_URL",
            "CORS_ALLOWED_ORIGINS",
            "TRUST_CLOUDFLARE_IP_HEADER",
            "TRUST_PROXY_IP_HEADER",
        )
        self.previous_env = {key: os.environ.get(key) for key in self.env_keys}
        os.environ.update({
            "INITIAL_MANAGER_USERNAME": "admin-teste",
            "INITIAL_MANAGER_EMAIL": "admin@example.com",
            "INITIAL_MANAGER_PHONE": "",
            "INITIAL_MANAGER_PASSWORD": "senha-admin-teste-123",
            "NODE_ENV": "development",
            "APP_BASE_URL": "http://localhost:3000",
            "CORS_ALLOWED_ORIGINS": "",
            "TRUST_CLOUDFLARE_IP_HEADER": "false",
            "TRUST_PROXY_IP_HEADER": "false",
        })
        self.db = server.create_database(Path(self.temp_dir.name) / "auth.sqlite")
        server.initialize_manager(self.db)
        self.httpd = server.create_server(self.db, host="127.0.0.1", port=0)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.db.close()
        self.temp_dir.cleanup()
        for key, value in self.previous_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def request(self, path, method="GET", body=None, cookie=None, headers=None):
        request_headers = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if cookie:
            request_headers["Cookie"] = cookie
        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers=request_headers,
            method=method,
        )
        try:
            response = urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        return response.status, response.headers, response.read()

    def post_json(self, path, body, cookie=None, headers=None):
        return self.request(path, "POST", body, cookie, headers)

    def login_admin(self):
        status, headers, body = self.post_json(
            "/api/auth/login",
            {"identity": "admin-teste", "password": "senha-admin-teste-123"},
        )
        self.assertEqual(status, 200)
        return headers["Set-Cookie"].split(";", 1)[0]

    def test_password_hash_and_contact_normalization(self):
        password_hash = server.hash_password("senha-longa-e-segura")
        self.assertRegex(password_hash, r"^scrypt\$")
        self.assertTrue(server.verify_password("senha-longa-e-segura", password_hash))
        self.assertFalse(server.verify_password("senha-incorreta", password_hash))
        self.assertFalse(server.verify_password("senha-longa-e-segura", "invalid"))
        self.assertEqual(server.normalize_contact(" Gestor@Exemplo.com ", "email"), "gestor@exemplo.com")
        self.assertEqual(server.normalize_contact("(61) 99999-0000", "sms"), "61999990000")
        with self.assertRaises(server.ApiError):
            server.parse_report_attachments([{
                "name": "arquivo.png",
                "type": "image/png",
                "size": 1.5,
                "contentBase64": base64.b64encode(b"x").decode("ascii"),
            }])

    def test_admin_creates_manager_and_forces_password_change(self):
        self.assertEqual(self.request("/api/admin/managers")[0], 401)
        admin_cookie = self.login_admin()
        status, _, _ = self.post_json(
            "/api/admin/managers",
            {
                "username": "novo-gestor",
                "channel": "email",
                "contact": " novo@example.com ",
                "temporaryPassword": "Mudar@123",
            },
            admin_cookie,
        )
        self.assertEqual(status, 201)
        status, headers, body = self.post_json(
            "/api/auth/login",
            {"identity": "novo-gestor", "password": "Mudar@123"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["mustChangePassword"])
        manager_cookie = headers.get("Set-Cookie").split(";", 1)[0]
        status, _, _ = self.post_json(
            "/api/auth/change-password",
            {"currentPassword": "Mudar@123", "password": "gestor12"},
            manager_cookie,
        )
        self.assertEqual(status, 200)
        status, _, body = self.request("/api/auth/session", cookie=manager_cookie)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["mustChangePassword"])

        status, _, body = self.request("/api/admin/managers", cookie=admin_cookie)
        self.assertEqual(status, 200)
        managers = json.loads(body)["managers"]
        novo_gestor = next(item for item in managers if item["username"] == "novo-gestor")
        admin_row = next(item for item in managers if item["username"] == "admin-teste")
        self.assertFalse(novo_gestor["mustChangePassword"])

        status, _, _ = self.request(
            f"/api/admin/managers/{novo_gestor['id']}/temporary-password",
            method="PUT",
            body={"temporaryPassword": "TempNova@123"},
            cookie=manager_cookie,
        )
        self.assertEqual(status, 403)

        status, _, _ = self.request(
            f"/api/admin/managers/{admin_row['id']}/temporary-password",
            method="PUT",
            body={"temporaryPassword": "TempNova@123"},
            cookie=admin_cookie,
        )
        self.assertEqual(status, 400)

        status, _, _ = self.request(
            f"/api/admin/managers/{novo_gestor['id']}/temporary-password",
            method="PUT",
            body={"temporaryPassword": "curta"},
            cookie=admin_cookie,
        )
        self.assertEqual(status, 400)

        status, _, _ = self.request(
            f"/api/admin/managers/{novo_gestor['id']}/temporary-password",
            method="PUT",
            body={"temporaryPassword": "TempNova@123"},
            cookie=admin_cookie,
        )
        self.assertEqual(status, 200)

        self.assertEqual(self.request("/api/auth/session", cookie=manager_cookie)[0], 401)
        self.assertEqual(
            self.post_json("/api/auth/login", {"identity": "novo-gestor", "password": "gestor12"})[0],
            401,
        )

        status, headers, body = self.post_json(
            "/api/auth/login",
            {"identity": "novo-gestor", "password": "TempNova@123"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["mustChangePassword"])
        new_manager_cookie = headers.get("Set-Cookie").split(";", 1)[0]
        status, _, _ = self.post_json(
            "/api/auth/change-password",
            {"currentPassword": "TempNova@123", "password": "gestorFinal@123"},
            new_manager_cookie,
        )
        self.assertEqual(status, 200)
        status, _, body = self.request("/api/auth/session", cookie=new_manager_cookie)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["mustChangePassword"])

    def test_manager_can_rename_account_and_change_password_with_current_password(self):
        self.assertEqual(
            self.post_json(
                "/api/auth/profile",
                {"username": "admin-renomeado", "currentPassword": "senha-admin-teste-123"},
            )[0],
            401,
        )
        admin_cookie = self.login_admin()
        self.db.execute(
            """
            INSERT INTO managers (username, email, password_hash, created_at, role)
            VALUES (?, ?, ?, ?, 'manager')
            """,
            ("outro-gestor", "outro@example.com", server.hash_password("senha-outro-gestor-123"), int(server.time.time() * 1000)),
        )

        status, _, _ = self.post_json(
            "/api/auth/profile",
            {
                "username": "admin-renomeado",
                "currentPassword": "senha-incorreta",
                "newPassword": "nova-senha-admin-segura-123",
            },
            admin_cookie,
        )
        self.assertEqual(status, 401)

        status, _, _ = self.post_json(
            "/api/auth/profile",
            {
                "username": "outro-gestor",
                "currentPassword": "senha-admin-teste-123",
            },
            admin_cookie,
        )
        self.assertEqual(status, 409)

        status, _, _ = self.post_json(
            "/api/auth/profile",
            {
                "username": "admin-renomeado",
                "currentPassword": "senha-admin-teste-123",
                "newPassword": "1234567",
            },
            admin_cookie,
        )
        self.assertEqual(status, 400)

        status, _, body = self.post_json(
            "/api/auth/profile",
            {
                "username": "admin-renomeado",
                "currentPassword": "senha-admin-teste-123",
                "newPassword": "nova1234",
            },
            admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["username"], "admin-renomeado")

        status, _, body = self.request("/api/auth/session", cookie=admin_cookie)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["username"], "admin-renomeado")

        status, _, _ = self.post_json(
            "/api/auth/login",
            {"identity": "admin-teste", "password": "senha-admin-teste-123"},
        )
        self.assertEqual(status, 401)
        status, _, _ = self.post_json(
            "/api/auth/login",
            {"identity": "admin-renomeado", "password": "nova1234"},
        )
        self.assertEqual(status, 200)

    def test_reports_attachments_status_privacy_and_cors(self):
        status, _, body = self.post_json(
            "/api/reports",
            {
                "unidade": "Loja 1",
                "categoria": "Sugestão de Melhorias",
                "identificacao": "identificado",
                "relato": "Relato privado de teste.",
                "nome": "Pessoa de Teste",
                "email": "pessoa@example.com",
                "attachments": [{
                    "name": "evidencia.png",
                    "type": "image/png",
                    "size": 3,
                    "contentBase64": base64.b64encode(b"abc").decode("ascii"),
                }],
            },
        )
        self.assertEqual(status, 201)
        protocol = json.loads(body)["protocol"]
        self.assertRegex(protocol, r"^#DM-\d{4}-[A-F0-9]{12}$")
        self.assertEqual(self.request("/api/admin/reports")[0], 401)

        admin_cookie = self.login_admin()
        status, _, body = self.request("/api/admin/reports", cookie=admin_cookie)
        self.assertEqual(status, 200)
        report = json.loads(body)["reports"][0]
        self.assertEqual(report["nome"], "Pessoa de Teste")
        attachment_id = report["anexos"][0]["id"]

        status, _, body = self.request(f"/api/reports/{urllib.parse.quote(protocol)}")
        self.assertEqual(status, 200)
        public_status = json.loads(body)
        self.assertNotIn("relato", public_status)
        self.assertNotIn("nome", public_status)

        status, _, body = self.request(
            f"/api/admin/reports/{urllib.parse.quote(protocol)}/attachments/{attachment_id}",
            cookie=admin_cookie,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b"abc")

        status, _, _ = self.request(
            f"/api/admin/reports/{urllib.parse.quote(protocol)}",
            method="PUT",
            body={"status": "Em Análise", "feedback": "A apuração foi iniciada."},
            cookie=admin_cookie,
        )
        self.assertEqual(status, 200)
        status, _, body = self.request(f"/api/reports/{urllib.parse.quote(protocol)}")
        self.assertEqual(json.loads(body)["status"], "Em Análise")

        os.environ["NODE_ENV"] = "production"
        os.environ["APP_BASE_URL"] = "https://drogaria.netlify.app"
        status, headers, _ = self.request(
            "/api/auth/session",
            method="OPTIONS",
            headers={
                "Origin": "https://drogaria.netlify.app",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        self.assertEqual(status, 204)
        self.assertEqual(headers["Access-Control-Allow-Origin"], "https://drogaria.netlify.app")
        self.assertEqual(headers["Access-Control-Allow-Credentials"], "true")
        status, _, _ = self.request(
            "/api/auth/session",
            headers={"Origin": "https://untrusted.example"},
        )
        self.assertEqual(status, 403)

    def test_password_reset_token_is_consumed_and_invalidates_sessions(self):
        admin_cookie = self.login_admin()
        token = "token-unico-de-teste"
        manager = self.db.execute("SELECT id FROM managers WHERE username = 'admin-teste'").fetchone()
        self.db.execute(
            "INSERT INTO password_resets (token_hash, manager_id, channel, expires_at) VALUES (?, ?, 'email', ?)",
            (server.digest_token(token), manager["id"], int(server.time.time() * 1000) + 60_000),
        )
        status, _, _ = self.post_json(
            "/api/auth/reset",
            {"token": token, "password": "nova1234"},
        )
        self.assertEqual(status, 200)
        status, _, body = self.request("/api/auth/session", cookie=admin_cookie)
        self.assertEqual(status, 401)
        status, _, _ = self.post_json(
            "/api/auth/reset",
            {"token": token, "password": "outra-senha-segura-123"},
        )
        self.assertEqual(status, 400)
        status, _, _ = self.post_json(
            "/api/auth/login",
            {"identity": "admin-teste", "password": "nova1234"},
        )
        self.assertEqual(status, 200)

    def test_bearer_session_works_without_cookies_and_invalidates_on_logout(self):
        status, _, body = self.post_json(
            "/api/auth/login",
            {"identity": "admin-teste", "password": "senha-admin-teste-123"},
        )
        self.assertEqual(status, 200)
        token = json.loads(body)["sessionToken"]
        self.assertTrue(token)

        auth_headers = {"Authorization": f"Bearer {token}"}
        self.assertEqual(self.request("/api/auth/session", headers=auth_headers)[0], 200)
        self.assertEqual(self.request("/api/admin/reports", headers=auth_headers)[0], 200)
        self.assertEqual(self.request("/api/admin/managers", headers=auth_headers)[0], 200)

        os.environ["NODE_ENV"] = "production"
        os.environ["APP_BASE_URL"] = "https://ouvidoriadrogamarys.pages.dev"
        status, headers, _ = self.request(
            "/api/admin/reports",
            method="OPTIONS",
            headers={
                "Origin": "https://ouvidoriadrogamarys.pages.dev",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        self.assertEqual(status, 204)
        self.assertIn("Authorization", headers["Access-Control-Allow-Headers"])

        status, _, _ = self.post_json("/api/auth/logout", {}, headers=auth_headers)
        self.assertEqual(status, 200)
        self.assertEqual(self.request("/api/admin/reports", headers=auth_headers)[0], 401)

    def test_static_assets_and_local_development_origins(self):
        for path, expected_marker in (
            ("/", b"DrogaM\xc3\xa1rys"),
            ("/painel-gestao.html", b"Painel de Gest\xc3\xa3o"),
            ("/assets/img/favicon.svg", b"<svg"),
            ("/assets/js/api-config.js", b"window.API_BASE_URL"),
        ):
            status, _, body = self.request(path)
            self.assertEqual(status, 200)
            self.assertIn(expected_marker, body)

        status, _, ico_body = self.request("/favicon.ico")
        self.assertEqual(status, 200)
        self.assertTrue(ico_body.startswith(b"\x00\x00\x01\x00"))

        status, headers, _ = self.request(
            "/api/auth/session",
            headers={"Origin": f"http://127.0.0.1:{server.PORT}"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(headers["Access-Control-Allow-Origin"], f"http://127.0.0.1:{server.PORT}")

        os.environ["TRUST_PROXY_IP_HEADER"] = "true"
        for _ in range(5):
            status, _, _ = self.post_json(
                "/api/reports",
                {
                    "unidade": "Loja 1",
                    "categoria": "Outros Assuntos",
                    "identificacao": "anonimo",
                    "relato": "Teste de limite por IP.",
                },
                headers={"X-Forwarded-For": "198.51.100.10, 127.0.0.1"},
            )
            self.assertEqual(status, 201)
        status, _, _ = self.post_json(
            "/api/reports",
            {
                "unidade": "Loja 1",
                "categoria": "Outros Assuntos",
                "identificacao": "anonimo",
                "relato": "Sexto envio do mesmo IP.",
            },
            headers={"X-Forwarded-For": "198.51.100.10"},
        )
        self.assertEqual(status, 429)
        status, _, _ = self.post_json(
            "/api/reports",
            {
                "unidade": "Loja 1",
                "categoria": "Outros Assuntos",
                "identificacao": "anonimo",
                "relato": "Outro IP deve passar.",
            },
            headers={"X-Forwarded-For": "198.51.100.11"},
        )
        self.assertEqual(status, 201)


if __name__ == "__main__":
    unittest.main()
