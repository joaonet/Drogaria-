import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import math
import mimetypes
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def load_dotenv():
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return
    for line in env_file.read_text(encoding="utf-8-sig").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


load_dotenv()

DATA_DIR = ROOT / "data"
DATABASE_PATH = Path(os.environ.get("DATABASE_PATH", DATA_DIR / "auth.sqlite"))
PORT = int(os.environ.get("PORT", "3000"))
SESSION_COOKIE = "dm_management_session"
SESSION_TTL_MS = 12 * 60 * 60 * 1000
RESET_TTL_MS = 15 * 60 * 1000
RATE_WINDOW_MS = 15 * 60 * 1000
PASSWORD_MIN_LENGTH = 8
TEMPORARY_PASSWORD_MIN_LENGTH = 8
MAX_REPORT_BODY_BYTES = 16 * 1024 * 1024
MAX_ATTACHMENT_COUNT = 5
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
MAX_ATTACHMENTS_TOTAL_BYTES = 10 * 1024 * 1024
REPORT_STATUSES = [
    "Novo",
    "Em Análise",
    "Aguardando Retorno",
    "Respondido",
    "Concluído",
    "Arquivado",
]
ALLOWED_ATTACHMENT_TYPES = {
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
    "application/pdf",
    "text/plain",
    "text/csv",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "audio/mpeg",
    "audio/mp3",
    "audio/wav",
    "audio/x-wav",
    "audio/ogg",
    "audio/webm",
    "audio/mp4",
}


class ApiError(Exception):
    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


def normalize_email(value):
    return str(value or "").strip().lower()


def normalize_phone(value):
    return re.sub(r"\D", "", str(value or ""))


def normalize_contact(value, channel):
    return normalize_email(value) if channel == "email" else normalize_phone(value)


def is_valid_password(password):
    return isinstance(password, str) and PASSWORD_MIN_LENGTH <= len(password) <= 256


def is_valid_temporary_password(password):
    return isinstance(password, str) and TEMPORARY_PASSWORD_MIN_LENGTH <= len(password) <= 256


def hash_password(password):
    salt = secrets.token_bytes(16).hex()
    derived_key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt.encode("ascii"),
        n=16384,
        r=8,
        p=1,
        dklen=64,
        maxmem=64 * 1024 * 1024,
    )
    return f"scrypt${salt}${derived_key.hex()}"


_DUMMY_PASSWORD_HASH = hash_password("constant-time-login-check")


def verify_password(password, stored_hash):
    if not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt" or not parts[1] or not re.fullmatch(r"[a-fA-F0-9]{128}", parts[2]):
        return False
    try:
        expected = bytes.fromhex(parts[2])
        actual = hashlib.scrypt(
            str(password).encode("utf-8"),
            salt=parts[1].encode("ascii"),
            n=16384,
            r=8,
            p=1,
            dklen=len(expected),
            maxmem=64 * 1024 * 1024,
        )
    except (UnicodeEncodeError, ValueError):
        return False
    return hmac.compare_digest(expected, actual)


def digest_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_database(database_path=DATABASE_PATH):
    database_path = Path(database_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(database_path), timeout=10, isolation_level=None, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA journal_mode = WAL")
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS managers (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            email TEXT COLLATE NOCASE UNIQUE,
            phone TEXT UNIQUE,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            role TEXT NOT NULL DEFAULT 'manager' CHECK (role IN ('admin', 'manager')),
            must_change_password INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            manager_id INTEGER NOT NULL REFERENCES managers(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS password_resets (
            token_hash TEXT PRIMARY KEY,
            manager_id INTEGER NOT NULL REFERENCES managers(id) ON DELETE CASCADE,
            channel TEXT NOT NULL CHECK (channel IN ('email', 'sms')),
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rate_limits (
            bucket_key TEXT PRIMARY KEY,
            action TEXT NOT NULL,
            count INTEGER NOT NULL,
            reset_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS reports (
            protocol TEXT PRIMARY KEY,
            unidade TEXT NOT NULL,
            categoria TEXT NOT NULL,
            identificacao TEXT NOT NULL CHECK (identificacao IN ('anonimo', 'identificado')),
            status TEXT NOT NULL DEFAULT 'Novo',
            relato TEXT NOT NULL,
            nome TEXT,
            email TEXT,
            telefone TEXT,
            cargo TEXT,
            feedback TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS report_attachments (
            id INTEGER PRIMARY KEY,
            report_protocol TEXT NOT NULL REFERENCES reports(protocol) ON DELETE CASCADE,
            name TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            size INTEGER NOT NULL,
            data BLOB NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
        CREATE INDEX IF NOT EXISTS resets_expiry ON password_resets(expires_at);
        CREATE INDEX IF NOT EXISTS reports_created ON reports(created_at DESC);
        CREATE INDEX IF NOT EXISTS report_attachments_protocol ON report_attachments(report_protocol);
        """
    )
    columns = {row["name"] for row in db.execute("PRAGMA table_info(managers)")}
    if "role" not in columns:
        db.execute("ALTER TABLE managers ADD COLUMN role TEXT NOT NULL DEFAULT 'manager' CHECK (role IN ('admin', 'manager'))")
    if "must_change_password" not in columns:
        db.execute("ALTER TABLE managers ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")
    return db


def initialize_manager(db):
    count = db.execute("SELECT COUNT(*) AS count FROM managers").fetchone()["count"]
    if count:
        admin = db.execute("SELECT id FROM managers WHERE role = 'admin' LIMIT 1").fetchone()
        if not admin:
            db.execute("UPDATE managers SET role = 'admin' WHERE id = (SELECT id FROM managers ORDER BY id LIMIT 1)")
            print("A conta de gestão existente foi promovida a administradora.", file=sys.stderr)
        return

    username = os.environ.get("INITIAL_MANAGER_USERNAME", "").strip()
    email = normalize_email(os.environ.get("INITIAL_MANAGER_EMAIL"))
    phone = normalize_phone(os.environ.get("INITIAL_MANAGER_PHONE"))
    password = os.environ.get("INITIAL_MANAGER_PASSWORD", "")
    if not username or not password or (not email and not phone):
        raise RuntimeError(
            "Nenhum gestor cadastrado. Configure INITIAL_MANAGER_USERNAME, "
            "INITIAL_MANAGER_PASSWORD e INITIAL_MANAGER_EMAIL e/ou INITIAL_MANAGER_PHONE no arquivo .env."
        )
    if not is_valid_password(password):
        raise RuntimeError(f"A senha inicial precisa ter pelo menos {PASSWORD_MIN_LENGTH} caracteres.")
    if email and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise RuntimeError("INITIAL_MANAGER_EMAIL não contém um e-mail válido.")
    if phone and not 12 <= len(phone) <= 15:
        raise RuntimeError("INITIAL_MANAGER_PHONE deve conter código do país, DDD e número (12 a 15 dígitos).")

    db.execute(
        "INSERT INTO managers (username, email, phone, password_hash, created_at, role) VALUES (?, ?, ?, ?, ?, 'admin')",
        (username, email or None, phone or None, hash_password(password), int(time.time() * 1000)),
    )
    print("Conta inicial de gestão criada.", file=sys.stderr)


def parse_cookies(header=""):
    cookies = {}
    for part in header.split(";"):
        if "=" in part:
            name, value = part.split("=", 1)
            if name.strip():
                cookies[name.strip()] = value.strip()
    return cookies


def request_ip(handler):
    peer_ip = handler.client_address[0] if handler.client_address else "unknown"
    if os.environ.get("TRUST_CLOUDFLARE_IP_HEADER") == "true":
        cloudflare_ip = handler.headers.get("CF-Connecting-IP", "").strip()
        try:
            return str(ipaddress.ip_address(cloudflare_ip))
        except ValueError:
            pass
    if os.environ.get("TRUST_PROXY_IP_HEADER") == "true" and peer_ip in ("127.0.0.1", "::1"):
        forwarded_for = handler.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(forwarded_for))
        except ValueError:
            pass
    return peer_ip


def is_rate_limited(db, ip, action, max_requests, now=None):
    now = int(time.time() * 1000) if now is None else now
    db.execute("DELETE FROM rate_limits WHERE reset_at <= ?", (now,))
    bucket_key = digest_token(f"{action}:{ip}")
    previous = db.execute("SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?", (bucket_key,)).fetchone()
    if not previous or previous["reset_at"] <= now:
        db.execute(
            """
            INSERT INTO rate_limits (bucket_key, action, count, reset_at) VALUES (?, ?, 1, ?)
            ON CONFLICT(bucket_key) DO UPDATE SET action = excluded.action, count = 1, reset_at = excluded.reset_at
            """,
            (bucket_key, action, now + RATE_WINDOW_MS),
        )
        return False
    if previous["count"] >= max_requests:
        return True
    db.execute("UPDATE rate_limits SET count = count + 1 WHERE bucket_key = ?", (bucket_key,))
    return False


def app_origin():
    configured = os.environ.get("APP_BASE_URL", "")
    if configured:
        parsed = urllib.parse.urlsplit(configured)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
        raise RuntimeError("APP_BASE_URL precisa ser um endereço absoluto.")
    if os.environ.get("NODE_ENV") == "production":
        raise RuntimeError("APP_BASE_URL HTTPS precisa ser configurado em produção.")
    return f"http://localhost:{PORT}"


def allowed_origins():
    values = [value.strip().rstrip("/") for value in os.environ.get("CORS_ALLOWED_ORIGINS", "").split(",") if value.strip()]
    configured_origin = app_origin()
    if configured_origin not in values:
        values.append(configured_origin)
    if os.environ.get("NODE_ENV") != "production":
        for local_origin in (f"http://localhost:{PORT}", f"http://127.0.0.1:{PORT}"):
            if local_origin not in values:
                values.append(local_origin)
    return set(values)


def secure_cookies():
    return os.environ.get("NODE_ENV") == "production"


def cookie_header(max_age):
    same_site = "None" if secure_cookies() else "Strict"
    secure = "; Secure" if secure_cookies() else ""
    return f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite={same_site}; Max-Age={max_age}{secure}"


def valid_email(value):
    return bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value))


def reset_transport(channel):
    if channel == "email":
        settings = {name: os.environ.get(name) for name in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM")}
        if not all(settings.values()):
            return None

        def send_email(recipient, link):
            message = EmailMessage()
            message["From"] = settings["SMTP_FROM"]
            message["To"] = recipient
            message["Subject"] = "Recuperação de senha - Painel de Gestão"
            message.set_content(
                "Use este link para redefinir sua senha. Ele expira em 15 minutos:\n\n"
                f"{link}\n\nSe você não solicitou esta alteração, ignore esta mensagem."
            )
            message.add_alternative(
                f'<p>Use o link abaixo para redefinir sua senha. Ele expira em 15 minutos.</p>'
                f'<p><a href="{link}">Redefinir senha</a></p>'
                f'<p>Se você não solicitou esta alteração, ignore esta mensagem.</p>',
                subtype="html",
            )
            port = int(os.environ.get("SMTP_PORT", "587"))
            client_type = smtplib.SMTP_SSL if port == 465 else smtplib.SMTP
            with client_type(settings["SMTP_HOST"], port, timeout=10) as client:
                if port != 465:
                    client.starttls(context=ssl.create_default_context())
                client.login(settings["SMTP_USER"], settings["SMTP_PASSWORD"])
                client.send_message(message)

        return type("EmailTransport", (), {"send": staticmethod(send_email)})()

    account_sid = os.environ.get("TWILIO_ACCOUNT_SID")
    auth_token = os.environ.get("TWILIO_AUTH_TOKEN")
    from_number = os.environ.get("TWILIO_FROM")
    messaging_service = os.environ.get("TWILIO_MESSAGING_SERVICE_SID")
    if not account_sid or not auth_token or not (from_number or messaging_service):
        return None

    def send_sms(recipient, link):
        phone = recipient if recipient.startswith("+") else f"+{recipient}"
        form = {"To": phone, "Body": f"Redefina sua senha do Painel de Gestão (link válido por 15 minutos): {link}"}
        form["MessagingServiceSid" if messaging_service else "From"] = messaging_service or from_number
        url = f"https://api.twilio.com/2010-04-01/Accounts/{urllib.parse.quote(account_sid, safe='')}/Messages.json"
        request = urllib.request.Request(
            url,
            data=urllib.parse.urlencode(form).encode("ascii"),
            headers={
                "Authorization": "Basic " + base64.b64encode(f"{account_sid}:{auth_token}".encode()).decode("ascii"),
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if not 200 <= response.status < 300:
                    raise RuntimeError(f"Provedor SMS retornou HTTP {response.status}.")
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"Provedor SMS retornou HTTP {error.code}.") from error

    return type("SmsTransport", (), {"send": staticmethod(send_sms)})()


def session_token_from_request(handler):
    auth_header = handler.headers.get("Authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    return parse_cookies(handler.headers.get("Cookie", "")).get(SESSION_COOKIE)


def manager_for_session(db, handler):
    cookie = session_token_from_request(handler)
    if not cookie:
        return None
    token_hash = digest_token(cookie)
    session = db.execute(
        """
        SELECT managers.id, managers.username, managers.email, managers.phone, managers.role,
            managers.must_change_password, managers.password_hash, sessions.expires_at
        FROM sessions JOIN managers ON managers.id = sessions.manager_id
        WHERE sessions.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()
    if not session:
        return None
    if session["expires_at"] <= int(time.time() * 1000):
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        return None
    return session


def date_pt_br(timestamp_ms):
    return datetime.fromtimestamp(timestamp_ms / 1000).strftime("%d/%m/%Y")


def report_attachments(db, protocol):
    return [
        {"id": row["id"], "name": row["name"], "type": row["type"], "size": row["size"]}
        for row in db.execute(
            "SELECT id, name, mime_type AS type, size FROM report_attachments WHERE report_protocol = ? ORDER BY id",
            (protocol,),
        )
    ]


def report_response(db, report):
    return {
        "protocol": report["protocol"],
        "unidade": report["unidade"],
        "categoria": report["categoria"],
        "identificacao": report["identificacao"],
        "status": report["status"],
        "date": date_pt_br(report["created_at"]),
        "relato": report["relato"],
        "nome": report["nome"],
        "email": report["email"],
        "telefone": report["telefone"],
        "cargo": report["cargo"],
        "feedback": report["feedback"],
        "updatedAt": datetime.fromtimestamp(report["updated_at"] / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "anexos": report_attachments(db, report["protocol"]),
    }


def parse_report_attachments(value):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_ATTACHMENT_COUNT:
        raise ApiError(f"Anexe no máximo {MAX_ATTACHMENT_COUNT} arquivos.", 400)
    total_size = 0
    attachments = []
    for attachment in value:
        attachment = attachment if isinstance(attachment, dict) else {}
        name = str(attachment.get("name") or "").replace("\\", "/").split("/")[-1]
        name = re.sub(r"[\x00-\x1f\x7f]", "_", name).strip()[:255]
        mime_type = str(attachment.get("type") or "").lower()
        try:
            raw_size = attachment.get("size")
            numeric_size = float(raw_size) if not isinstance(raw_size, bool) else float("nan")
            if not math.isfinite(numeric_size) or not numeric_size.is_integer():
                raise ValueError
            size = int(numeric_size)
        except (TypeError, ValueError, OverflowError):
            size = -1
        encoded = str(attachment.get("contentBase64") or "")
        if not name or mime_type not in ALLOWED_ATTACHMENT_TYPES:
            raise ApiError("Um dos anexos tem nome ou tipo de arquivo inválido.", 400)
        if size <= 0 or size > MAX_ATTACHMENT_BYTES:
            raise ApiError("Cada anexo deve ter no máximo 10 MB.", 400)
        try:
            data = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            raise ApiError("Um dos anexos está inválido.", 400) from None
        if not encoded or len(data) != size or base64.b64encode(data).decode("ascii") != encoded:
            raise ApiError("Um dos anexos está inválido.", 400)
        total_size += len(data)
        if total_size > MAX_ATTACHMENTS_TOTAL_BYTES:
            raise ApiError("O tamanho total dos anexos não pode ultrapassar 10 MB.", 400)
        attachments.append({"name": name, "type": mime_type, "size": size, "data": data})
    return attachments


def public_report_status(report):
    return {
        "protocol": report["protocol"],
        "unidade": report["unidade"],
        "status": report["status"],
        "date": date_pt_br(report["created_at"]),
        "feedback": report["feedback"],
    }


class DrogariaRequestHandler(BaseHTTPRequestHandler):
    server_version = "DrogariaPython/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def do_PUT(self):
        self.dispatch()

    def do_OPTIONS(self):
        self.dispatch()

    def dispatch(self):
        try:
            path = urllib.parse.urlsplit(self.path).path
            if path.startswith("/api/"):
                with self.server.db_lock:
                    self.handle_api(path)
            elif self.command in ("GET", "HEAD"):
                self.serve_static(path)
            else:
                self.send_json(404, {"error": "Arquivo não encontrado."})
        except ApiError as error:
            self.send_json(error.status, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as error:
            print(f"Falha ao processar solicitação: {error}", file=sys.stderr)
            self.send_json(500, {"error": "Ocorreu um erro interno. Tente novamente mais tarde."})

    def send_json(self, status, body, headers=None):
        payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        response_headers = {
            "Cache-Control": "no-store",
            "Content-Type": "application/json; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
        }
        response_headers.update(getattr(self, "cors_headers", {}))
        if headers:
            response_headers.update(headers)
        self.send_response(status)
        for key, value in response_headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def send_bytes(self, status, content, content_type, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def verify_origin(self):
        origin = self.headers.get("Origin")
        self.cors_headers = {}
        if not origin:
            return
        if origin not in allowed_origins():
            raise ApiError("Origem não autorizada.", 403)
        self.cors_headers = {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
            "Vary": "Origin",
        }

    def handle_api(self, path):
        self.verify_origin()
        if self.command == "OPTIONS":
            self.send_response(204)
            for key, value in self.cors_headers.items():
                self.send_header(key, value)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Max-Age", "600")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        db = self.server.db
        route = f"{self.command} {path}"
        ip = request_ip(self)

        if route == "GET /api/auth/session":
            manager = manager_for_session(db, self)
            if not manager:
                return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
            return self.send_json(200, {
                "username": manager["username"],
                "role": manager["role"],
                "mustChangePassword": bool(manager["must_change_password"]),
            })

        if route == "GET /api/admin/managers":
            manager = manager_for_session(db, self)
            if not manager:
                return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
            if manager["role"] != "admin":
                return self.send_json(403, {"error": "Apenas administradores podem gerenciar contas."})
            managers = [
                {
                    "id": row["id"],
                    "username": row["username"],
                    "email": row["email"],
                    "phone": row["phone"],
                    "role": row["role"],
                    "mustChangePassword": bool(row["must_change_password"]),
                    "createdAt": row["createdAt"],
                }
                for row in db.execute(
                    """
                    SELECT id, username, email, phone, role, must_change_password, created_at AS createdAt
                    FROM managers ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, username COLLATE NOCASE
                    """
                )
            ]
            return self.send_json(200, {"managers": managers})

        if route == "GET /api/admin/reports":
            manager = manager_for_session(db, self)
            if not manager:
                return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
            if manager["must_change_password"]:
                return self.send_json(403, {"error": "Altere sua senha antes de continuar."})
            reports = [
                report_response(db, row)
                for row in db.execute("SELECT * FROM reports ORDER BY created_at DESC")
            ]
            return self.send_json(200, {"reports": reports})

        public_status_match = re.fullmatch(r"/api/reports/([^/]+)", path) if self.command == "GET" else None
        if public_status_match:
            if is_rate_limited(db, ip, "report-status", 30):
                return self.send_json(429, {"error": "Muitas consultas. Aguarde 15 minutos."})
            protocol = urllib.parse.unquote(public_status_match.group(1)).upper()
            if not re.fullmatch(r"#DM-\d{4}-[A-F0-9]{12}", protocol):
                return self.send_json(400, {"error": "Número de protocolo inválido."})
            report = db.execute(
                "SELECT protocol, unidade, status, feedback, created_at FROM reports WHERE protocol = ?",
                (protocol,),
            ).fetchone()
            if not report:
                return self.send_json(404, {"error": "Protocolo não localizado."})
            return self.send_json(200, public_report_status(report))

        attachment_match = re.fullmatch(r"/api/admin/reports/([^/]+)/attachments/(\d+)", path) if self.command == "GET" else None
        if attachment_match:
            manager = manager_for_session(db, self)
            if not manager:
                return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
            if manager["must_change_password"]:
                return self.send_json(403, {"error": "Altere sua senha antes de continuar."})
            protocol = urllib.parse.unquote(attachment_match.group(1)).upper()
            attachment = db.execute(
                "SELECT name, mime_type, data FROM report_attachments WHERE report_protocol = ? AND id = ?",
                (protocol, int(attachment_match.group(2))),
            ).fetchone()
            if not attachment:
                return self.send_json(404, {"error": "Anexo não encontrado."})
            fallback_name = re.sub(r"[^a-zA-Z0-9._-]", "_", attachment["name"])[:255] or "anexo"
            encoded_name = urllib.parse.quote(attachment["name"], safe="")
            return self.send_bytes(
                200,
                attachment["data"],
                attachment["mime_type"],
                {
                    "Cache-Control": "no-store",
                    "Content-Disposition": f"attachment; filename=\"{fallback_name}\"; filename*=UTF-8''{encoded_name}",
                    **self.cors_headers,
                },
            )

        report_update_match = re.fullmatch(r"/api/admin/reports/([^/]+)", path) if self.command == "PUT" else None
        manager_password_reset_match = (
            re.fullmatch(r"/api/admin/managers/(\d+)/temporary-password", path) if self.command == "PUT" else None
        )
        is_report_submission = route == "POST /api/reports"
        if is_report_submission and is_rate_limited(db, ip, "report-submit", 5):
            return self.send_json(429, {"error": "Muitos relatos enviados. Aguarde 15 minutos e tente novamente."})
        if self.command not in ("POST", "PUT") or not (
            path.startswith("/api/auth/")
            or path == "/api/admin/managers"
            or is_report_submission
            or report_update_match
            or manager_password_reset_match
        ):
            return self.send_json(404, {"error": "Rota não encontrada."})

        body = self.read_json(MAX_REPORT_BODY_BYTES if is_report_submission else 16 * 1024)
        if is_report_submission:
            return self.submit_report(db, body)
        if report_update_match:
            return self.update_report(db, body, report_update_match)
        if manager_password_reset_match:
            return self.reset_manager_temporary_password(db, body, ip, int(manager_password_reset_match.group(1)))
        if route == "POST /api/auth/login":
            return self.login(db, body, ip)
        if route == "POST /api/admin/managers":
            return self.create_manager(db, body, ip)
        if route == "POST /api/auth/profile":
            return self.update_own_account(db, body, ip)
        if route == "POST /api/auth/change-password":
            return self.change_password(db, body, ip)
        if route == "POST /api/auth/logout":
            token = session_token_from_request(self)
            if token:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (digest_token(token),))
            return self.send_json(200, {"message": "Sessão encerrada."}, {"Set-Cookie": cookie_header(0)})
        if route == "POST /api/auth/recovery":
            return self.recovery(db, body, ip)
        if route == "POST /api/auth/reset":
            return self.reset_password(db, body, ip)
        return self.send_json(404, {"error": "Rota não encontrada."})

    def read_json(self, max_bytes):
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            raise ApiError("O conteúdo da solicitação precisa ser JSON.", 415)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ApiError("O tamanho da solicitação é inválido.", 400) from None
        if length < 0:
            raise ApiError("O tamanho da solicitação é inválido.", 400)
        if length > max_bytes:
            raise ApiError("A solicitação excede o tamanho permitido.", 413)
        raw_body = self.rfile.read(length)
        if len(raw_body) != length:
            raise ApiError("O conteúdo da solicitação está incompleto.", 400)
        try:
            body = json.loads(raw_body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError("O conteúdo JSON é inválido.", 400) from None
        if not isinstance(body, dict):
            raise ApiError("O conteúdo JSON é inválido.", 400)
        return body

    def submit_report(self, db, body):
        unidade = str(body.get("unidade") or "").strip()
        categoria = str(body.get("categoria") or "").strip()
        identification = body.get("identificacao")
        relato = str(body.get("relato") or "").strip()
        if not unidade or len(unidade) > 200 or not categoria or len(categoria) > 100:
            return self.send_json(400, {"error": "Informe uma unidade e um assunto válidos."})
        if identification not in ("anonimo", "identificado"):
            return self.send_json(400, {"error": "Escolha se deseja se identificar no relato."})
        if not relato or len(relato) > 2000:
            return self.send_json(400, {"error": "O relato é obrigatório e deve ter até 2.000 caracteres."})

        nome = str(body.get("nome") or "").strip() if identification == "identificado" else ""
        email = normalize_email(body.get("email")) if identification == "identificado" else ""
        telefone = str(body.get("telefone") or "").strip() if identification == "identificado" else ""
        cargo = str(body.get("cargo") or "").strip() if identification == "identificado" else ""
        if len(nome) > 150 or len(email) > 254 or len(telefone) > 40 or len(cargo) > 120:
            return self.send_json(400, {"error": "Os dados de identificação excedem o tamanho permitido."})
        if email and not valid_email(email):
            return self.send_json(400, {"error": "Informe um endereço de e-mail válido."})

        attachments = parse_report_attachments(body.get("attachments"))
        now = int(time.time() * 1000)
        protocol = f"#DM-{datetime.now().year}-{secrets.token_hex(6).upper()}"
        try:
            db.execute("BEGIN")
            db.execute(
                """
                INSERT INTO reports (
                    protocol, unidade, categoria, identificacao, status, relato, nome, email,
                    telefone, cargo, feedback, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'Novo', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    protocol, unidade, categoria, identification, relato, nome or None, email or None,
                    telefone or None, cargo or None,
                    "Relato recebido recentemente. Em fila de triagem pela ouvidoria.", now, now,
                ),
            )
            for attachment in attachments:
                db.execute(
                    "INSERT INTO report_attachments (report_protocol, name, mime_type, size, data) VALUES (?, ?, ?, ?, ?)",
                    (protocol, attachment["name"], attachment["type"], attachment["size"], attachment["data"]),
                )
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return self.send_json(201, {"protocol": protocol, "message": "Relato enviado com sucesso."})

    def update_report(self, db, body, match):
        manager = manager_for_session(db, self)
        if not manager:
            return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
        if manager["must_change_password"]:
            return self.send_json(403, {"error": "Altere sua senha antes de continuar."})
        protocol = urllib.parse.unquote(match.group(1)).upper()
        status = str(body.get("status") or "")
        feedback = str(body.get("feedback") or "").strip()
        if status not in REPORT_STATUSES or len(feedback) > 2000:
            return self.send_json(400, {"error": "Informe um status válido e uma atualização de até 2.000 caracteres."})
        updated = db.execute(
            "UPDATE reports SET status = ?, feedback = ?, updated_at = ? WHERE protocol = ?",
            (status, feedback or f"Status atualizado para: {status}.", int(time.time() * 1000), protocol),
        )
        if not updated.rowcount:
            return self.send_json(404, {"error": "Relato não encontrado."})
        return self.send_json(200, {"message": "Atualização salva."})

    def login(self, db, body, ip):
        if is_rate_limited(db, ip, "login", 10):
            return self.send_json(429, {"error": "Muitas tentativas. Aguarde 15 minutos."})
        identity = str(body.get("identity") or "").strip()
        password = str(body.get("password") or "")
        if not identity or not password:
            return self.send_json(400, {"error": "Informe usuário e senha."})
        manager = db.execute(
            """
            SELECT id, username, password_hash, role, must_change_password FROM managers
            WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE OR phone = ? LIMIT 1
            """,
            (identity, normalize_email(identity), normalize_phone(identity)),
        ).fetchone()
        matches = verify_password(password, manager["password_hash"] if manager else _DUMMY_PASSWORD_HASH)
        if not manager or not matches:
            return self.send_json(401, {"error": "Usuário ou senha inválidos."})
        token = secrets.token_hex(32)
        now = int(time.time() * 1000)
        expires_at = now + SESSION_TTL_MS
        db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        db.execute(
            "INSERT INTO sessions (token_hash, manager_id, expires_at) VALUES (?, ?, ?)",
            (digest_token(token), manager["id"], expires_at),
        )
        same_site = "None" if secure_cookies() else "Strict"
        secure = "; Secure" if secure_cookies() else ""
        return self.send_json(
            200,
            {
                "username": manager["username"],
                "role": manager["role"],
                "mustChangePassword": bool(manager["must_change_password"]),
                "sessionToken": token,
            },
            {
                "Set-Cookie": f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite={same_site}; Max-Age={SESSION_TTL_MS // 1000}{secure}"
            },
        )

    def create_manager(self, db, body, ip):
        admin = manager_for_session(db, self)
        if not admin:
            return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
        if admin["role"] != "admin":
            return self.send_json(403, {"error": "Apenas administradores podem criar contas."})
        if is_rate_limited(db, ip, "create-manager", 10):
            return self.send_json(429, {"error": "Muitas contas criadas. Aguarde 15 minutos."})
        username = str(body.get("username") or "").strip()
        channel = body.get("channel") if body.get("channel") in ("email", "sms") else ""
        contact = normalize_contact(body.get("contact"), channel)
        temporary_password = str(body.get("temporaryPassword") or "")
        if not username or len(username) > 64 or re.search(r"[\x00-\x1f\x7f]", username):
            return self.send_json(400, {"error": "Informe um nome de usuário válido (até 64 caracteres)."})
        if not channel or not contact or len(contact) > 254:
            return self.send_json(400, {"error": "Informe um e-mail ou celular válido para o cadastro."})
        if not is_valid_temporary_password(temporary_password):
            return self.send_json(400, {"error": f"A senha temporária precisa ter pelo menos {TEMPORARY_PASSWORD_MIN_LENGTH} caracteres."})
        if channel == "email" and not valid_email(contact):
            return self.send_json(400, {"error": "Informe um endereço de e-mail válido."})
        if channel == "sms" and not 12 <= len(contact) <= 15:
            return self.send_json(400, {"error": "Informe o celular com código do país, DDD e número."})
        email = contact if channel == "email" else None
        phone = contact if channel == "sms" else None
        duplicate = db.execute(
            "SELECT id FROM managers WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE OR phone = ? LIMIT 1",
            (username, email, phone),
        ).fetchone()
        if duplicate:
            return self.send_json(409, {"error": "Esse usuário ou contato já está cadastrado."})
        try:
            db.execute(
                """
                INSERT INTO managers (username, email, phone, password_hash, created_at, role, must_change_password)
                VALUES (?, ?, ?, ?, ?, 'manager', 1)
                """,
                (username, email, phone, hash_password(temporary_password), int(time.time() * 1000)),
            )
        except sqlite3.IntegrityError as error:
            if "UNIQUE constraint failed: managers." in str(error):
                return self.send_json(409, {"error": "Esse usuário ou contato já está cadastrado."})
            raise
        return self.send_json(
            201,
            {"message": "Conta criada. Entregue a senha temporária ao gestor; ele deverá criar uma nova senha no primeiro acesso."},
        )

    def reset_manager_temporary_password(self, db, body, ip, manager_id):
        admin = manager_for_session(db, self)
        if not admin:
            return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
        if admin["must_change_password"]:
            return self.send_json(403, {"error": "Altere sua senha temporária antes de continuar."})
        if admin["role"] != "admin":
            return self.send_json(403, {"error": "Apenas administradores podem redefinir senhas."})
        if is_rate_limited(db, ip, "reset-manager-password", 20):
            return self.send_json(429, {"error": "Muitas tentativas. Aguarde 15 minutos."})
        if manager_id == admin["id"]:
            return self.send_json(400, {"error": "Use a seção Minha conta para alterar sua própria senha."})

        temporary_password = str(body.get("temporaryPassword") or "")
        if not is_valid_temporary_password(temporary_password):
            return self.send_json(400, {"error": f"A senha temporária precisa ter pelo menos {TEMPORARY_PASSWORD_MIN_LENGTH} caracteres."})

        target = db.execute("SELECT id, username FROM managers WHERE id = ?", (manager_id,)).fetchone()
        if not target:
            return self.send_json(404, {"error": "Gestor não encontrado."})

        new_hash = hash_password(temporary_password)
        db.execute("BEGIN")
        try:
            db.execute(
                "UPDATE managers SET password_hash = ?, must_change_password = 1 WHERE id = ?",
                (new_hash, manager_id),
            )
            db.execute("DELETE FROM password_resets WHERE manager_id = ?", (manager_id,))
            db.execute("DELETE FROM sessions WHERE manager_id = ?", (manager_id,))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return self.send_json(
            200,
            {"message": f"Senha temporária definida para {target['username']}. Ele deverá criar uma nova senha no próximo login."},
        )

    def update_own_account(self, db, body, ip):
        if is_rate_limited(db, ip, "update-account", 10):
            return self.send_json(429, {"error": "Muitas tentativas. Aguarde 15 minutos."})
        manager = manager_for_session(db, self)
        if not manager:
            return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
        if manager["must_change_password"]:
            return self.send_json(403, {"error": "Altere sua senha temporária antes de continuar."})

        username = str(body.get("username") or "").strip()
        current_password = str(body.get("currentPassword") or "")
        new_password = str(body.get("newPassword") or "")
        if not username or len(username) > 64 or re.search(r"[\x00-\x1f\x7f]", username):
            return self.send_json(400, {"error": "Informe um nome de usuário válido (até 64 caracteres)."})
        if not current_password:
            return self.send_json(400, {"error": "Informe sua senha atual para confirmar as alterações."})
        if not verify_password(current_password, manager["password_hash"]):
            return self.send_json(401, {"error": "Senha atual incorreta."})
        if new_password and not is_valid_password(new_password):
            return self.send_json(400, {"error": f"A nova senha precisa ter pelo menos {PASSWORD_MIN_LENGTH} caracteres."})
        if username == manager["username"] and not new_password:
            return self.send_json(400, {"error": "Informe um novo usuário ou senha para atualizar a conta."})

        duplicate = db.execute(
            "SELECT id FROM managers WHERE username = ? COLLATE NOCASE AND id != ?",
            (username, manager["id"]),
        ).fetchone()
        if duplicate:
            return self.send_json(409, {"error": "Esse nome de usuário já está cadastrado."})

        token = session_token_from_request(self)
        token_hash = digest_token(token) if token else ""
        password_hash = hash_password(new_password) if new_password else manager["password_hash"]
        db.execute("BEGIN")
        try:
            updated = db.execute(
                """
                UPDATE managers SET username = ?, password_hash = ?
                WHERE id = ? AND password_hash = ?
                """,
                (username, password_hash, manager["id"], manager["password_hash"]),
            )
            if not updated.rowcount:
                db.execute("ROLLBACK")
                return self.send_json(409, {"error": "A conta foi alterada em outra sessão. Entre novamente."})
            if new_password:
                db.execute("DELETE FROM password_resets WHERE manager_id = ?", (manager["id"],))
                db.execute("DELETE FROM sessions WHERE manager_id = ? AND token_hash != ?", (manager["id"], token_hash))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return self.send_json(200, {"username": username, "message": "Dados da conta atualizados."})

    def change_password(self, db, body, ip):
        if is_rate_limited(db, ip, "change-password", 10):
            return self.send_json(429, {"error": "Muitas tentativas. Aguarde 15 minutos."})
        manager = manager_for_session(db, self)
        if not manager:
            return self.send_json(401, {"error": "Sessão encerrada. Entre novamente."})
        if not manager["must_change_password"]:
            return self.send_json(409, {"error": "Não há troca obrigatória de senha pendente."})
        current_password = str(body.get("currentPassword") or "")
        password = str(body.get("password") or "")
        if not verify_password(current_password, manager["password_hash"]):
            return self.send_json(401, {"error": "Senha temporária incorreta."})
        if not is_valid_password(password):
            return self.send_json(400, {"error": f"A nova senha precisa ter pelo menos {PASSWORD_MIN_LENGTH} caracteres."})
        new_hash = hash_password(password)
        token = session_token_from_request(self)
        token_hash = digest_token(token) if token else ""
        db.execute("BEGIN")
        try:
            updated = db.execute(
                """
                UPDATE managers SET password_hash = ?, must_change_password = 0
                WHERE id = ? AND must_change_password = 1 AND password_hash = ?
                """,
                (new_hash, manager["id"], manager["password_hash"]),
            )
            if not updated.rowcount:
                db.execute("ROLLBACK")
                return self.send_json(409, {"error": "A senha temporária já foi alterada. Entre novamente."})
            db.execute("DELETE FROM password_resets WHERE manager_id = ?", (manager["id"],))
            db.execute("DELETE FROM sessions WHERE manager_id = ? AND token_hash != ?", (manager["id"], token_hash))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return self.send_json(200, {"message": "Senha atualizada."})

    def recovery(self, db, body, ip):
        if is_rate_limited(db, ip, "recovery", 5):
            return self.send_json(429, {"error": "Muitas solicitações. Aguarde 15 minutos."})
        channel = body.get("channel") if body.get("channel") in ("email", "sms") else ""
        contact = normalize_contact(body.get("contact"), channel)
        if not channel or not contact or len(contact) > 254:
            return self.send_json(400, {"error": "Informe um contato cadastrado e escolha e-mail ou celular."})
        if channel == "email" and not valid_email(contact):
            return self.send_json(400, {"error": "Informe um endereço de e-mail válido."})
        if channel == "sms" and not 12 <= len(contact) <= 15:
            return self.send_json(400, {"error": "Informe o celular com código do país, DDD e número."})
        transport = self.server.transport_factory(channel)
        if not transport:
            label = "e-mail" if channel == "email" else "SMS"
            return self.send_json(503, {"error": f"O envio por {label} ainda não está configurado no servidor."})
        if not os.environ.get("APP_BASE_URL") and os.environ.get("NODE_ENV") == "production":
            return self.send_json(503, {"error": "O endereço seguro do painel não está configurado no servidor."})
        column = "email" if channel == "email" else "phone"
        manager = db.execute(f"SELECT id, {column} AS contact FROM managers WHERE {column} = ?", (contact,)).fetchone()
        if manager:
            token = secrets.token_urlsafe(32)
            now = int(time.time() * 1000)
            db.execute("DELETE FROM password_resets WHERE manager_id = ? OR expires_at <= ?", (manager["id"], now))
            db.execute(
                "INSERT INTO password_resets (token_hash, manager_id, channel, expires_at) VALUES (?, ?, ?, ?)",
                (digest_token(token), manager["id"], channel, now + RESET_TTL_MS),
            )
            link = urllib.parse.urljoin(os.environ.get("APP_BASE_URL", f"http://localhost:{PORT}").rstrip("/") + "/", "painel-gestao.html")
            link += "?" + urllib.parse.urlencode({"token": token})
            try:
                transport.send(manager["contact"], link)
            except Exception as error:
                db.execute("DELETE FROM password_resets WHERE token_hash = ?", (digest_token(token),))
                print(f"Falha no envio de recuperação ({channel}): {error}", file=sys.stderr)
                return self.send_json(
                    502,
                    {"error": "Não foi possível enviar a recuperação. Verifique a configuração do serviço e tente novamente."},
                )
        return self.send_json(200, {"message": "Se os dados corresponderem a um gestor cadastrado, enviaremos as instruções de recuperação."})

    def reset_password(self, db, body, ip):
        if is_rate_limited(db, ip, "reset", 10):
            return self.send_json(429, {"error": "Muitas tentativas. Aguarde 15 minutos."})
        token = str(body.get("token") or "")
        password = str(body.get("password") or "")
        if not token or len(token) > 256:
            return self.send_json(400, {"error": "Link de recuperação inválido ou expirado."})
        if not is_valid_password(password):
            return self.send_json(400, {"error": f"A senha precisa ter pelo menos {PASSWORD_MIN_LENGTH} caracteres."})
        token_hash = digest_token(token)
        reset = db.execute("SELECT manager_id, expires_at FROM password_resets WHERE token_hash = ?", (token_hash,)).fetchone()
        if not reset or reset["expires_at"] <= int(time.time() * 1000):
            db.execute("DELETE FROM password_resets WHERE token_hash = ?", (token_hash,))
            return self.send_json(400, {"error": "Link de recuperação inválido ou expirado. Solicite uma nova recuperação."})
        db.execute("BEGIN")
        try:
            db.execute("UPDATE managers SET password_hash = ? WHERE id = ?", (hash_password(password), reset["manager_id"]))
            db.execute("DELETE FROM password_resets WHERE manager_id = ?", (reset["manager_id"],))
            db.execute("DELETE FROM sessions WHERE manager_id = ?", (reset["manager_id"],))
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise
        return self.send_json(200, {"message": "Senha alterada. Entre com sua nova senha."})

    def serve_static(self, path):
        if path in ("/", "/drogaria.html"):
            file_path = ROOT / "drogaria.html"
        elif path == "/painel-gestao.html":
            file_path = ROOT / "painel-gestao.html"
        elif path == "/favicon.ico":
            file_path = ROOT / "favicon.ico"
        elif path.startswith("/assets/"):
            file_path = (ROOT / path.lstrip("/")).resolve()
            assets_root = (ROOT / "assets").resolve()
            if assets_root not in file_path.parents:
                return self.send_json(404, {"error": "Arquivo não encontrado."})
        else:
            return self.send_json(404, {"error": "Arquivo não encontrado."})
        try:
            content = file_path.read_bytes()
        except FileNotFoundError:
            return self.send_json(404, {"error": "Não foi possível carregar a página."})
        except OSError:
            return self.send_json(500, {"error": "Não foi possível carregar a página."})
        mime_type = mimetypes.guess_type(str(file_path))[0] or "application/octet-stream"
        if mime_type.startswith(("text/", "application/javascript")):
            mime_type += "; charset=utf-8"
        self.send_bytes(
            200,
            content,
            mime_type,
            {
                "Cache-Control": "no-store" if path == "/painel-gestao.html" else "public, max-age=300",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
            },
        )


class DrogariaHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(db=None, transport_factory=None, host="127.0.0.1", port=PORT):
    if db is None:
        db = create_database()
        initialize_manager(db)
    db.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time() * 1000),))
    db.execute("DELETE FROM password_resets WHERE expires_at <= ?", (int(time.time() * 1000),))
    server = DrogariaHTTPServer((host, port), DrogariaRequestHandler)
    server.db = db
    server.db_lock = threading.RLock()
    server.transport_factory = transport_factory or reset_transport
    return server


def start_server():
    if os.environ.get("NODE_ENV") == "production":
        base_url = os.environ.get("APP_BASE_URL", "")
        if not base_url.startswith("https://"):
            raise RuntimeError("Em produção, defina APP_BASE_URL com o endereço HTTPS público do site.")
    server = create_server()
    print(f"API Python disponível em http://localhost:{PORT}/painel-gestao.html", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor encerrado.", file=sys.stderr)
    finally:
        server.server_close()
        server.db.close()


if __name__ == "__main__":
    load_dotenv()
    try:
        start_server()
    except (RuntimeError, sqlite3.Error) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
