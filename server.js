
+'use strict';

require('dotenv').config();

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { promisify } = require('node:util');
const { DatabaseSync } = require('node:sqlite');
const nodemailer = require('nodemailer');

const scrypt = promisify(crypto.scrypt);
const DUMMY_PASSWORD_HASH = `scrypt$dummy-salt$${crypto.scryptSync('constant-time-login-check', 'dummy-salt', 64).toString('hex')}`;
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const DATABASE_PATH = process.env.DATABASE_PATH || path.join(DATA_DIR, 'auth.sqlite');
const PORT = Number(process.env.PORT || 3000);
const SESSION_COOKIE = 'dm_management_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const RESET_TTL_MS = 15 * 60 * 1000;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const PASSWORD_MIN_LENGTH = 12;

const MIME_TYPES = {
    '.css': 'text/css; charset=utf-8',
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.webp': 'image/webp',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.ico': 'image/x-icon'
};

function normalizeEmail(value) {
    return String(value || '').trim().toLowerCase();
}

function normalizePhone(value) {
    return String(value || '').replace(/\D/g, '');
}

function normalizeContact(value, channel) {
    return channel === 'email' ? normalizeEmail(value) : normalizePhone(value);
}

function isValidPassword(password) {
    return typeof password === 'string' && password.length >= PASSWORD_MIN_LENGTH && password.length <= 256;
}

async function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derivedKey = await scrypt(password, salt, 64);
    return `scrypt$${salt}$${derivedKey.toString('hex')}`;
}

async function verifyPassword(password, storedHash) {
    if (typeof storedHash !== 'string') return false;
    const [algorithm, salt, keyHex] = storedHash.split('$');
    if (algorithm !== 'scrypt' || !salt || !/^[a-f0-9]{128}$/i.test(keyHex || '')) return false;

    const expected = Buffer.from(keyHex, 'hex');
    const actual = await scrypt(password, salt, expected.length);
    return crypto.timingSafeEqual(expected, actual);
}

function digestToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

function createDatabase(databasePath = DATABASE_PATH) {
    fs.mkdirSync(path.dirname(databasePath), { recursive: true });
    const db = new DatabaseSync(databasePath);
    db.exec(`
        PRAGMA foreign_keys = ON;
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS managers (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            email TEXT COLLATE NOCASE UNIQUE,
            phone TEXT UNIQUE,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            role TEXT NOT NULL DEFAULT 'manager' CHECK (role IN ('admin', 'manager'))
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
        CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
        CREATE INDEX IF NOT EXISTS resets_expiry ON password_resets(expires_at);
    `);

    const managerColumns = db.prepare('PRAGMA table_info(managers)').all();
    if (!managerColumns.some(column => column.name === 'role')) {
        db.exec("ALTER TABLE managers ADD COLUMN role TEXT NOT NULL DEFAULT 'manager' CHECK (role IN ('admin', 'manager'))");
    }
    return db;
}

async function initializeManager(db) {
    const count = db.prepare('SELECT COUNT(*) AS count FROM managers').get().count;
    if (count > 0) {
        const admin = db.prepare("SELECT id FROM managers WHERE role = 'admin' LIMIT 1").get();
        if (!admin) {
            db.prepare("UPDATE managers SET role = 'admin' WHERE id = (SELECT id FROM managers ORDER BY id LIMIT 1)").run();
            console.warn('A conta de gestão existente foi promovida a administradora.');
        }
        return;
    }

    const username = String(process.env.INITIAL_MANAGER_USERNAME || '').trim();
    const email = normalizeEmail(process.env.INITIAL_MANAGER_EMAIL);
    const phone = normalizePhone(process.env.INITIAL_MANAGER_PHONE);
    const password = process.env.INITIAL_MANAGER_PASSWORD || '';

    if (!username || !password || (!email && !phone)) {
        throw new Error(
            'Nenhum gestor cadastrado. Configure INITIAL_MANAGER_USERNAME, ' +
            'INITIAL_MANAGER_PASSWORD e INITIAL_MANAGER_EMAIL e/ou INITIAL_MANAGER_PHONE no arquivo .env.'
        );
    }
    if (!isValidPassword(password)) {
        throw new Error(`A senha inicial precisa ter pelo menos ${PASSWORD_MIN_LENGTH} caracteres.`);
    }
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        throw new Error('INITIAL_MANAGER_EMAIL não contém um e-mail válido.');
    }
    if (phone && (phone.length < 12 || phone.length > 15)) {
        throw new Error('INITIAL_MANAGER_PHONE deve conter código do país, DDD e número (12 a 15 dígitos).');
    }

    const passwordHash = await hashPassword(password);
    db.prepare(`
        INSERT INTO managers (username, email, phone, password_hash, created_at, role)
        VALUES (?, ?, ?, ?, ?, 'admin')
    `).run(username, email || null, phone || null, passwordHash, Date.now());
    console.info('Conta inicial de gestão criada.');
}

function parseCookies(header = '') {
    return Object.fromEntries(header.split(';').map(part => {
        const separator = part.indexOf('=');
        if (separator < 0) return ['', ''];
        return [part.slice(0, separator).trim(), part.slice(separator + 1).trim()];
    }).filter(([name]) => name));
}

function requestIp(req) {
    return req.socket.remoteAddress || 'unknown';
}

function isRateLimited(db, ip, action, maxRequests, now = Date.now()) {
    db.prepare('DELETE FROM rate_limits WHERE reset_at <= ?').run(now);
    const bucketKey = digestToken(`${action}:${ip}`);
    const previous = db.prepare('SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?').get(bucketKey);

    if (!previous || previous.reset_at <= now) {
        db.prepare(`
            INSERT INTO rate_limits (bucket_key, action, count, reset_at)
            VALUES (?, ?, 1, ?)
            ON CONFLICT(bucket_key) DO UPDATE SET action = excluded.action, count = 1, reset_at = excluded.reset_at
        `).run(bucketKey, action, now + RATE_WINDOW_MS);
        return false;
    }
    if (previous.count >= maxRequests) return true;

    db.prepare('UPDATE rate_limits SET count = count + 1 WHERE bucket_key = ?').run(bucketKey);
    return false;
}

function sendJson(res, status, body, headers = {}) {
    res.writeHead(status, {
        'Cache-Control': 'no-store',
        'Content-Type': 'application/json; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        ...headers
    });
    res.end(JSON.stringify(body));
}

function readJson(req) {
    return new Promise((resolve, reject) => {
        if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
            reject(Object.assign(new Error('O conteúdo da solicitação precisa ser JSON.'), { status: 415 }));
            return;
        }

        let body = '';
        req.on('data', chunk => {
            body += chunk;
            if (Buffer.byteLength(body) > 16 * 1024) {
                reject(Object.assign(new Error('A solicitação excede o tamanho permitido.'), { status: 413 }));
                req.destroy();
            }
        });
        req.on('end', () => {
            try {
                resolve(JSON.parse(body || '{}'));
            } catch {
                reject(Object.assign(new Error('O conteúdo JSON é inválido.'), { status: 400 }));
            }
        });
        req.on('error', reject);
    });
}

function appOrigin() {
    const configured = process.env.APP_BASE_URL;
    if (configured) return new URL(configured).origin;
    if (process.env.NODE_ENV === 'production') {
        throw new Error('APP_BASE_URL HTTPS precisa ser configurado em produção.');
    }
    return `http://localhost:${PORT}`;
}

function verifyRequestOrigin(req) {
    const origin = req.headers.origin;
    if (origin && origin !== appOrigin()) {
        throw Object.assign(new Error('Origem não autorizada.'), { status: 403 });
    }
}

function cookieOptions(maxAge) {
    const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
    return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`;
}

function resetTransport(channel) {
    if (channel === 'email') {
        const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM } = process.env;
        if (!SMTP_HOST || !SMTP_USER || !SMTP_PASSWORD || !SMTP_FROM) return null;
        return {
            send: async (recipient, link) => {
                const transporter = nodemailer.createTransport({
                    host: SMTP_HOST,
                    port: Number(SMTP_PORT || 587),
                    secure: Number(SMTP_PORT || 587) === 465,
                    connectionTimeout: 10_000,
                    greetingTimeout: 10_000,
                    socketTimeout: 10_000,
                    auth: { user: SMTP_USER, pass: SMTP_PASSWORD }
                });
                await transporter.sendMail({
                    from: SMTP_FROM,
                    to: recipient,
                    subject: 'Recuperação de senha - Painel de Gestão',
                    text: `Use este link para redefinir sua senha. Ele expira em 15 minutos:\n\n${link}\n\nSe você não solicitou esta alteração, ignore esta mensagem.`,
                    html: `<p>Use o link abaixo para redefinir sua senha. Ele expira em 15 minutos.</p><p><a href="${link}">Redefinir senha</a></p><p>Se você não solicitou esta alteração, ignore esta mensagem.</p>`
                });
            }
        };
    }

    const { TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM, TWILIO_MESSAGING_SERVICE_SID } = process.env;
    if (!TWILIO_ACCOUNT_SID || !TWILIO_AUTH_TOKEN || (!TWILIO_FROM && !TWILIO_MESSAGING_SERVICE_SID)) return null;
    return {
        send: async (recipient, link) => {
            const phone = recipient.startsWith('+') ? recipient : `+${recipient}`;
            const form = new URLSearchParams({ To: phone, Body: `Redefina sua senha do Painel de Gestão (link válido por 15 minutos): ${link}` });
            if (TWILIO_MESSAGING_SERVICE_SID) form.set('MessagingServiceSid', TWILIO_MESSAGING_SERVICE_SID);
            else form.set('From', TWILIO_FROM);
            const authorization = Buffer.from(`${TWILIO_ACCOUNT_SID}:${TWILIO_AUTH_TOKEN}`).toString('base64');
            const response = await fetch(
                `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(TWILIO_ACCOUNT_SID)}/Messages.json`,
                {
                    method: 'POST',
                    headers: { Authorization: `Basic ${authorization}`, 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: form,
                    signal: AbortSignal.timeout(10_000)
                }
            );
            if (!response.ok) throw new Error(`Provedor SMS retornou HTTP ${response.status}.`);
        }
    };
}

function managerForSession(db, req) {
    const cookie = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    if (!cookie) return null;
    const tokenHash = digestToken(cookie);
    const session = db.prepare(`
        SELECT managers.id, managers.username, managers.email, managers.phone, managers.role, sessions.expires_at
        FROM sessions JOIN managers ON managers.id = sessions.manager_id
        WHERE sessions.token_hash = ?
    `).get(tokenHash);
    if (!session) return null;
    if (session.expires_at <= Date.now()) {
        db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
        return null;
    }
    return session;
}

async function handleApi(req, res, db, { transportFactory = resetTransport } = {}) {
    const requestUrl = new URL(req.url, appOrigin());
    const route = `${req.method} ${requestUrl.pathname}`;
    const ip = requestIp(req);

    if (route === 'GET /api/auth/session') {
        const manager = managerForSession(db, req);
        if (!manager) return sendJson(res, 401, { error: 'Sessão encerrada. Entre novamente.' });
        return sendJson(res, 200, { username: manager.username, role: manager.role });
    }

    if (route === 'GET /api/admin/managers') {
        const manager = managerForSession(db, req);
        if (!manager) return sendJson(res, 401, { error: 'Sessão encerrada. Entre novamente.' });
        if (manager.role !== 'admin') return sendJson(res, 403, { error: 'Apenas administradores podem gerenciar contas.' });

        const managers = db.prepare(`
            SELECT id, username, email, phone, role, created_at AS createdAt
            FROM managers
            ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, username COLLATE NOCASE
        `).all();
        return sendJson(res, 200, { managers });
    }

    if (req.method !== 'POST' || (!requestUrl.pathname.startsWith('/api/auth/') && requestUrl.pathname !== '/api/admin/managers')) {
        return sendJson(res, 404, { error: 'Rota não encontrada.' });
    }

    verifyRequestOrigin(req);
    const body = await readJson(req);

    if (route === 'POST /api/auth/login') {
        if (isRateLimited(db, ip, 'login', 10)) return sendJson(res, 429, { error: 'Muitas tentativas. Aguarde 15 minutos.' });
        const identity = String(body.identity || '').trim();
        const password = String(body.password || '');
        if (!identity || !password) return sendJson(res, 400, { error: 'Informe usuário e senha.' });

        const email = normalizeEmail(identity);
        const phone = normalizePhone(identity);
        const manager = db.prepare(`
            SELECT id, username, password_hash, role FROM managers
            WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE OR phone = ?
            LIMIT 1
        `).get(identity, email, phone);
        const matches = await verifyPassword(password, manager ? manager.password_hash : DUMMY_PASSWORD_HASH);
        if (!manager || !matches) return sendJson(res, 401, { error: 'Usuário ou senha inválidos.' });

        const token = crypto.randomBytes(32).toString('hex');
        const expiresAt = Date.now() + SESSION_TTL_MS;
        db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
        db.prepare('INSERT INTO sessions (token_hash, manager_id, expires_at) VALUES (?, ?, ?)').run(digestToken(token), manager.id, expiresAt);
        const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
        return sendJson(res, 200, { username: manager.username, role: manager.role }, {
            'Set-Cookie': `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secure}`
        });
    }

    if (route === 'POST /api/admin/managers') {
        const admin = managerForSession(db, req);
        if (!admin) return sendJson(res, 401, { error: 'Sessão encerrada. Entre novamente.' });
        if (admin.role !== 'admin') return sendJson(res, 403, { error: 'Apenas administradores podem criar contas.' });
        if (isRateLimited(db, ip, 'create-manager', 10)) {
            return sendJson(res, 429, { error: 'Muitas contas criadas. Aguarde 15 minutos.' });
        }

        const username = String(body.username || '').trim();
        const channel = body.channel === 'sms' ? 'sms' : body.channel === 'email' ? 'email' : '';
        const contact = normalizeContact(body.contact, channel);
        if (!username || username.length > 64 || /[\u0000-\u001f\u007f]/.test(username)) {
            return sendJson(res, 400, { error: 'Informe um nome de usuário válido (até 64 caracteres).' });
        }
        if (!channel || !contact || contact.length > 254) {
            return sendJson(res, 400, { error: 'Informe um e-mail ou celular válido para enviar o link de ativação.' });
        }
        if (channel === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contact)) {
            return sendJson(res, 400, { error: 'Informe um endereço de e-mail válido.' });
        }
        if (channel === 'sms' && (contact.length < 12 || contact.length > 15)) {
            return sendJson(res, 400, { error: 'Informe o celular com código do país, DDD e número.' });
        }
        const duplicate = db.prepare(`
            SELECT id FROM managers
            WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE OR phone = ?
            LIMIT 1
        `).get(username, channel === 'email' ? contact : null, channel === 'sms' ? contact : null);
        if (duplicate) return sendJson(res, 409, { error: 'Esse usuário ou contato já está cadastrado.' });

        const transport = transportFactory(channel);
        if (!transport) {
            return sendJson(res, 503, { error: `O envio por ${channel === 'email' ? 'e-mail' : 'SMS'} ainda não está configurado no servidor.` });
        }
        if (!process.env.APP_BASE_URL && process.env.NODE_ENV === 'production') {
            return sendJson(res, 503, { error: 'O endereço seguro do painel não está configurado no servidor.' });
        }

        const passwordHash = await hashPassword(crypto.randomBytes(48).toString('base64url'));
        let newManager;
        try {
            newManager = db.prepare(`
                INSERT INTO managers (username, email, phone, password_hash, created_at, role)
                VALUES (?, ?, ?, ?, ?, 'manager')
            `).run(username, channel === 'email' ? contact : null, channel === 'sms' ? contact : null, passwordHash, Date.now());
        } catch (error) {
            if (error.errcode === 2067 || error.code === 'SQLITE_CONSTRAINT_UNIQUE'
                || /UNIQUE constraint failed: managers\.(username|email|phone)/.test(error.message)) {
                return sendJson(res, 409, { error: 'Esse usuário ou contato já está cadastrado.' });
            }
            throw error;
        }

        const managerId = Number(newManager.lastInsertRowid);
        const token = crypto.randomBytes(32).toString('base64url');
        const tokenHash = digestToken(token);
        db.prepare('INSERT INTO password_resets (token_hash, manager_id, channel, expires_at) VALUES (?, ?, ?, ?)')
            .run(tokenHash, managerId, channel, Date.now() + RESET_TTL_MS);
        const baseUrl = process.env.APP_BASE_URL || `http://localhost:${PORT}`;
        const link = new URL('/painel-gestao.html', baseUrl);
        link.searchParams.set('token', token);
        try {
            await transport.send(contact, link.toString());
        } catch (error) {
            db.prepare('DELETE FROM managers WHERE id = ?').run(managerId);
            console.error(`Falha no envio de ativação de conta (${channel}): ${error.message}`);
            return sendJson(res, 502, { error: 'Não foi possível enviar o link de ativação. Verifique a configuração do serviço e tente novamente.' });
        }
        return sendJson(res, 201, { message: 'Conta criada. O link para definir a senha foi enviado ao contato informado.' });
    }

    if (route === 'POST /api/auth/logout') {
        const cookie = parseCookies(req.headers.cookie)[SESSION_COOKIE];
        if (cookie) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(digestToken(cookie));
        return sendJson(res, 200, { message: 'Sessão encerrada.' }, { 'Set-Cookie': cookieOptions(0) });
    }

    if (route === 'POST /api/auth/recovery') {
        if (isRateLimited(db, ip, 'recovery', 5)) return sendJson(res, 429, { error: 'Muitas solicitações. Aguarde 15 minutos.' });
        const channel = body.channel === 'sms' ? 'sms' : body.channel === 'email' ? 'email' : '';
        const contact = normalizeContact(body.contact, channel);
        if (!channel || !contact || contact.length > 254) return sendJson(res, 400, { error: 'Informe um contato cadastrado e escolha e-mail ou celular.' });
        if (channel === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contact)) {
            return sendJson(res, 400, { error: 'Informe um endereço de e-mail válido.' });
        }
        if (channel === 'sms' && (contact.length < 12 || contact.length > 15)) {
            return sendJson(res, 400, { error: 'Informe o celular com código do país, DDD e número.' });
        }

        const transport = transportFactory(channel);
        if (!transport) {
            return sendJson(res, 503, { error: `O envio por ${channel === 'email' ? 'e-mail' : 'SMS'} ainda não está configurado no servidor.` });
        }
        if (!process.env.APP_BASE_URL && process.env.NODE_ENV === 'production') {
            return sendJson(res, 503, { error: 'O endereço seguro do painel não está configurado no servidor.' });
        }

        const column = channel === 'email' ? 'email' : 'phone';
        const manager = db.prepare(`SELECT id, ${column} AS contact FROM managers WHERE ${column} = ?`).get(contact);
        if (manager) {
            const token = crypto.randomBytes(32).toString('base64url');
            const now = Date.now();
            db.prepare('DELETE FROM password_resets WHERE manager_id = ? OR expires_at <= ?').run(manager.id, now);
            db.prepare('INSERT INTO password_resets (token_hash, manager_id, channel, expires_at) VALUES (?, ?, ?, ?)')
                .run(digestToken(token), manager.id, channel, now + RESET_TTL_MS);
            const baseUrl = process.env.APP_BASE_URL || `http://localhost:${PORT}`;
            const link = new URL('/painel-gestao.html', baseUrl);
            link.searchParams.set('token', token);
            try {
                await transport.send(manager.contact, link.toString());
            } catch (error) {
                db.prepare('DELETE FROM password_resets WHERE token_hash = ?').run(digestToken(token));
                console.error(`Falha no envio de recuperação (${channel}): ${error.message}`);
                return sendJson(res, 502, { error: 'Não foi possível enviar a recuperação. Verifique a configuração do serviço e tente novamente.' });
            }
        }
        return sendJson(res, 200, { message: 'Se os dados corresponderem a um gestor cadastrado, enviaremos as instruções de recuperação.' });
    }

    if (route === 'POST /api/auth/reset') {
        if (isRateLimited(db, ip, 'reset', 10)) return sendJson(res, 429, { error: 'Muitas tentativas. Aguarde 15 minutos.' });
        const token = String(body.token || '');
        const password = String(body.password || '');
        if (!token || token.length > 256) return sendJson(res, 400, { error: 'Link de recuperação inválido ou expirado.' });
        if (!isValidPassword(password)) {
            return sendJson(res, 400, { error: `A senha precisa ter pelo menos ${PASSWORD_MIN_LENGTH} caracteres.` });
        }

        const tokenHash = digestToken(token);
        const reset = db.prepare('SELECT manager_id, expires_at FROM password_resets WHERE token_hash = ?').get(tokenHash);
        if (!reset || reset.expires_at <= Date.now()) {
            db.prepare('DELETE FROM password_resets WHERE token_hash = ?').run(tokenHash);
            return sendJson(res, 400, { error: 'Link de recuperação inválido ou expirado. Solicite uma nova recuperação.' });
        }

        const passwordHash = await hashPassword(password);
        db.exec('BEGIN');
        try {
            db.prepare('UPDATE managers SET password_hash = ? WHERE id = ?').run(passwordHash, reset.manager_id);
            db.prepare('DELETE FROM password_resets WHERE manager_id = ?').run(reset.manager_id);
            db.prepare('DELETE FROM sessions WHERE manager_id = ?').run(reset.manager_id);
            db.exec('COMMIT');
        } catch (error) {
            db.exec('ROLLBACK');
            throw error;
        }
        return sendJson(res, 200, { message: 'Senha alterada. Entre com sua nova senha.' });
    }

    return sendJson(res, 404, { error: 'Rota não encontrada.' });
}

function serveStatic(req, res) {
    const pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
    let filePath;
    if (pathname === '/' || pathname === '/drogaria.html') filePath = path.join(ROOT, 'drogaria.html');
    else if (pathname === '/painel-gestao.html') filePath = path.join(ROOT, 'painel-gestao.html');
    else if (pathname.startsWith('/assets/')) {
        filePath = path.resolve(ROOT, `.${pathname}`);
        const assetsRoot = path.join(ROOT, 'assets') + path.sep;
        if (!filePath.startsWith(assetsRoot)) return sendJson(res, 404, { error: 'Arquivo não encontrado.' });
    } else {
        return sendJson(res, 404, { error: 'Arquivo não encontrado.' });
    }

    fs.readFile(filePath, (error, content) => {
        if (error) return sendJson(res, error.code === 'ENOENT' ? 404 : 500, { error: 'Não foi possível carregar a página.' });
        res.writeHead(200, {
            'Cache-Control': pathname === '/painel-gestao.html' ? 'no-store' : 'public, max-age=300',
            'Content-Type': MIME_TYPES[path.extname(filePath).toLowerCase()] || 'application/octet-stream',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer'
        });
        res.end(content);
    });
}

function createHttpServer(db, options = {}) {
    return http.createServer((req, res) => {
        Promise.resolve()
            .then(() => req.url.startsWith('/api/') ? handleApi(req, res, db, options) : serveStatic(req, res))
            .catch(error => {
                if (res.headersSent || res.destroyed) return;
                const status = Number(error.status) || 500;
                if (status === 500) console.error(`Falha ao processar solicitação: ${error.message}`);
                sendJson(res, status, { error: status === 500 ? 'Ocorreu um erro interno. Tente novamente mais tarde.' : error.message });
            });
    });
}

async function startServer() {
    if (process.env.NODE_ENV === 'production') {
        if (!process.env.APP_BASE_URL || !process.env.APP_BASE_URL.startsWith('https://')) {
            throw new Error('Em produção, defina APP_BASE_URL com o endereço HTTPS público do painel.');
        }
    }
    const db = createDatabase();
    await initializeManager(db);
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
    db.prepare('DELETE FROM password_resets WHERE expires_at <= ?').run(Date.now());

    const server = createHttpServer(db);
    server.listen(PORT, () => console.info(`Painel de Gestão disponível em http://localhost:${PORT}/painel-gestao.html`));
    return { server, db };
}

if (require.main === module) {
    startServer().catch(error => {
        console.error(error.message);
        process.exitCode = 1;
    });
}

module.exports = {
    createDatabase,
    createHttpServer,
    digestToken,
    hashPassword,
    initializeManager,
    isValidPassword,
    normalizeContact,
    normalizeEmail,
    normalizePhone,
    startServer,
    verifyPassword
};
