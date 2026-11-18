
+'use strict';

require('dotenv').config();

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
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
const TEMPORARY_PASSWORD_MIN_LENGTH = 8;
const MAX_REPORT_BODY_BYTES = 16 * 1024 * 1024;
const MAX_ATTACHMENT_COUNT = 5;
const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
const MAX_ATTACHMENTS_TOTAL_BYTES = 10 * 1024 * 1024;
const REPORT_STATUSES = ['Novo', 'Em Análise', 'Aguardando Retorno', 'Respondido', 'Concluído', 'Arquivado'];
const ALLOWED_ATTACHMENT_TYPES = new Set([
    'image/jpeg',
    'image/png',
    'image/gif',
    'image/webp',
    'application/pdf',
    'text/plain',
    'text/csv',
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'audio/mpeg',
    'audio/mp3',
    'audio/wav',
    'audio/x-wav',
    'audio/ogg',
    'audio/webm',
    'audio/mp4'
]);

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

function isValidTemporaryPassword(password) {
    return typeof password === 'string'
        && password.length >= TEMPORARY_PASSWORD_MIN_LENGTH
        && password.length <= 256;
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
    `);

    const managerColumns = db.prepare('PRAGMA table_info(managers)').all();
    if (!managerColumns.some(column => column.name === 'role')) {
        db.exec("ALTER TABLE managers ADD COLUMN role TEXT NOT NULL DEFAULT 'manager' CHECK (role IN ('admin', 'manager'))");
    }
    if (!managerColumns.some(column => column.name === 'must_change_password')) {
        db.exec('ALTER TABLE managers ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0');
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
    if (process.env.TRUST_CLOUDFLARE_IP_HEADER === 'true') {
        const cloudflareIp = String(req.headers['cf-connecting-ip'] || '').trim();
        if (net.isIP(cloudflareIp)) return cloudflareIp;
    }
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

function readJson(req, maxBytes = 16 * 1024) {
    return new Promise((resolve, reject) => {
        if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
            reject(Object.assign(new Error('O conteúdo da solicitação precisa ser JSON.'), { status: 415 }));
            return;
        }

        const chunks = [];
        let bodyBytes = 0;
        let tooLarge = false;
        req.on('data', chunk => {
            if (tooLarge) return;
            bodyBytes += chunk.length;
            if (bodyBytes > maxBytes) {
                tooLarge = true;
                reject(Object.assign(new Error('A solicitação excede o tamanho permitido.'), { status: 413 }));
                req.resume();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (tooLarge) return;
            try {
                resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
            } catch {
                reject(Object.assign(new Error('O conteúdo JSON é inválido.'), { status: 400 }));
            }
        });
        req.on('error', error => {
            if (!tooLarge) reject(error);
        });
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
        SELECT managers.id, managers.username, managers.email, managers.phone, managers.role,
            managers.must_change_password, managers.password_hash, sessions.expires_at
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

function reportAttachments(db, protocol) {
    return db.prepare(`
        SELECT id, name, mime_type AS type, size
        FROM report_attachments
        WHERE report_protocol = ?
        ORDER BY id
    `).all(protocol).map(attachment => ({ ...attachment, id: Number(attachment.id) }));
}

function reportResponse(db, report) {
    return {
        protocol: report.protocol,
        unidade: report.unidade,
        categoria: report.categoria,
        identificacao: report.identificacao,
        status: report.status,
        date: new Date(report.created_at).toLocaleDateString('pt-BR'),
        relato: report.relato,
        nome: report.nome,
        email: report.email,
        telefone: report.telefone,
        cargo: report.cargo,
        feedback: report.feedback,
        updatedAt: new Date(report.updated_at).toISOString(),
        anexos: reportAttachments(db, report.protocol)
    };
}

function parseReportAttachments(value) {
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.length > MAX_ATTACHMENT_COUNT) {
        throw Object.assign(new Error(`Anexe no máximo ${MAX_ATTACHMENT_COUNT} arquivos.`), { status: 400 });
    }

    let totalSize = 0;
    return value.map(attachment => {
        const name = String(attachment && attachment.name || '')
            .replace(/\\/g, '/')
            .split('/')
            .pop()
            .replace(/[\u0000-\u001f\u007f]/g, '_')
            .trim()
            .slice(0, 255);
        const type = String(attachment && attachment.type || '').toLowerCase();
        const size = Number(attachment && attachment.size);
        const base64 = String(attachment && attachment.contentBase64 || '');
        if (!name || !ALLOWED_ATTACHMENT_TYPES.has(type)) {
            throw Object.assign(new Error('Um dos anexos tem nome ou tipo de arquivo inválido.'), { status: 400 });
        }
        if (!Number.isSafeInteger(size) || size <= 0 || size > MAX_ATTACHMENT_BYTES) {
            throw Object.assign(new Error('Cada anexo deve ter no máximo 10 MB.'), { status: 400 });
        }
        const data = Buffer.from(base64, 'base64');
        if (!base64 || data.length !== size || data.toString('base64') !== base64) {
            throw Object.assign(new Error('Um dos anexos está inválido.'), { status: 400 });
        }
        totalSize += data.length;
        if (totalSize > MAX_ATTACHMENTS_TOTAL_BYTES) {
            throw Object.assign(new Error('O tamanho total dos anexos não pode ultrapassar 10 MB.'), { status: 400 });
        }
        return { name, type, size, data };
    });
}

function publicReportStatus(report) {
    return {
        protocol: report.protocol,
        unidade: report.unidade,
        status: report.status,
        date: new Date(report.created_at).toLocaleDateString('pt-BR'),
        feedback: report.feedback
    };
}

async function handleApi(req, res, db, { transportFactory = resetTransport } = {}) {
    const requestUrl = new URL(req.url, appOrigin());
    const route = `${req.method} ${requestUrl.pathname}`;
    const ip = requestIp(req);

    if (route === 'GET /api/auth/session') {
        const manager = managerForSession(db, req);
        if (!manager) return sendJson(res, 401, { error: 'Sessão encerrada. Entre novamente.' });
        return sendJson(res, 200, {
            username: manager.username,
            role: manager.role,
            mustChangePassword: Boolean(manager.must_change_password)
        });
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

    if (route === 'GET /api/admin/reports') {
        const manager = managerForSession(db, req);
        if (!manager) return sendJson(res, 401, { error: 'Sessão encerrada. Entre novamente.' });
        if (manager.must_change_password) return sendJson(res, 403, { error: 'Altere sua senha antes de continuar.' });

        const reports = db.prepare('SELECT * FROM reports ORDER BY created_at DESC').all()
            .map(report => reportResponse(db, report));
        return sendJson(res, 200, { reports });
    }

    const publicStatusMatch = req.method === 'GET'
        ? requestUrl.pathname.match(/^\/api\/reports\/([^/]+)$/)
        : null;
    if (publicStatusMatch) {
        if (isRateLimited(db, ip, 'report-status', 30)) {
            return sendJson(res, 429, { error: 'Muitas consultas. Aguarde 15 minutos.' });
        }
        let protocol;
        try {
            protocol = decodeURIComponent(publicStatusMatch[1]).toUpperCase();
        } catch {
            return sendJson(res, 400, { error: 'Número de protocolo inválido.' });
        }
        if (!/^#DM-\d{4}-[A-F0-9]{12}$/.test(protocol)) {
            return sendJson(res, 400, { error: 'Número de protocolo inválido.' });
        }
        const report = db.prepare('SELECT protocol, unidade, status, feedback, created_at FROM reports WHERE protocol = ?').get(protocol);
        if (!report) return sendJson(res, 404, { error: 'Protocolo não localizado.' });
        return sendJson(res, 200, publicReportStatus(report));
    }

    const attachmentMatch = req.method === 'GET'
        ? requestUrl.pathname.match(/^\/api\/admin\/reports\/([^/]+)\/attachments\/(\d+)$/)
        : null;
    if (attachmentMatch) {
        const manager = managerForSession(db, req);
        if (!manager) return sendJson(res, 401, { error: 'Sessão encerrada. Entre novamente.' });
        if (manager.must_change_password) return sendJson(res, 403, { error: 'Altere sua senha antes de continuar.' });

        let protocol;
        try {
            protocol = decodeURIComponent(attachmentMatch[1]).toUpperCase();
        } catch {
            return sendJson(res, 400, { error: 'Anexo não encontrado.' });
        }
        const attachment = db.prepare(`
            SELECT name, mime_type, data
            FROM report_attachments
            WHERE report_protocol = ? AND id = ?
        `).get(protocol, Number(attachmentMatch[2]));
        if (!attachment) return sendJson(res, 404, { error: 'Anexo não encontrado.' });
        const fallbackName = attachment.name.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 255) || 'anexo';
        res.writeHead(200, {
            'Cache-Control': 'no-store',
            'Content-Type': attachment.mime_type,
            'Content-Disposition': `attachment; filename="${fallbackName}"; filename*=UTF-8''${encodeURIComponent(attachment.name)}`,
            'X-Content-Type-Options': 'nosniff'
        });
        return res.end(attachment.data);
    }

    const reportUpdateMatch = req.method === 'PUT'
        ? requestUrl.pathname.match(/^\/api\/admin\/reports\/([^/]+)$/)
        : null;
    const isReportSubmission = route === 'POST /api/reports';
    if (isReportSubmission && isRateLimited(db, ip, 'report-submit', 5)) {
        return sendJson(res, 429, { error: 'Muitos relatos enviados. Aguarde 15 minutos e tente novamente.' });
    }

    if ((req.method !== 'POST' && !reportUpdateMatch)
        || (!requestUrl.pathname.startsWith('/api/auth/')
            && requestUrl.pathname !== '/api/admin/managers'
            && !isReportSubmission
            && !reportUpdateMatch)) {
        return sendJson(res, 404, { error: 'Rota não encontrada.' });
    }

    verifyRequestOrigin(req);
    const body = await readJson(req, isReportSubmission ? MAX_REPORT_BODY_BYTES : undefined);

    if (isReportSubmission) {
        const unidade = String(body.unidade || '').trim();
        const categoria = String(body.categoria || '').trim();
        const identificacao = body.identificacao;
        const relato = String(body.relato || '').trim();
        if (!unidade || unidade.length > 200 || !categoria || categoria.length > 100) {
            return sendJson(res, 400, { error: 'Informe uma unidade e um assunto válidos.' });
        }
        if (identificacao !== 'anonimo' && identificacao !== 'identificado') {
            return sendJson(res, 400, { error: 'Escolha se deseja se identificar no relato.' });
        }
        if (!relato || relato.length > 2000) {
            return sendJson(res, 400, { error: 'O relato é obrigatório e deve ter até 2.000 caracteres.' });
        }

        const nome = identificacao === 'identificado' ? String(body.nome || '').trim() : '';
        const email = identificacao === 'identificado' ? normalizeEmail(body.email) : '';
        const telefone = identificacao === 'identificado' ? String(body.telefone || '').trim() : '';
        const cargo = identificacao === 'identificado' ? String(body.cargo || '').trim() : '';
        if (nome.length > 150 || email.length > 254 || telefone.length > 40 || cargo.length > 120) {
            return sendJson(res, 400, { error: 'Os dados de identificação excedem o tamanho permitido.' });
        }
        if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return sendJson(res, 400, { error: 'Informe um endereço de e-mail válido.' });
        }

        const attachments = parseReportAttachments(body.attachments);
        const now = Date.now();
        const protocol = `#DM-${new Date(now).getFullYear()}-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
        db.exec('BEGIN');
        try {
            db.prepare(`
                INSERT INTO reports (
                    protocol, unidade, categoria, identificacao, status, relato,
                    nome, email, telefone, cargo, feedback, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'Novo', ?, ?, ?, ?, ?, ?, ?, ?)
            `).run(
                protocol,
                unidade,
                categoria,
                identificacao,
                relato,
                nome || null,
                email || null,
                telefone || null,
                cargo || null,
                'Relato recebido recentemente. Em fila de triagem pela ouvidoria.',
                now,
                now
            );
            const insertAttachment = db.prepare(`
                INSERT INTO report_attachments (report_protocol, name, mime_type, size, data)
                VALUES (?, ?, ?, ?, ?)
            `);
            attachments.forEach(attachment => {
                insertAttachment.run(protocol, attachment.name, attachment.type, attachment.size, attachment.data);
            });
            db.exec('COMMIT');
        } catch (error) {
            db.exec('ROLLBACK');
            throw error;
        }
        return sendJson(res, 201, { protocol, message: 'Relato enviado com sucesso.' });
    }

    if (reportUpdateMatch) {
        const manager = managerForSession(db, req);
        if (!manager) return sendJson(res, 401, { error: 'Sessão encerrada. Entre novamente.' });
        if (manager.must_change_password) return sendJson(res, 403, { error: 'Altere sua senha antes de continuar.' });

        let protocol;
        try {
            protocol = decodeURIComponent(reportUpdateMatch[1]).toUpperCase();
        } catch {
            return sendJson(res, 400, { error: 'Protocolo inválido.' });
        }
        const status = String(body.status || '');
        const feedback = String(body.feedback || '').trim();
        if (!REPORT_STATUSES.includes(status) || feedback.length > 2000) {
            return sendJson(res, 400, { error: 'Informe um status válido e uma atualização de até 2.000 caracteres.' });
        }
        const updated = db.prepare(`
            UPDATE reports SET status = ?, feedback = ?, updated_at = ?
            WHERE protocol = ?
        `).run(status, feedback || `Status atualizado para: ${status}.`, Date.now(), protocol);
        if (!updated.changes) return sendJson(res, 404, { error: 'Relato não encontrado.' });
        return sendJson(res, 200, { message: 'Atualização salva.' });
    }

    if (route === 'POST /api/auth/login') {
        if (isRateLimited(db, ip, 'login', 10)) return sendJson(res, 429, { error: 'Muitas tentativas. Aguarde 15 minutos.' });
        const identity = String(body.identity || '').trim();
        const password = String(body.password || '');
        if (!identity || !password) return sendJson(res, 400, { error: 'Informe usuário e senha.' });

        const email = normalizeEmail(identity);
        const phone = normalizePhone(identity);
        const manager = db.prepare(`
            SELECT id, username, password_hash, role, must_change_password FROM managers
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
        return sendJson(res, 200, {
            username: manager.username,
            role: manager.role,
            mustChangePassword: Boolean(manager.must_change_password)
        }, {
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
        const temporaryPassword = String(body.temporaryPassword || '');
        if (!username || username.length > 64 || /[\u0000-\u001f\u007f]/.test(username)) {
            return sendJson(res, 400, { error: 'Informe um nome de usuário válido (até 64 caracteres).' });
        }
        if (!channel || !contact || contact.length > 254) {
            return sendJson(res, 400, { error: 'Informe um e-mail ou celular válido para o cadastro.' });
        }
        if (!isValidTemporaryPassword(temporaryPassword)) {
            return sendJson(res, 400, { error: `A senha temporária precisa ter pelo menos ${TEMPORARY_PASSWORD_MIN_LENGTH} caracteres.` });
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

        const passwordHash = await hashPassword(temporaryPassword);
        try {
            db.prepare(`
                INSERT INTO managers (username, email, phone, password_hash, created_at, role, must_change_password)
                VALUES (?, ?, ?, ?, ?, 'manager', 1)
            `).run(username, channel === 'email' ? contact : null, channel === 'sms' ? contact : null, passwordHash, Date.now());
        } catch (error) {
            if (error.errcode === 2067 || error.code === 'SQLITE_CONSTRAINT_UNIQUE'
                || /UNIQUE constraint failed: managers\.(username|email|phone)/.test(error.message)) {
                return sendJson(res, 409, { error: 'Esse usuário ou contato já está cadastrado.' });
            }
            throw error;
        }
        return sendJson(res, 201, {
            message: 'Conta criada. Entregue a senha temporária ao gestor; ele deverá criar uma nova senha no primeiro acesso.'
        });
    }

    if (route === 'POST /api/auth/change-password') {
        if (isRateLimited(db, ip, 'change-password', 10)) {
            return sendJson(res, 429, { error: 'Muitas tentativas. Aguarde 15 minutos.' });
        }
        const manager = managerForSession(db, req);
        if (!manager) return sendJson(res, 401, { error: 'Sessão encerrada. Entre novamente.' });
        if (!manager.must_change_password) {
            return sendJson(res, 409, { error: 'Não há troca obrigatória de senha pendente.' });
        }

        const currentPassword = String(body.currentPassword || '');
        const password = String(body.password || '');
        if (!await verifyPassword(currentPassword, manager.password_hash)) {
            return sendJson(res, 401, { error: 'Senha temporária incorreta.' });
        }
        if (!isValidPassword(password)) {
            return sendJson(res, 400, { error: `A nova senha precisa ter pelo menos ${PASSWORD_MIN_LENGTH} caracteres.` });
        }

        const passwordHash = await hashPassword(password);
        const cookie = parseCookies(req.headers.cookie)[SESSION_COOKIE];
        const tokenHash = digestToken(cookie);
        db.exec('BEGIN');
        try {
            const updated = db.prepare(`
                UPDATE managers SET password_hash = ?, must_change_password = 0
                WHERE id = ? AND must_change_password = 1 AND password_hash = ?
            `).run(passwordHash, manager.id, manager.password_hash);
            if (!updated.changes) {
                db.exec('ROLLBACK');
                return sendJson(res, 409, { error: 'A senha temporária já foi alterada. Entre novamente.' });
            }
            db.prepare('DELETE FROM password_resets WHERE manager_id = ?').run(manager.id);
            db.prepare('DELETE FROM sessions WHERE manager_id = ? AND token_hash != ?').run(manager.id, tokenHash);
            db.exec('COMMIT');
        } catch (error) {
            db.exec('ROLLBACK');
            throw error;
        }
        return sendJson(res, 200, { message: 'Senha atualizada.' });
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
    isValidTemporaryPassword,
    normalizeContact,
    normalizeEmail,
    normalizePhone,
    requestIp,
    startServer,
    verifyPassword
};
