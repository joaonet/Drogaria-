'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const test = require('node:test');
const {
    createDatabase,
    createHttpServer,
    digestToken,
    hashPassword,
    initializeManager,
    isValidPassword,
    isValidTemporaryPassword,
    normalizeContact,
    requestIp,
    verifyPassword
} = require('./server');

test('normalizes email and phone contacts consistently', () => {
    assert.equal(normalizeContact('  Gestor@Exemplo.com ', 'email'), 'gestor@exemplo.com');
    assert.equal(normalizeContact('(61) 99999-0000', 'sms'), '61999990000');
});

test('accepts long passwords and rejects short or invalid values', () => {
    assert.equal(isValidPassword('uma-senha-bem-grande'), true);
    assert.equal(isValidPassword('curta'), false);
    assert.equal(isValidPassword(null), false);
    assert.equal(isValidTemporaryPassword('Mudar@123'), true);
    assert.equal(isValidTemporaryPassword('curta'), false);
});

test('stores a salted password hash and verifies only the matching password', async () => {
    const storedHash = await hashPassword('senha-segura-123');
    assert.match(storedHash, /^scrypt\$/);
    assert.notEqual(storedHash, await hashPassword('senha-segura-123'));
    assert.equal(await verifyPassword('senha-segura-123', storedHash), true);
    assert.equal(await verifyPassword('outra-senha-1234', storedHash), false);
    assert.equal(await verifyPassword('senha-segura-123', 'invalid'), false);
});

test('hashes recovery tokens before they are stored', () => {
    const token = 'token-aleatorio-de-recuperacao';
    const digest = digestToken(token);
    assert.equal(digest.length, 64);
    assert.notEqual(digest, token);
});

test('uses the Cloudflare client IP only when the trusted-proxy option is enabled', t => {
    const previous = process.env.TRUST_CLOUDFLARE_IP_HEADER;
    t.after(() => {
        if (previous === undefined) delete process.env.TRUST_CLOUDFLARE_IP_HEADER;
        else process.env.TRUST_CLOUDFLARE_IP_HEADER = previous;
    });

    const request = {
        headers: { 'cf-connecting-ip': '203.0.113.12' },
        socket: { remoteAddress: '127.0.0.1' }
    };
    delete process.env.TRUST_CLOUDFLARE_IP_HEADER;
    assert.equal(requestIp(request), '127.0.0.1');
    process.env.TRUST_CLOUDFLARE_IP_HEADER = 'true';
    assert.equal(requestIp(request), '203.0.113.12');
    request.headers['cf-connecting-ip'] = 'not-an-ip';
    assert.equal(requestIp(request), '127.0.0.1');
});

test('creates the initial manager only once', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'drogamarys-auth-'));
    const db = createDatabase(path.join(directory, 'auth.sqlite'));
    const envKeys = [
        'INITIAL_MANAGER_USERNAME',
        'INITIAL_MANAGER_EMAIL',
        'INITIAL_MANAGER_PHONE',
        'INITIAL_MANAGER_PASSWORD'
    ];
    const previousEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
    t.after(() => {
        db.close();
        fs.rmSync(directory, { recursive: true, force: true });
        envKeys.forEach(key => {
            if (previousEnv[key] === undefined) delete process.env[key];
            else process.env[key] = previousEnv[key];
        });
    });

    process.env.INITIAL_MANAGER_USERNAME = 'gerente';
    process.env.INITIAL_MANAGER_EMAIL = 'gerente@example.com';
    process.env.INITIAL_MANAGER_PHONE = '';
    process.env.INITIAL_MANAGER_PASSWORD = 'senha-inicial-segura';

    await initializeManager(db);
    await initializeManager(db);

    const manager = db.prepare('SELECT username, email, role FROM managers').get();
    assert.deepEqual({ ...manager }, { username: 'gerente', email: 'gerente@example.com', role: 'admin' });
});

test('adds the forced-password-change flag to an existing database', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'drogamarys-migration-'));
    const databasePath = path.join(directory, 'auth.sqlite');
    const legacyDb = new DatabaseSync(databasePath);
    legacyDb.exec(`
        CREATE TABLE managers (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            email TEXT UNIQUE,
            phone TEXT UNIQUE,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        INSERT INTO managers (username, password_hash, created_at)
        VALUES ('gerente-existente', 'hash-existente', 1);
    `);
    legacyDb.close();

    const db = createDatabase(databasePath);
    t.after(() => {
        db.close();
        fs.rmSync(directory, { recursive: true, force: true });
    });

    const manager = db.prepare('SELECT role, must_change_password FROM managers').get();
    assert.deepEqual({ ...manager }, { role: 'manager', must_change_password: 0 });
});

test('administrators create managers with temporary passwords that must be changed on first login', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'drogamarys-admin-'));
    const db = createDatabase(path.join(directory, 'auth.sqlite'));
    const envKeys = [
        'INITIAL_MANAGER_USERNAME',
        'INITIAL_MANAGER_EMAIL',
        'INITIAL_MANAGER_PHONE',
        'INITIAL_MANAGER_PASSWORD'
    ];
    const previousEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
    const invitations = [];
    const server = createHttpServer(db, {
        transportFactory: () => ({ send: async (recipient, link) => invitations.push({ recipient, link }) })
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${server.address().port}`;

    t.after(async () => {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        db.close();
        fs.rmSync(directory, { recursive: true, force: true });
        envKeys.forEach(key => {
            if (previousEnv[key] === undefined) delete process.env[key];
            else process.env[key] = previousEnv[key];
        });
    });

    process.env.INITIAL_MANAGER_USERNAME = 'administrador';
    process.env.INITIAL_MANAGER_EMAIL = 'admin@example.com';
    process.env.INITIAL_MANAGER_PHONE = '';
    process.env.INITIAL_MANAGER_PASSWORD = 'senha-admin-segura-123';
    await initializeManager(db);

    const postJson = (route, body, cookie) => fetch(`${baseUrl}${route}`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            ...(cookie ? { Cookie: cookie } : {})
        },
        body: JSON.stringify(body)
    });
    const unauthenticated = await fetch(`${baseUrl}/api/admin/managers`);
    assert.equal(unauthenticated.status, 401);

    const adminLogin = await postJson('/api/auth/login', {
        identity: 'administrador',
        password: 'senha-admin-segura-123'
    });
    assert.equal(adminLogin.status, 200);
    const adminCookie = adminLogin.headers.get('set-cookie').split(';', 1)[0];

    const created = await postJson('/api/admin/managers', {
        username: 'novo-gestor',
        channel: 'email',
        contact: ' Novo.Gestor@Example.com ',
        temporaryPassword: 'Mudar@123'
    }, adminCookie);
    assert.equal(created.status, 201);
    assert.deepEqual(invitations, []);

    const managers = await fetch(`${baseUrl}/api/admin/managers`, { headers: { Cookie: adminCookie } });
    assert.equal(managers.status, 200);
    assert.deepEqual((await managers.json()).managers.map(manager => manager.role), ['admin', 'manager']);

    const missingTemporaryPassword = await postJson('/api/admin/managers', {
        username: 'sem-senha',
        channel: 'email',
        contact: 'sem-senha@example.com'
    }, adminCookie);
    assert.equal(missingTemporaryPassword.status, 400);

    const duplicate = await postJson('/api/admin/managers', {
        username: 'novo-gestor',
        channel: 'email',
        contact: 'outro@example.com',
        temporaryPassword: 'outra-senha-temporaria'
    }, adminCookie);
    assert.equal(duplicate.status, 409);

    const managerLogin = await postJson('/api/auth/login', {
        identity: 'novo-gestor',
        password: 'Mudar@123'
    });
    assert.equal(managerLogin.status, 200);
    assert.equal((await managerLogin.json()).mustChangePassword, true);
    const managerCookie = managerLogin.headers.get('set-cookie').split(';', 1)[0];

    const changedPassword = await postJson('/api/auth/change-password', {
        currentPassword: 'Mudar@123',
        password: 'senha-gestor-segura-123'
    }, managerCookie);
    assert.equal(changedPassword.status, 200);
    const managerSession = await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: managerCookie } });
    assert.equal((await managerSession.json()).mustChangePassword, false);

    const oldPasswordLogin = await postJson('/api/auth/login', {
        identity: 'novo-gestor',
        password: 'Mudar@123'
    });
    assert.equal(oldPasswordLogin.status, 401);
    const newPasswordLogin = await postJson('/api/auth/login', {
        identity: 'novo-gestor',
        password: 'senha-gestor-segura-123'
    });
    assert.equal(newPasswordLogin.status, 200);

    const managerList = await fetch(`${baseUrl}/api/admin/managers`, { headers: { Cookie: managerCookie } });
    assert.equal(managerList.status, 403);
    const forbiddenCreate = await postJson('/api/admin/managers', {
        username: 'not-allowed',
        channel: 'email',
        contact: 'not-allowed@example.com',
        temporaryPassword: 'senha-temporaria-nao-permitida'
    }, managerCookie);
    assert.equal(forbiddenCreate.status, 403);
});

test('authenticates managers and consumes a one-time password reset token', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'drogamarys-http-'));
    const db = createDatabase(path.join(directory, 'auth.sqlite'));
    const envKeys = [
        'INITIAL_MANAGER_USERNAME',
        'INITIAL_MANAGER_EMAIL',
        'INITIAL_MANAGER_PHONE',
        'INITIAL_MANAGER_PASSWORD'
    ];
    const previousEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
    const server = createHttpServer(db);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${server.address().port}`;

    t.after(async () => {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        db.close();
        fs.rmSync(directory, { recursive: true, force: true });
        envKeys.forEach(key => {
            if (previousEnv[key] === undefined) delete process.env[key];
            else process.env[key] = previousEnv[key];
        });
    });

    process.env.INITIAL_MANAGER_USERNAME = 'api-gerente';
    process.env.INITIAL_MANAGER_EMAIL = 'api-gerente@example.com';
    process.env.INITIAL_MANAGER_PHONE = '';
    process.env.INITIAL_MANAGER_PASSWORD = 'senha-api-segura-123';
    await initializeManager(db);

    const postJson = (route, body, cookie) => fetch(`${baseUrl}${route}`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            ...(cookie ? { Cookie: cookie } : {})
        },
        body: JSON.stringify(body)
    });

    const page = await fetch(`${baseUrl}/painel-gestao.html`);
    assert.equal(page.status, 200);
    assert.match(await page.text(), /id="recoveryForm"/);

    const badLogin = await postJson('/api/auth/login', { identity: 'api-gerente', password: 'senha-errada-123' });
    assert.equal(badLogin.status, 401);

    const login = await postJson('/api/auth/login', { identity: 'api-gerente@example.com', password: 'senha-api-segura-123' });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie').split(';', 1)[0];
    const session = await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: cookie } });
    assert.equal(session.status, 200);
    assert.equal((await session.json()).username, 'api-gerente');

    const unconfiguredRecovery = await postJson('/api/auth/recovery', { channel: 'email', contact: 'api-gerente@example.com' });
    assert.equal(unconfiguredRecovery.status, 503);

    const token = 'one-time-token';
    db.prepare('INSERT INTO password_resets (token_hash, manager_id, channel, expires_at) VALUES (?, ?, ?, ?)')
        .run(digestToken(token), 1, 'email', Date.now() + 60_000);
    const reset = await postJson('/api/auth/reset', { token, password: 'nova-senha-api-segura' });
    assert.equal(reset.status, 200);
    const replay = await postJson('/api/auth/reset', { token, password: 'outra-senha-api-segura' });
    assert.equal(replay.status, 400);
    const expiredSession = await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: cookie } });
    assert.equal(expiredSession.status, 401);

    const newLogin = await postJson('/api/auth/login', { identity: 'api-gerente', password: 'nova-senha-api-segura' });
    assert.equal(newLogin.status, 200);
});

test('stores reports and attachments in SQLite and exposes only status to protocol lookups', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'drogamarys-reports-'));
    const db = createDatabase(path.join(directory, 'auth.sqlite'));
    const envKeys = [
        'INITIAL_MANAGER_USERNAME',
        'INITIAL_MANAGER_EMAIL',
        'INITIAL_MANAGER_PHONE',
        'INITIAL_MANAGER_PASSWORD'
    ];
    const previousEnv = Object.fromEntries(envKeys.map(key => [key, process.env[key]]));
    const server = createHttpServer(db);
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${server.address().port}`;

    t.after(async () => {
        await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
        db.close();
        fs.rmSync(directory, { recursive: true, force: true });
        envKeys.forEach(key => {
            if (previousEnv[key] === undefined) delete process.env[key];
            else process.env[key] = previousEnv[key];
        });
    });

    process.env.INITIAL_MANAGER_USERNAME = 'admin-relatos';
    process.env.INITIAL_MANAGER_EMAIL = 'admin-relatos@example.com';
    process.env.INITIAL_MANAGER_PHONE = '';
    process.env.INITIAL_MANAGER_PASSWORD = 'senha-admin-relatos-123';
    await initializeManager(db);

    const requestJson = (route, body, cookie, method = 'POST') => fetch(`${baseUrl}${route}`, {
        method,
        headers: {
            'Content-Type': 'application/json',
            ...(cookie ? { Cookie: cookie } : {})
        },
        body: JSON.stringify(body)
    });

    const created = await requestJson('/api/reports', {
        unidade: 'Loja 1',
        categoria: 'Assédio Moral / Sexual',
        identificacao: 'identificado',
        relato: 'Relato de teste para armazenamento compartilhado.',
        nome: 'Pessoa de Teste',
        email: 'pessoa@example.com',
        attachments: [{
            name: 'evidencia.png',
            type: 'image/png',
            size: 3,
            contentBase64: Buffer.from('abc').toString('base64')
        }]
    });
    assert.equal(created.status, 201);
    const { protocol } = await created.json();
    assert.match(protocol, /^#DM-\d{4}-[A-F0-9]{12}$/);

    const unauthorizedList = await fetch(`${baseUrl}/api/admin/reports`);
    assert.equal(unauthorizedList.status, 401);

    const login = await requestJson('/api/auth/login', {
        identity: 'admin-relatos',
        password: 'senha-admin-relatos-123'
    });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie').split(';', 1)[0];

    const list = await fetch(`${baseUrl}/api/admin/reports`, { headers: { Cookie: cookie } });
    assert.equal(list.status, 200);
    const reports = (await list.json()).reports;
    assert.equal(reports.length, 1);
    assert.equal(reports[0].nome, 'Pessoa de Teste');
    assert.equal(reports[0].anexos.length, 1);

    const publicStatus = await fetch(`${baseUrl}/api/reports/${encodeURIComponent(protocol)}`);
    assert.equal(publicStatus.status, 200);
    const statusResult = await publicStatus.json();
    assert.equal(statusResult.status, 'Novo');
    assert.equal(Object.hasOwn(statusResult, 'relato'), false);
    assert.equal(Object.hasOwn(statusResult, 'nome'), false);

    const attachment = reports[0].anexos[0];
    const unauthorizedAttachment = await fetch(
        `${baseUrl}/api/admin/reports/${encodeURIComponent(protocol)}/attachments/${attachment.id}`
    );
    assert.equal(unauthorizedAttachment.status, 401);
    const authorizedAttachment = await fetch(
        `${baseUrl}/api/admin/reports/${encodeURIComponent(protocol)}/attachments/${attachment.id}`,
        { headers: { Cookie: cookie } }
    );
    assert.equal(authorizedAttachment.status, 200);
    assert.deepEqual(Buffer.from(await authorizedAttachment.arrayBuffer()), Buffer.from('abc'));

    const update = await requestJson(`/api/admin/reports/${encodeURIComponent(protocol)}`, {
        status: 'Em Análise',
        feedback: 'A apuração foi iniciada.'
    }, cookie, 'PUT');
    assert.equal(update.status, 200);
    const updatedStatus = await fetch(`${baseUrl}/api/reports/${encodeURIComponent(protocol)}`);
    const updatedStatusResult = await updatedStatus.json();
    assert.equal(updatedStatusResult.status, 'Em Análise');
    assert.equal(updatedStatusResult.feedback, 'A apuração foi iniciada.');

    const anonymous = await requestJson('/api/reports', {
        unidade: 'Loja 2',
        categoria: 'Sugestão de Melhorias',
        identificacao: 'anonimo',
        relato: 'Relato anônimo.',
        nome: 'Não deve ser salvo',
        email: 'nao-salvar@example.com'
    });
    assert.equal(anonymous.status, 201);
    const updatedList = await fetch(`${baseUrl}/api/admin/reports`, { headers: { Cookie: cookie } });
    const savedReports = (await updatedList.json()).reports;
    assert.equal(savedReports.length, 2);
    const anonymousReport = savedReports.find(report => report.identificacao === 'anonimo');
    assert.equal(anonymousReport.nome, null);
    assert.equal(anonymousReport.email, null);
});
