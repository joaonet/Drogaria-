'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const {
    createDatabase,
    createHttpServer,
    digestToken,
    hashPassword,
    initializeManager,
    isValidPassword,
    normalizeContact,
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

test('only administrators can create managers and new accounts activate through a one-time link', async t => {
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
        contact: ' Novo.Gestor@Example.com '
    }, adminCookie);
    assert.equal(created.status, 201);
    assert.deepEqual(invitations.map(invitation => invitation.recipient), ['novo.gestor@example.com']);
    const activationToken = new URL(invitations[0].link).searchParams.get('token');
    assert.ok(activationToken);

    const managers = await fetch(`${baseUrl}/api/admin/managers`, { headers: { Cookie: adminCookie } });
    assert.equal(managers.status, 200);
    assert.deepEqual((await managers.json()).managers.map(manager => manager.role), ['admin', 'manager']);

    const duplicate = await postJson('/api/admin/managers', {
        username: 'novo-gestor',
        channel: 'email',
        contact: 'outro@example.com'
    }, adminCookie);
    assert.equal(duplicate.status, 409);

    const activated = await postJson('/api/auth/reset', {
        token: activationToken,
        password: 'senha-gestor-segura-123'
    });
    assert.equal(activated.status, 200);

    const managerLogin = await postJson('/api/auth/login', {
        identity: 'novo-gestor',
        password: 'senha-gestor-segura-123'
    });
    assert.equal(managerLogin.status, 200);
    const managerCookie = managerLogin.headers.get('set-cookie').split(';', 1)[0];
    const managerList = await fetch(`${baseUrl}/api/admin/managers`, { headers: { Cookie: managerCookie } });
    assert.equal(managerList.status, 403);
    const forbiddenCreate = await postJson('/api/admin/managers', {
        username: 'not-allowed',
        channel: 'email',
        contact: 'not-allowed@example.com'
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
