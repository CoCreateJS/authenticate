import assert from 'node:assert/strict';
import test from 'node:test';
import authenticate from '../src/index.js';

const now = Date.now();
const context = { organizationId: 'org-a', host: 'app.example.test', userId: 'user-key', clientId: 'client-a', token: 'opaque-token' };

function fixture(overrides = {}) {
    const record = {
        uuid: 'user-key', type: 'user',
        clients: { 'client-a': { session: { token: 'sha256-token-hash', expires: new Date(now + 60_000).toISOString() } } },
        ...overrides
    };
    const server = {
        db: { execute: async request => {
            assert.equal(request.host, context.host);
            assert.equal(request.array, 'keys');
            return { object: request.organizationId === context.organizationId ? [record] : [] };
        } },
        kms: { security: { verifyApiKey: (token, hash) => token === 'opaque-token' && hash === 'sha256-token-hash' } }
    };
    return authenticate.init(server);
}

test('execute mutates the original payload only after resolving a current session', async () => {
    const auth = fixture();
    const payload = { ...context, token: undefined, extra: 'preserved' };
    delete payload.token;
    assert.equal(await auth.execute(payload, context.token), payload);
    assert.equal(payload.userId, context.userId);
    assert.equal(payload.extra, 'preserved');
});

test('execute rejects mismatched identity, client, token, expiration, and inactive user keys', async () => {
    const auth = fixture();
    for (const input of [
        { ...context, userId: 'other-user' },
        { ...context, clientId: 'other-client' },
        { ...context, organizationId: 'other-org' },
        { ...context, token: 'wrong-token' }
    ]) {
        const payload = { ...input };
        await auth.execute(payload, input.token);
        assert.equal('userId' in payload, false);
    }
    for (const record of [
        { clients: { 'client-a': { session: { token: 'sha256-token-hash', expires: new Date(now - 1).toISOString() } } } },
        { clients: { 'client-a': { session: { token: 'sha256-token-hash', expires: 'not-a-date' } } } },
        { revoked: 'admin' },
        { type: 'password' }
    ]) {
        const payload = { ...context };
        await fixture(record).execute(payload, context.token);
        assert.equal('userId' in payload, false);
    }
});

test('execute requires tenant and identity context and clears stale socket identity on failure', async () => {
    const auth = fixture();
    for (const invalid of [{ ...context, organizationId: undefined }, { ...context, userId: undefined }]) {
        const payload = { ...invalid };
        const socket = { userId: 'stale-user', expires: Date.now() + 1000 };
        await auth.execute(payload, context.token, socket);
        assert.equal('userId' in payload, false);
        assert.equal(socket.userId, null);
        assert.equal(socket.expires, null);
    }
});

test('execute establishes verified socket identity and expiration only on success', async () => {
    const payload = { ...context };
    const socket = { userId: 'stale-user', expires: 0 };
    await fixture().execute(payload, context.token, socket);
    assert.equal(socket.userId, context.userId);
    assert.equal(socket.expires, Date.parse(new Date(now + 60_000).toISOString()));
});
