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

test('read resolves a current session from the user key', async () => {
    assert.deepEqual(await fixture().read(context), {
        userId: context.userId,
        expires: new Date(now + 60_000).toISOString()
    });
});

test('read rejects mismatched identity, client, token, expiration, and inactive user keys', async () => {
    const auth = fixture();
    for (const input of [
        { ...context, userId: 'other-user' },
        { ...context, clientId: 'other-client' },
        { ...context, organizationId: 'other-org' },
        { ...context, token: 'wrong-token' }
    ]) assert.deepEqual(await auth.read(input), {});
    assert.deepEqual(await fixture({ clients: { 'client-a': { session: { token: 'sha256-token-hash', expires: new Date(now - 1).toISOString() } } } }).read(context), {});
    assert.deepEqual(await fixture({ clients: { 'client-a': { session: { token: 'sha256-token-hash', expires: 'not-a-date' } } } }).read(context), {});
    assert.deepEqual(await fixture({ revoked: 'admin' }).read(context), {});
    assert.deepEqual(await fixture({ type: 'password' }).read(context), {});
});

test('read requires tenant and identity context', async () => {
    const auth = fixture();
    assert.deepEqual(await auth.read({ ...context, organizationId: undefined }), {});
    assert.deepEqual(await auth.read({ ...context, userId: undefined }), {});
});
