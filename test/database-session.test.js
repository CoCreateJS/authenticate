import assert from 'node:assert/strict';
import test from 'node:test';
import authenticate from '../src/server.js';

const now = Date.now();
const context = { organizationId: 'org-a', host: 'app.example.test', userId: 'user-a', clientId: 'client-a' };
const expiry = () => new Date(Date.now() + 60_000).toISOString();

function fixture(records, { verify = (token, stored) => token === 'presented' && stored === 'stored-hash', onExecute } = {}) {
    const requests = [];
    const state = { records: structuredClone(records) };
    const db = { async execute(request) {
        requests.push(request);
        if (onExecute) return onExecute(request, state, records);
        if (request.execute === 'db.object.read') {
            return { object: state.records.filter(record => matches(record, request.filter?.query ?? {})) };
        }
        if (request.execute === 'db.object.delete') {
            const index = state.records.findIndex(record => matches(record, request.filter.query));
            return { success: true, object: index < 0 ? [] : state.records.splice(index, 1) };
        }
        if (request.execute === 'db.object.update') {
            const record = state.records.find(item => matches(item, request.filter.query));
            if (!record) return { success: true, object: [] };
            for (const value of Object.keys(request.object.$update.$unset)) {
                const path = value.split('.');
                let owner = record;
                for (const key of path.slice(0, -1)) owner = owner?.[key];
                if (owner) delete owner[path.at(-1)];
            }
            return { success: true, object: [record] };
        }
        return { success: false, object: [] };
    } };
    const auth = authenticate.init({ db, kms: { security: { verifyApiKey: verify } } });
    return { auth, requests, state };
}

function matches(record, query) {
    if (query.$or && !query.$or.some(option => matches(record, option))) return false;
    for (const [key, expected] of Object.entries(query)) {
        if (key === '$or') continue;
        const actual = key.split('.').reduce((value, part) => value?.[part], record);
        if (expected && typeof expected === 'object' && '$in' in expected) {
            if (!expected.$in.includes(actual)) return false;
        } else if (actual !== expected) return false;
    }
    return true;
}

function userKey(overrides = {}) {
    return {
        uuid: 'independent-key-record-id', type: 'user', userId: 'user-a',
        clients: {
            'client-a': { session: { token: 'stored-hash', expires: expiry() } },
            'client-b': { session: { token: 'stored-hash', expires: expiry() } }
        },
        ...overrides
    };
}

function tokenRecord(overrides = {}) {
    return { uuid: 'token-record-id', type: 'token', serverId: 'server-a', token: 'stored-hash', expires: expiry(), ...overrides };
}

test('user key lookup uses userId and finds its client session independently of key uuid', async () => {
    const { auth, requests } = fixture([userKey()]);
    const payload = { ...context, extra: 'preserved' };
    await auth.execute(payload, 'presented');
    assert.equal(payload.userId, 'user-a');
    assert.equal(payload.authenticated, true);
    assert.equal(Object.keys(payload).includes('authenticated'), false);
    assert.equal(payload.extra, 'preserved');
    assert.deepEqual(requests[0].filter.query, { type: 'user', userId: 'user-a' });
    assert.equal('uuid' in requests[0], false);
});

test('user key retains independent sessions for different clients', async () => {
    const { auth, state } = fixture([userKey()]);
    for (const clientId of ['client-a', 'client-b']) {
        const payload = { ...context, clientId };
        await auth.execute(payload, 'presented');
        assert.equal(payload.userId, 'user-a');
    }
    assert.equal(Object.keys(state.records[0].clients).length, 2);
});

test('standalone server token authenticates with or without clientId', async () => {
    for (const clientId of [undefined, 'server-client']) {
        const { auth, requests } = fixture([tokenRecord()]);
        const payload = { organizationId: 'org-a', host: context.host, serverId: 'server-a', clientId };
        await auth.execute(payload, 'presented');
        assert.equal(payload.authenticated, true);
        assert.ok(requests.some(request => request.filter?.query?.type === 'token' && request.filter.query.serverId === 'server-a'));
    }
});

test('token identity constraints match when defined and remain optional otherwise', async () => {
    const constrained = tokenRecord({ userId: 'user-a', clientId: 'client-a', clusterId: 'cluster-a' });
    for (const [input, expected] of [
        [{ userId: 'user-a', clientId: 'client-a', clusterId: 'cluster-a' }, true],
        [{ userId: 'other-user', clientId: 'client-a', clusterId: 'cluster-a' }, false],
        [{ userId: 'user-a', clientId: 'other-client', clusterId: 'cluster-a' }, false]
    ]) {
        const { auth } = fixture([constrained]);
        const payload = { organizationId: 'org-a', host: context.host, serverId: 'server-a', ...input };
        await auth.execute(payload, 'presented');
        assert.equal(payload.authenticated === true, expected);
    }
});

test('reusable standalone tokens remain stored and single-use tokens are conditionally deleted', async () => {
    for (const once of [false, true]) {
        const { auth, state, requests } = fixture([tokenRecord({ once })]);
        const payload = { organizationId: 'org-a', host: context.host, serverId: 'server-a' };
        await auth.execute(payload, 'presented');
        assert.equal(payload.authenticated, true);
        assert.equal(state.records.length, once ? 0 : 1);
        assert.equal(requests.some(request => request.execute === 'db.object.delete'), once);
    }
});

test('nested one-time session removes only the matching client session', async () => {
    const record = userKey();
    record.clients['client-a'].session.once = true;
    const { auth, state, requests } = fixture([record]);
    await auth.execute({ ...context }, 'presented');
    assert.equal(state.records.length, 1);
    assert.equal(state.records[0].clients['client-a'].session, undefined);
    assert.ok(state.records[0].clients['client-b'].session);
    assert.equal(requests.find(request => request.execute === 'db.object.update').filter.query.userId, 'user-a');
});

test('execute removes one stored client session from the user key', async () => {
    const { auth, state, requests } = fixture([userKey()]);
    const payload = {
        organizationId: 'org-a', host: context.host, userId: 'user-a', clientId: 'client-a',
        session: { scope: 'client', status: false }
    };

    await auth.execute(payload);

    assert.equal(state.records[0].clients['client-a'].session, undefined);
    assert.ok(state.records[0].clients['client-b'].session);
    const update = requests.find(request => request.execute === 'db.object.update');
    assert.deepEqual(update.object.$update.$unset, { 'clients.client-a.session': true });
});

test('execute removes every stored client session for user scope', async () => {
    const { auth, state, requests } = fixture([userKey()]);
    await auth.execute({
        organizationId: 'org-a', host: context.host, userId: 'user-a', clientId: 'client-a',
        session: { scope: 'user', status: false }
    });

    assert.equal(state.records[0].clients['client-a'].session, undefined);
    assert.equal(state.records[0].clients['client-b'].session, undefined);
    const update = requests.find(request => request.execute === 'db.object.update');
    assert.deepEqual(update.object.$update.$unset, {
        'clients.client-a.session': true,
        'clients.client-b.session': true
    });
});

test('Authenticate preserves request API keys without looking them up', async () => {
    const apiKey = 'associated-api-key';
    const { auth, requests } = fixture([tokenRecord({ apiKey: 'record-associated-key' })]);
    const payload = { organizationId: 'org-a', host: context.host, serverId: 'server-a', apiKey };
    const socket = {};
    await auth.execute(payload, 'presented', socket);
    assert.equal(payload.authenticated, true);
    assert.equal(payload.apiKey, apiKey);
    assert.equal(Object.keys(payload).includes('apiKey'), true);
    assert.equal(socket.apiKey, undefined);
    assert.equal(requests.some(request => request.filter?.query?.type === 'apiKey'), false);
});

test('token authentication does not depend on an associated API key record', async () => {
    for (const apiKeyRecord of [undefined, { uuid: 'api-key-record', type: 'apiKey', status: 'revoked', apiKey: 'associated-api-key' }]) {
        const records = [tokenRecord({ apiKey: 'associated-api-key' }), ...(apiKeyRecord ? [apiKeyRecord] : [])];
        const { auth, requests } = fixture(records);
        const payload = { organizationId: 'org-a', host: context.host, serverId: 'server-a' };
        await auth.execute(payload, 'presented');
        assert.equal(payload.authenticated, true);
        assert.equal(payload.apiKey, undefined);
        assert.equal(requests.some(request => request.filter?.query?.type === 'apiKey'), false);
    }
});

test('standalone token authenticates without API-key handling', async () => {
    const { auth } = fixture([tokenRecord()]);
    const payload = { organizationId: 'org-a', host: context.host, serverId: 'server-a' };
    await auth.execute(payload, 'presented');
    assert.equal(payload.authenticated, true);
    assert.equal('apiKey' in payload, false);
});

test('expired, invalid and identity-mismatched credentials fail closed', async () => {
    for (const record of [
        tokenRecord({ expires: new Date(now - 1000).toISOString() }),
        tokenRecord({ serverId: 'other-server' }),
        tokenRecord({ status: 'revoked' }),
        userKey({ clients: { 'client-a': { session: { token: 'stored-hash', expires: new Date(now - 1000).toISOString() } } } })
    ]) {
        const { auth } = fixture([record]);
        const payload = record.type === 'user' ? { ...context } : { organizationId: 'org-a', host: context.host, serverId: 'server-a' };
        await auth.execute(payload, 'presented');
        assert.equal(payload.authenticated, undefined);
        assert.equal(payload.userId, undefined);
    }
    const { auth } = fixture([tokenRecord()]);
    const payload = { organizationId: 'org-a', host: context.host, serverId: 'server-a' };
    await auth.execute(payload, 'invalid');
    assert.equal(payload.authenticated, undefined);
});

test('concurrent single-use validation consumes a standalone token once across auth instances', async () => {
    let consumed = false;
    const record = tokenRecord({ once: true });
    const db = { async execute(request) {
        if (request.execute === 'db.object.read') return { object: consumed ? [] : [record] };
        if (request.execute === 'db.object.delete') {
            if (consumed || request.filter.query.token !== record.token) return { success: true, object: [] };
            consumed = true;
            return { success: true, object: [record] };
        }
        return { success: false, object: [] };
    } };
    const server = { db, kms: { security: { verifyApiKey: (token, stored) => token === 'presented' && stored === 'stored-hash' } } };
    const [workerA, workerB] = await Promise.all([
        import('../src/server.js?worker=a'),
        import('../src/server.js?worker=b')
    ]);
    const authA = workerA.default.init(server);
    const authB = workerB.default.init(server);
    const payloads = [0, 1].map(() => ({ organizationId: 'org-a', host: context.host, serverId: 'server-a' }));
    await Promise.all([authA.execute(payloads[0], 'presented'), authB.execute(payloads[1], 'presented')]);
    assert.equal(payloads.filter(payload => payload.authenticated).length, 1);
});
