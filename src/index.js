import { createHash } from 'node:crypto';

let server;

function init(serverInstance) {
    server = serverInstance;
    return authenticate;
}

const identityFields = ['userId', 'clientId', 'serverId', 'clusterId'];
const isInactive = record => Boolean(record?.revoked || record?.deleted || record?.destroyed ||
    record?.active === false || record?.disabled === true ||
    ['revoked', 'deleted', 'disabled', 'inactive', 'expired'].includes(record?.status));

function validExpiration(value) {
    const expires = typeof value === 'number' ? value : Date.parse(value);
    return Number.isFinite(expires) && expires > Date.now() ? expires : null;
}

function sameIdentity(record, identity) {
    return identityFields.every(field => record?.[field] === undefined ||
        (identity[field] !== undefined && String(record[field]) === String(identity[field])));
}

async function readKeys(payload, query) {
    const result = await server.db.execute({
        execute: 'db.object.read', organizationId: payload.organizationId,
        host: payload.host, array: 'keys', filter: { query, limit: 0 }
    });
    if (result?.success === false || result?.error) throw new Error('Unable to read authentication credentials');
    return Array.isArray(result?.object) ? result.object : result?.object ? [result.object] : [];
}

function matchesToken(presented, storedHash) {
    try { return Boolean(server.kms?.security?.verifyApiKey?.(presented, storedHash)); }
    catch { return false; }
}

async function resolveUserSession(payload, identity, presented) {
    const userId = identity.userId;
    const clientId = identity.clientId;
    if (userId === undefined || clientId === undefined) return null;

    const [key] = await readKeys(payload, { type: 'user', userId });
    if (!key || key.type !== 'user' || String(key.userId) !== String(userId) || isInactive(key) ||
        key.expires !== undefined && !validExpiration(key.expires) || !sameIdentity(key, identity)) return null;
    const session = key.clients?.[clientId]?.session;
    const expires = validExpiration(session?.expires);
    if (!session || isInactive(session) || !expires || typeof session.token !== 'string' || !matchesToken(presented, session.token)) return null;
    return { kind: 'session', key, session, expires, userId: key.userId, clientId };
}

async function resolveStandaloneToken(payload, identity, presented) {
    // Keep the query within the token type. serverId scopes server tokens;
    // other identity fields are checked after retrieval because a token may
    // intentionally have no constraint for those fields.
    const query = { type: 'token' };
    if (identity.serverId !== undefined) query.serverId = identity.serverId;

    const records = await readKeys(payload, query);
    const matches = records.filter(record => record.type === 'token' && !isInactive(record) &&
        sameIdentity(record, identity) && validExpiration(record.expires) &&
        typeof record.token === 'string' && matchesToken(presented, record.token));
    if (matches.length !== 1) return null;
    return { kind: 'token', key: matches[0], expires: validExpiration(matches[0].expires) };
}

async function consumeCredential(payload, resolved) {
    const { key } = resolved;
    const once = resolved.kind === 'session'
        ? resolved.session.once === true || key.once === true
        : key.once === true;
    if (!once) return true;

    let request;
    if (resolved.kind === 'token') {
        const identity = Object.fromEntries(identityFields
            .filter(field => key[field] !== undefined)
            .map(field => [field, key[field]]));
        request = {
            execute: 'db.object.delete', organizationId: payload.organizationId,
            host: payload.host, array: 'keys', object: { uuid: key.uuid },
            filter: { query: {
                uuid: key.uuid, type: 'token', token: key.token, expires: key.expires,
                ...identity,
                ...(key.apiKey !== undefined ? { apiKey: key.apiKey } : {}),
                ...Object.fromEntries(['status', 'active', 'disabled', 'revoked', 'deleted', 'destroyed']
                    .filter(field => key[field] !== undefined).map(field => [field, key[field]])),
                once: true
            }, limit: 1 }
        };
    } else {
        const sessionPath = `clients.${resolved.clientId}.session`;
        request = {
            execute: 'db.object.update', organizationId: payload.organizationId,
            host: payload.host, array: 'keys',
            object: { $update: { $unset: { [sessionPath]: true } } },
            filter: { query: {
                type: 'user', userId: resolved.userId,
                [`${sessionPath}.token`]: resolved.session.token,
                [`${sessionPath}.expires`]: resolved.session.expires,
                ...Object.fromEntries(['status', 'active', 'disabled', 'revoked', 'deleted', 'destroyed']
                    .filter(field => key[field] !== undefined).map(field => [field, key[field]])),
                $or: [{ [`${sessionPath}.once`]: true }, { once: true }]
            }, limit: 1 }
        };
    }
    const result = await server.db.execute(request);
    return result?.success !== false && !result?.error && Array.isArray(result?.object) && result.object.length === 1;
}

async function validateApiKey(payload, value) {
    if (typeof value !== 'string' || !value.trim()) return null;
    const apiKeyHash = createHash('sha256').update(value).digest('hex');
    const keys = await readKeys(payload, { type: 'apiKey', status: 'active', $or: [{ apiKey: value }, { apiKeyHash }] });
    return keys.some(key => key.type === 'apiKey' && key.status === 'active' &&
        (key.apiKey === value || key.apiKeyHash === apiKeyHash)) ? value : null;
}

async function execute(payload = {}, token, socket) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return payload;

    const identity = Object.fromEntries(identityFields.map(field => [field, payload[field]]));
    delete payload.userId;
    delete payload.authenticated;
    delete payload.apiKey;
    if (socket) {
        socket.userId = null;
        socket.expires = null;
        socket.apiKey = null;
        socket.authenticated = false;
    }

    if (!server?.db || !payload.organizationId || !payload.host || typeof token !== 'string') return payload;
    const presented = token.trim().replace(/^Bearer\s+/i, '');
    if (!presented) return payload;

    try {
        const candidates = [
            await resolveUserSession(payload, identity, presented),
            await resolveStandaloneToken(payload, identity, presented)
        ].filter(Boolean);
        // Ambiguous credentials are not authenticated.
        if (candidates.length !== 1) return payload;
        const resolved = candidates[0];
        if (!sameIdentity(resolved.key, identity)) return payload;

        const apiKey = resolved.key.apiKey === undefined
            ? undefined
            : await validateApiKey(payload, resolved.key.apiKey);
        if (resolved.key.apiKey !== undefined && !apiKey) return payload;
        if (!await consumeCredential(payload, resolved)) return payload;

        const userId = resolved.userId ?? resolved.key.userId;
        if (userId !== undefined) payload.userId = userId;
        Object.defineProperty(payload, 'authenticated', { value: true, configurable: true });
        if (apiKey !== undefined) Object.defineProperty(payload, 'apiKey', { value: apiKey, configurable: true });
        if (socket) {
            socket.userId = userId ?? null;
            socket.expires = resolved.expires;
            socket.apiKey = payload.apiKey ?? null;
            socket.authenticated = true;
        }
    } catch {
        // Authentication errors never include credential values in logs.
    }
    return payload;
}

const authenticate = { init, execute };
export default authenticate;
