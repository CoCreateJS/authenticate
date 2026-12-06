/** Database-backed, stateless session validation. Sessions live on user keys. */
let server;

function init(serverInstance) {
    server = serverInstance;
    return authenticate;
}

async function execute(payload = {}, token, socket) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return payload;

    const userId = payload.userId;
    delete payload.userId;
    if (socket) {
        socket.userId = null;
        socket.expires = null;
    }

    if (!server?.db || !payload.organizationId || !payload.host || !userId || !payload.clientId || typeof token !== 'string') return payload;
    const presented = token.trim().replace(/^Bearer\s+/i, '');
    if (!presented) return payload;

    try {
        const result = await server.db.execute({
            execute: 'db.object.read', organizationId: payload.organizationId, host: payload.host, array: 'keys',
            object: { uuid: userId }
        });
        const key = Array.isArray(result?.object) ? result.object[0] : result?.object;
        if (!key || key.uuid !== userId || key.type !== 'user' || key.revoked || key.deleted || key.destroyed ||
            key.active === false || key.disabled === true || key.status === 'revoked' || key.status === 'deleted' ||
            (key.expires && (!Number.isFinite(Date.parse(key.expires)) || Date.parse(key.expires) <= Date.now()))) return payload;

        const session = key.clients?.[payload.clientId]?.session;
        const expires = Date.parse(session?.expires);
        if (!session || typeof session.token !== 'string' || !Number.isFinite(expires) || expires <= Date.now()) return payload;
        if (!server.kms?.security?.verifyApiKey?.(presented, session.token)) return payload;

        payload.userId = userId;
        if (socket) {
            socket.userId = userId;
            socket.expires = expires;
        }
    } catch (error) {
        console.warn('[AUTH] Failed to resolve user session:', error);
    }
    return payload;
}

const authenticate = { init, execute };
export default authenticate;
