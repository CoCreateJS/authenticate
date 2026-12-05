/** Database-backed session resolver. Session records live on user keys. */
let server;

function init(serverInstance) {
    server = serverInstance;
    return authenticate;
}

async function read({ organizationId, host, userId, clientId, token } = {}) {
    if (!server?.db || !organizationId || !host || !userId || !clientId || typeof token !== 'string') return {};
    const presented = token.trim().replace(/^Bearer\s+/i, '');
    if (!presented) return {};
    try {
        const result = await server.db.execute({
            execute: 'db.object.read', organizationId, host, array: 'keys',
            object: { uuid: userId }
        });
        const key = (Array.isArray(result?.object) ? result.object[0] : result?.object);
        if (!key || key.uuid !== userId || key.type !== 'user' || key.revoked || key.deleted || key.destroyed ||
            key.active === false || key.disabled === true || key.status === 'revoked' || key.status === 'deleted' ||
            key.expires && (!Number.isFinite(Date.parse(key.expires)) || Date.parse(key.expires) <= Date.now())) return {};
        const session = key.clients?.[clientId]?.session;
        const expires = Date.parse(session?.expires);
        if (!session || typeof session.token !== 'string' || !Number.isFinite(expires) || expires <= Date.now()) return {};
        if (!server.kms?.security?.verifyApiKey?.(presented, session.token)) return {};
        return { userId, expires: session.expires };
    } catch (error) {
        console.warn('[AUTH] Failed to resolve user session:', error);
        return {};
    }
}

const authenticate = { init, read };
export default authenticate;
