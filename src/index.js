/********************************************************************************
 * Copyright (C) 2023-2026 CoCreate and Contributors.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 ********************************************************************************/

// Commercial Licensing Information:
// For commercial use of this software without the copyleft provisions of the AGPLv3,
// you must obtain a commercial license from CoCreate LLC.
// For details, visit <https://CoCreateJS.com/licenses/> or contact us at sales@CoCreateJS.com.

const tokenExpiration = 30 * 24 * 60; // 30-day token expiration in minutes
const keyPairs = new Map();  // Active public/private cryptographic key pairs
let server = null;

/**
 *
 * @public
 * @environment server
 */
function init(serverInstance) {
    server = serverInstance;
    return authenticate;
}

/**
 * Generates a new RSA key pair dynamically and tracks its expiration lifecycle.
 * @returns {Object} Newly created key pair configuration
 * @public
 * @environment server
 */
function createKeyPair() {
    // Utilize kms.generateKeyPair utility with RSA configuration
    const { publicKey, privateKey } = server.kms.security.generateKeyPair('rsa', {
        modulusLength: 2048
    });

    const created = Date.now();
    const keyPair = {
        kid: server.kms.security.generateApiKey({ prefix: '', byteLength: 16, encoding: 'hex' }).secret,
        privateKey,
        publicKey,
        created,
        // Retain keypairs slightly longer than token expiration to ensure verification window
        expires: created + (tokenExpiration * 2) * 60 * 1000,
    };

    keyPairs.set(keyPair.kid, keyPair);
    return keyPair;
}

/**
 * Deletes an expired or revoked RSA key pair from local tracking.
 * @param {Object} keyPair - The target key pair to remove
 * @public
 * @environment server
 */
function deleteKeyPair(keyPair) {
    if (keyPair && keyPair.kid) {
        keyPairs.delete(keyPair.kid);
    }
}

/**
 * Strips 'Bearer ' prefixes, whitespace, or outer quotes from incoming tokens.
 * @private
 * @environment server
 */
function sanitizeToken(token) {
    if (typeof token !== 'string') return '';
    let cleaned = token.trim();
    if (cleaned.startsWith('Bearer ')) {
        cleaned = cleaned.slice(7).trim();
    }
    if ((cleaned.startsWith('"') && cleaned.endsWith('"')) || (cleaned.startsWith("'") && cleaned.endsWith("'"))) {
        cleaned = cleaned.slice(1, -1).trim();
    }
    return cleaned;
}

/**
 * Creates and signs a new token utilizing the latest available RSA key pair.
 * Generates an RS256 JWT using kms.generateJWT.
 * @public
 * @environment server
 */
function encodeToken(organizationId, userId, clientId, host) {
    let keyPair = null;
    const currentTime = Date.now();

    // Prune expired keypairs and locate an active signing key
    for (const [key, value] of keyPairs) {
        if (currentTime > value.expires) {
            deleteKeyPair(value);
        } else if (!keyPair) {
            keyPair = value;
        }
    }

    if (!keyPair) {
        keyPair = createKeyPair();
    }

    const iat = Math.floor(currentTime / 1000);
    const exp = iat + (tokenExpiration * 60);

    // Standard JWT Segments
    const header = {
        alg: 'RS256',
        typ: 'JWT',
        kid: keyPair.kid
    };

    const payload = {
        userId,
        clientId,
        organizationId,
        iat,
        exp
    };

    // Offload JWT creation and cryptographic signing to KMS helpers.
    const token = server.kms.security.generateJWT({ header, payload }, keyPair.privateKey, 'RS256');

    const session = {
        userId,
        clientId,
        token,
        expires: currentTime + tokenExpiration * 60 * 1000
    };

    if (server?.db && clientId) {
        server.db.execute({
            execute: 'db.object.update',
            host,
            array: 'clients',
            object: {
                uuid: clientId,
                session,
            },
            upsert: true,
            organizationId
        });
    }

    return token;
}

/**
 * Reads, parses, and validates the configuration and active state of client sessions.
 * @public
 * @environment server
 */
async function read(organizationId, clientId, host) {
    if (!server?.db || !clientId) return null;

    try {
        const client = await server.db.execute({
            execute: 'db.object.read',
            host,
            array: 'clients',
            filter: { query: { uuid: clientId }, limit: 1 },
            organizationId,
        });

        if (client && client.object) {
            // Support both array response objects and direct document responses
            const target = Array.isArray(client.object) ? client.object[0] : client.object;
            if (target && target.session) {
                return target.session;
            }
        }
    } catch (err) {
        console.warn('[AUTH] Failed to read session from storage:', err);
    }
    return null;
}

/**
 * Verifies and decodes an incoming session token, resolving the associated user identifier.
 * Incorporates local RSA public-key validation and falls back to self-contained payload data.
 * @public
 * @environment server
 */
async function decodeToken(tokenRaw, organizationId, clientId, host) {
    const token = sanitizeToken(tokenRaw);
    if (!token) return {};

    const parts = token.split('.');
    if (parts.length !== 3) return {};

    const [headerB64, payloadB64] = parts;
    const header = server.kms.security.base64urlDecode(headerB64);
    const payload = server.kms.security.base64urlDecode(payloadB64);

    if (!header || !payload) return {};
    const isPlatformOrganization = organizationId === server?.organizationId;
    if (
        organizationId &&
        payload.organizationId !== organizationId &&
        !isPlatformOrganization
    ) {
        return {};
    }

    const currentTime = Date.now();

    // 1. Validate token expiration directly from JWT payload
    if (payload.exp && (payload.exp * 1000) < currentTime) {
        console.warn(`[AUTH] Expired token received for user: ${payload.userId}`);
        return {};
    }

    // 2. Verify against the active KMS signing key identified by the token's key ID.
    const keyPair = keyPairs.get(header.kid);
    let verifiedPayload;
    if (keyPair) {
        verifiedPayload = server.kms.security.verifyJWT(token, keyPair.publicKey, 'RS256');
        if (!verifiedPayload) {
            console.warn(`[SECURITY WARNING] Blocked forged token attempt on clientId: ${clientId || payload.clientId}`);
            return {};
        }
    }

    // Determine target clientId from parameters or JWT payload
    const activeClientId = clientId || payload.clientId;

    // 3. Read the current client session from DB for each token check.
    const session = activeClientId
        ? await read(payload?.organizationId || organizationId, activeClientId, host)
        : null;

    // Active session match found
    if (session && currentTime < session.expires && session.token === token) {
        return { userId: session.userId, expires: session.expires };
    }

    // When DB is available, the client record is authoritative for session tokens.
    // Do not accept an old signed token after its stored session was replaced or cleared.
    if (server?.db && activeClientId) return {};

    // 4. JWT Payload Fallback: Return userId directly from the decoded payload
    if (verifiedPayload && payload.userId) {
        return {
            userId: payload.userId,
            expires: payload.exp ? (payload.exp * 1000) : (currentTime + tokenExpiration * 60 * 1000)
        };
    }

    return {};
}

// Export the API directly as a flat default object manifest
const authenticate = {
    init,
    createKeyPair,
    deleteKeyPair,
    encodeToken,
    decodeToken,
    read
};

export default authenticate;

/**
 * A high-performance, zero-dependency ESM session management and authentication engine using native RS256 asymmetric cryptography, ephemeral 2048-bit RSA keypair rotation, and reactive database state synchronization.
 *
 * @module authenticate
 * @environment server
 */
