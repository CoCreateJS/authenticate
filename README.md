# CoCreate Authenticate

Authenticate resolves sessions stored on user identity records in the `keys` array. It does not issue tokens or maintain signing keys.

```js
const payload = { organizationId, host, userId, clientId, execute: 'db.object.read' };
await server.authenticate.execute(payload, token, socket);
// The same payload is returned. payload.userId exists only when the session is valid.
// When supplied, socket.userId and socket.expires are established on success.
```

Authenticate is stateless and read-only. It captures and removes the supplied `userId` before validation, reads the user key from CoCreateDB, and validates the hashed token and session expiration with KMS. Invalid, missing, and expired sessions leave the payload without `userId`; expired records remain stored until replaced or removed. HTTP consumers authenticate each request independently. Socket Server retains expiration checks for established connections.

Users creates opaque tokens with `server.kms.security.generateApiKey()`, stores only `hashedKey` at `clients[clientId].session.token`, and returns the raw token after persistence succeeds. Expiration is stored as an ISO date at `clients[clientId].session.expires`. Replacing or removing one client session leaves other client sessions intact.

Sessions formerly stored on client records are not trusted or migrated. Those clients must authenticate again. The independent `clients` array continues to represent runtime clients and is not an authentication session store.
