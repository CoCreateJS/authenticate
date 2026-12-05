# CoCreate Authenticate

Authenticate resolves sessions stored on user identity records in the `keys` array. It does not issue tokens or maintain signing keys.

```js
const session = await server.authenticate.read({
  organizationId, // trusted runtime context
  host,            // trusted runtime context
  userId,
  clientId,
  token
});
// { userId, expires } when valid; {} when missing, expired, revoked, or invalid.
```

Users creates opaque tokens with `server.kms.security.generateApiKey()`, stores only `hashedKey` at `clients[clientId].session.token`, and returns the raw token after persistence succeeds. Expiration is stored as an ISO date at `clients[clientId].session.expires`. Authenticate reads the user key and validates the hash and stored expiration on every request, so session replacement and revocation are effective across workers.

Sessions formerly stored on client records are not trusted or migrated. Those clients must authenticate again. The independent `clients` array continues to represent runtime clients and is not an authentication session store.
