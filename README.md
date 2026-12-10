# CoCreate Authenticate

Authenticate validates tenant-scoped credentials from the `keys` collection. User IDs identify user key records through their `userId` field; the key record's `uuid` remains its independent database ID.

```js
const payload = { organizationId, host, userId, clientId };
await server.authenticate.execute(payload, token, socket);
// payload.authenticated is true only after validation and any required consumption.
// A verified user identity is returned as payload.userId.
// A validated credential exchange is returned as payload.apiKey.
```

User sessions are stored at `key.clients[clientId].session`. Authenticate queries `{ type: "user", userId }`, selects that client session, checks expiration and verifies the stored token with KMS. It does not compare `userId` with the key record's `uuid`.

Standalone credentials use `type: "token"` in the same collection. A server token can be scoped by `serverId`; optional `userId`, `clientId` and `clusterId` constraints must also match when defined. A token record includes its stored token verifier and expiration, and may include `once: true` or an associated `apiKey`.

Reusable tokens remain stored. A single-use standalone token is deleted by a conditional database operation before authentication succeeds. A single-use user session removes only the matching `clients[clientId].session`; other clients' sessions remain intact. Authenticate fails closed if conditional consumption does not remove or update exactly one matching record.

When a credential record defines `apiKey`, Authenticate validates that key against an active `type: "apiKey"` record before returning it. The API key is returned only on the caller's payload/socket connection. Consumers must keep it out of distributed application payloads and logs. Credentials without an associated API key authenticate without exchanging one.

Authentication establishes identity or validates a credential; it does not grant authorization. Consumers continue to apply Authorize policies independently. HTTP and Socket Server pass the token separately from the payload, and Socket Server retains expiration checks for established user sessions.
