# CoCreate Authenticate

Authenticate validates tenant-scoped credentials from the `keys` collection. User IDs identify user key records through their `userId` field; the key record's `uuid` remains its independent database ID.

```js
const payload = { organizationId, host, userId, clientId };
await server.authenticate.execute(payload, token, socket);
// payload.authenticated is true only after validation and any required consumption.
// A verified user identity is returned as payload.userId.
```

User sessions are stored at `key.clients[clientId].session`. Authenticate queries `{ type: "user", userId }`, selects that client session, checks expiration and verifies the stored token with KMS. It does not compare `userId` with the key record's `uuid`.

Standalone credentials use `type: "token"` in the same collection. A server token can be scoped by `serverId`; optional `userId`, `clientId` and `clusterId` constraints must also match when defined. A token record includes its stored token verifier and expiration, and may include `once: true`.

Reusable tokens remain stored. A single-use standalone token is deleted by a conditional database operation before authentication succeeds. A single-use user session removes only the matching `clients[clientId].session`; other clients' sessions remain intact. Authenticate fails closed if conditional consumption does not remove or update exactly one matching record.

`execute()` also removes stored user sessions when the payload has `session.status: false`. Client scope removes one client's session; user scope removes all stored client sessions for that user:

```js
await server.authenticate.execute({
    organizationId,
    host,
    clientId,
    userId,
    session: { scope: "client", status: false }
});
```

Authenticate updates the stored key session only. The caller remains responsible for authorization and any live transport state.

Authentication establishes identity or validates a credential; it does not grant authorization. Consumers continue to apply Authorize policies independently. HTTP and Socket Server pass the token separately from the payload, and Socket Server retains expiration checks for established user sessions.

## Client session

The browser entry point stores the session token and identity with CoCreate Config, and mirrors them to `token`, `userId`, and `clientId` cookies for the Socket handshake. The cookies are JavaScript-readable and are not `HttpOnly`.

```js
import Authenticate from "@cocreate/authenticate";

Authenticate.init();
Authenticate.setSession({ token, userId, clientId });
const currentSession = Authenticate.getSession();
Authenticate.clearSession();
```

Transport clients can call `getSession()` when they need credentials. They do not own session persistence.
