# DigiBank — Pseudocode (Deliverable D1)

## 1. The Secure Command Pipeline (Template Method)

This is the single, mandatory path every state-changing command follows. The order is fixed
and cannot be overridden by a concrete command.

```
FUNCTION handle(request):                       # TEMPLATE METHOD (final)
    subject  <- request.token.subject OR "ANONYMOUS"
    start    <- now()

    # STEP 1 — DoS / availability defence
    IF NOT rateLimiter.allow(subject, this.isCritical()):
        audit(subject, action, "DENIED_RATE_LIMIT")
        publish(RATE_LIMIT_EXCEEDED)
        RAISE AccessDenied("rate limit")

    # STEP 2 — Injection defence (whitelist, fail-closed)
    TRY this.validate(request.params)
    CATCH ValidationError e:
        audit(subject, action, "DENIED_VALIDATION")
        publish(VALIDATION_FAILURE); RAISE e

    # STEP 3 — Authorization (RBAC + capability) → blocks priv-esc & Confused Deputy
    IF request.token IS NULL OR request.token.expired():
        RAISE AccessDenied("session invalid")
    IF NOT request.token.holds(this.requiredCapability()):
        audit(subject, action, "DENIED_NO_CAPABILITY")
        publish(AUTHORIZATION_DENIED); RAISE AccessDenied

    # STEP 4 — Authenticity (HMAC over canonical form)
    canonical <- subject | action | this.canonicalParams(request) | nonce | issuedAt
    IF NOT HMAC_verify(token.sessionKey, canonical, request.signature):
        audit(subject, action, "DENIED_BAD_SIGNATURE")
        publish(SIGNATURE_INVALID); RAISE AccessDenied

    # STEP 5 — Replay defence (nonce freshness)
    IF NOT nonceRegistry.consume(request.nonce, request.issuedAt):
        audit(subject, action, "DENIED_REPLAY")
        publish(REPLAY_DETECTED); RAISE AccessDenied

    # STEP 6 — Execute the real effect (variable step)
    result <- this.doExecute(request)

    # STEP 7 & 8 — Non-repudiation + live monitoring
    audit(subject, action, "OK")
    publish(OPERATION_SUCCESS, latency = now() - start)
    RETURN result
```

## 2. Capability Token minting (Singleton SecurityGateway)

```
FUNCTION login(userId, password):               # SINGLETON entry point
    user <- auth.authenticate(userId, password)  # PBKDF2, constant-time compare
    IF user IS NULL:
        audit(userId, "LOGIN", "DENIED_BAD_CREDENTIALS")
        RAISE AccessDenied
    sessionKey <- secureRandom(32 bytes)
    token <- CapabilityToken(user.id, user.role,
                             user.role.capabilities,   # least-privilege snapshot
                             expiry = now()+30min, sessionKey)
    audit(userId, "LOGIN", "OK")
    RETURN token
```

## 3. Hash-chained Audit append (Non-repudiation)

```
FUNCTION append(subject, action, detail, outcome):
    index <- entries.size
    prev  <- (index == 0) ? GENESIS : entries.last.hash
    payload <- index | now() | subject | action | scrub(detail) | outcome | prev
    hash  <- SHA256(payload)                      # each entry commits to the previous
    entries.add(Entry(index, ..., prev, hash))
    RETURN entry

FUNCTION verifyIntegrity():                       # tamper detection
    prev <- GENESIS
    FOR each e IN entries:
        IF SHA256(recompute(e, prev)) != e.hash: RETURN false
        prev <- e.hash
    RETURN true
```

## 4. Sandboxed Crypto Adapter (Zero-Trust compartmentalization)

```
FUNCTION settle(asset, amount, address):          # ADAPTER + sandbox
    IF asset NOT IN {BTC, USDT}:        RAISE Security("asset not permitted")
    IF amount <= 0 OR amount > MAX:     RAISE Security("amount out of bounds")
    IF address NOT MATCH [A-Za-z0-9]{20,64}: RAISE Security("address rejected")
    # only fully-validated inputs ever reach the untrusted module
    ref <- untrustedGateway.rawSettle(asset | amount | address)
    IF ref NOT startsWith "EXT-REF-":   RAISE Security("malformed response")
    RETURN ref
```
