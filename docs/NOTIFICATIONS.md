# Developer-owned notification adapters (candidate)

The notify send command accepts a small operator-authored event JSON and
an external owner-only configuration. Without --send it validates locally.
No Toolip account, central endpoint or maintainer credential is required.

Example event:

```json
{
  "schema": "toolip.dev/notification/v1",
  "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "kind": "critical-introduced",
  "createdAt": "2026-12-02T10:00:00.000Z",
  "count": 3
}
```

Configuration fields: version (1), provider (slack, teams or webhook),
target (the adopter's HTTPS endpoint), targetId (stable operator-defined
identifier), allowedHosts (explicit hostnames), allowedKinds, ledgerDirectory
(an external owner-only directory), and for webhook signingKey (external
32-byte hex key file) plus signingKeyId. Do not put endpoints or key material
in source code, logs, shell arguments, or report artifacts.

Invoke toolip notify send /operator/event.json --config /operator/target.json
--path /project to validate; explicitly add --send for network delivery.
Events are summary-only and must be produced by a trusted event orchestrator,
not inferred from an untrusted project's claims. The generic webhook signs
the UTF-8 timestamp, event ID, key ID and exact body separated by newlines.
Recipients must verify the signature, timestamp and idempotency key.
An operator-controlled persistent claim prevents repeat delivery after an
ambiguous result. HTTP requests have a deadline and do not follow redirects.
Ambiguous delivery is reported, not retried automatically. Live provider
acceptance, automatic trusted event generation, rate-limit handling and
a complete key rotation/retention lifecycle remain separate work.
