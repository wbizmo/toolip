# Batch 18 development candidate

This is not release acceptance. Deterministic scanner results and the encrypted local vault remain authoritative.

## Assistant

`toolip explain <finding> --report report.json --project-root .` selects one finding in a bounded local report. `suggest-fix` requires `--dry-run`. Both work without a model. An operator-run local Ollama process is optional via `--local-model NAME --allow-local-model`. Default model payload contains only controlled category, severity and intent. An explicit `--source-line N` on suggest-fix authorizes one bounded source line from the selected finding location to the local process. Set TOOLIP_LOCAL_MODEL_NETWORK_ISOLATED=1 only after verifying Ollama has cloud disabled and outbound network blocked; this is an operator attestation, not daemon certification. Review the line for sensitive data first; redaction does not prove that all secrets have been identified. Symlink and out-of-project locations are rejected. A single-line proposal carries its original file hash and review/test steps. No automatic edit, execution, policy suppression or verified fix.

## Vault

Local encrypted storage remains the default. `toolip external-vault capabilities` describes provider-specific support:

- AWS Secrets Manager (commercial partition only): get, set existing version, native rotation request. Temporary credentials, explicit scoped ARN and caller-supplied idempotency ID for mutation. No account-wide list.
- HashiCorp Vault KV v2: get, list scoped metadata, positive-CAS merge PATCH (requires patch capability; preserves sibling fields). No native external credential rotation.
- 1Password Connect: get/list from operator-mapped dedicated vault; item titles must begin with the exact project/environment/ prefix. No unsupported mutation.

Every operation requires `--provider`, `--project`, `--env`, `--allow-network`, matching operator-set TOOLIP_VAULT_PROJECT and TOOLIP_VAULT_ENVIRONMENT, and TOOLIP_VAULT_CREDENTIAL_EXPIRES_AT within 24 hours. Actual token expiry, IAM and least-privilege policy must also be enforced by the provider. Credentials and origins are supplied by the operator, never loaded from scanned project files. AWS_REGION, TOOLIP_AWS_ACCOUNT, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN configure AWS; TOOLIP_AWS_SECRET_ARN pins the scoped mutation target. VAULT_ADDR, VAULT_TOKEN and TOOLIP_VAULT_MOUNT configure Vault. OP_CONNECT_HOST, OP_CONNECT_TOKEN, TOOLIP_OP_VAULT_ID and TOOLIP_OP_FIELD_ID configure Connect. Set requires `--confirm`, bounded piped UTF-8 value, and Vault `--cas` or AWS `--request-id`. Rotate requires `--confirm --request-id`; accepted is not completed. Mutation ambiguity is not retried blindly. Get explicitly returns the value; audit events contain only provider, operation, outcome and timestamp. No secret cache, fallback or values in argv. Provider-side audit retention and genuine provider acceptance remain independent.

## Advisory intelligence

`toolip advisory-enrich CVE-2024-1234 --online` sends validated public IDs only to GHSA/NVD. NVD metadata is not an exact package-manager match. Source claims remain separate. Signed enrichment snapshots use `--snapshot --snapshot-key-id` plus a signing key on refresh or trusted public key for offline verification. Offline data must be verified and fresh; a missing or unsigned snapshot fails before JSON output; stale entries in a valid signed snapshot produce incomplete JSON and exit 3. Neither contacts a provider. Optional `--package --ecosystem --package-version` compares exact local identities to supported strict comparator claims for all six ecosystems (stable numeric releases only), without transmitting those identities. Unsupported ranges, prereleases, ecosystems, and absence of a match remain unknown. The OSV scanner is unchanged except for the restricted unsigned-cache correction. Opt-in scanner reports link existing findings to a deduplicated public-ID source bundle. All-ecosystem independent differential qualification remains pending. Do not bundle or redistribute third-party feed data without its terms and attribution review.

## Privacy and complexity

`toolip privacy explain` is a partial egress inventory, not an OS network sandbox. Dependency-confusion lookups require explicit private-name consent; offline wins. Unverified persistent OSV cache entries cannot supply a clean result for withheld dependencies. New optional requests use explicit consent, fixed/operator-controlled destinations, no redirects, bounded body, response and deadline. External mutation is not retried. Report selection O(B+F) time and O(B) peak space with 8 MiB ceiling. Source line selection O(B) time/space up to 256 KiB. Enrichment O(I R) time/space under I<=16 and 2 MiB response limit, strict comparator evaluation bounded by 16 terms per claim. Vault operation O(R) time/space with 256 KiB response cap. Full per-command and distribution egress qualification, provider performance and acceptance remain pending.

Provider specifications:

- https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html
- https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutSecretValue.html
- https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_RotateSecret.html
- https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2
- https://developer.1password.com/docs/connect/api-reference/
- https://docs.github.com/en/rest/security-advisories/global-advisories
- https://nvd.nist.gov/developers/vulnerabilities

Signed report verification accepts the same bounded 64 MiB file ceiling as the report writer; canonical signature payloads retain the existing 32 MiB limit. NVD requests are spaced at least 6.1 seconds within each call (no automatic NVD retries). A snapshot write failure does not invalidate live advisory data.

For duplicate finding IDs use `--finding-file` with the exact report file; legacy relative report roots require `--report-root-base` with the original absolute working directory. Vault listing omits unsupported leaf names with a value-free count warning. A dispatched but unconfirmed mutation emits audit outcome `unknown`; an acknowledged AWS version lacking `AWSCURRENT` reports `version-not-current`. Credential expiry is checked before each attempt; only semantically read-only AWS GetSecretValue POSTs may retry. Optional enrichment uses the remaining scan deadline, with a reporting reserve and partial evidence retained when time expires.
