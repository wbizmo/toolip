# Shared CI policy adapter (candidate)

Refs #71 and #72. This component is a candidate, not an accepted provider integration.

The adapter uses the existing Toolip `policy check` CLI and its sanitized SARIF output. No package installation or target script execution is performed by the adapter. Provision the exact verified Toolip artifact and this adapter from an operator-controlled immutable revision before inspecting a target checkout. Use a read-only, isolated Linux runner without credentials, outbound networking or untrusted jobs; `--offline` is not an operating-system firewall. The runner's OS, Node binary, adapter directory, CLI directory, and artifact parent directory must be trusted. Do not allow a target-controlled pipeline to modify them or execute the adapter with a target-controlled Node environment. The checkout must be an immutable snapshot of the intended commit, including its repository policy file. This adapter does not establish commit or policy trust by itself.

```sh
node /trusted/toolip/integrations/ci/run-policy.mjs \
  /trusted/toolip/dist/src/index.js \
  /runner/target \
  /runner/artifacts/toolip \
  120000
```

All three paths must be absolute. The artifact parent must exist, the output directory must not exist, and neither the CLI nor output directory may resolve inside the target. The target must not be nested inside the output. The timeout is 1,000–600,000 ms (the subprocess receives a further 1,000 ms to terminate). The adapter runs with an isolated temporary HOME and a minimal environment. It does not forward CI tokens, Node options, npm or Git configuration. It does not request network access. Install and attest the CLI separately on supported Node versions before running it. The policy file is `.toolip/policy.yaml`, the severity threshold is high, and analysis is offline. Immutable commit selection remains the responsibility of the protected orchestrator; do not treat a repository-authored policy as organization authorization. The protected organization mode requires all five options below after the timeout, and always adds the scanner's --require-organization-policy flag. Provision the files and expected canonical signed-envelope payload SHA-256 from operator-controlled storage outside the target and output directories. The digest is the verified organization payload digest, not the raw envelope file hash. Do not source it from the scanned repository. Signer ID, issuer and digest must all match the CLI's verified policy evidence; missing or mismatched evidence fails closed.

Artifacts: `status.json` (fixed status vocabulary, never raw stdout or stderr) and `toolip.sarif` (only when the tool-generated report and policy decision agree). The adapter preserves exit 0 for a complete passing policy, 2 for findings causing policy failure, 3 for incomplete analysis or interrupted execution, and 1 for invalid configuration or inconsistent evidence. Missing/malformed reports, stale output directories, digest mismatches and incomplete passing claims are not accepted. It checks the SARIF invocation, not the entire SARIF schema or signature. A policy pass is not proof of no vulnerabilities. Report paths and findings may still be sensitive, so artifacts require private access and retention controls. Do not upload the temporary HOME or raw output.

For GitLab, Azure Pipelines and Bitbucket, run the command as a blocking step in an operator-controlled protected orchestration pipeline and retain the two artifacts even on failure where the provider permits it. Do not add `|| true`, `allow_failure`, or `continueOnError`. Keep the artifacts outside the scanned checkout and restrict upload permissions. Do not declare this SARIF a GitLab native SAST or dependency-scanning report; those use different schemas and require an explicit mapping and provider validation. Do not grant write-capable MR/PR tokens to fork jobs.

Complexity: wrapper-only processing is O(B) time and O(B) peak space for bounded child output and report bytes B, not including scanner resource use. Each buffered stream and SARIF file is capped at 16 MiB; the JSON parse and output copies add memory overhead. The subprocess has a deadline, but the orchestrator must also cap the entire job/process tree, memory, network and disk. The adapter is Linux/POSIX-oriented; Windows is explicitly refused.

## Focused local test

```sh
node --test tests/ci-run-policy.test.mjs
```

The fixtures simulate the Toolip CLI contract; they do not prove actual packed-CLI compatibility or GitLab/Azure/Bitbucket execution. Remaining work: integrate signed organization policy, add provider-owned templates and immutable commit bindings, validate native GitLab report schemas, perform live provider and packed CLI acceptance, verify full repository CI and review.

## Protected organization policy

```sh
node /trusted/toolip/integrations/ci/run-policy.mjs \
  /trusted/toolip/dist/src/index.js /runner/target /runner/artifacts/toolip 120000 \
  --organization-policy /trusted/policy/org.json \
  --organization-policy-public-key /trusted/policy/org.pub \
  --organization-policy-key-id org-key \
  --organization-policy-issuer example/org \
  --organization-policy-sha256 "$EXPECTED_ORG_PAYLOAD_SHA256"
```

The orchestrator must supply a signed organization profile with the approved explicit rule sets, coverage and severity; it must protect the profile, key, digest and scanner against repository writes. The status JSON distinguishes verified organization evidence from a local-only run. A verified signature does not independently establish trusted checkout provenance or provider acceptance.
