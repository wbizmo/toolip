# Portable and standalone distribution

Install the npm CLI using a supported patched Node.js runtime, or use a verified portable release archive when one is published. See [installation](DISTRIBUTION.md).

Portable bundles package the Node runtime and Toolip CLI together. Use the architecture-specific archive and verify its checksum and provenance against the release evidence. The Unix and Windows installer tools are in [integrations/distribution](../integrations/distribution).

A single-file Bun experiment on December 2, 2026 could not resolve package metadata in its virtual filesystem. The supported bundle design retains the Node module layout, runtime guard and worker entrypoints. See [release validation](RELEASE-VALIDATION.md) for supported artifact and platform evidence.
