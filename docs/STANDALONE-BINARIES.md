# Portable and standalone distribution

Install the npm CLI with a supported Node.js runtime, or choose a portable archive from GitHub Releases when available. See [installation](DISTRIBUTION.md).

Portable bundles package the Node runtime and Toolip CLI together. Use the architecture-specific archive and verify its checksum and provenance against the release evidence. The Unix and Windows installer tools are in [integrations/distribution](../integrations/distribution).

Portable bundles retain the Node module layout, runtime guard and worker entrypoints. See [release validation](RELEASE-VALIDATION.md) for supported artifact and platform evidence.
