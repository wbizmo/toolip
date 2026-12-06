# Distribution engineering (candidate)

Do not distribute candidate assets as official releases. Batch 19 release
approval and authenticated artifact provenance remain mandatory.

The bundled runtime experiment preserves the existing Node guard and CLI
module layout instead of changing it for Bun. scripts/build-runtime-bundle.mjs
accepts an independently authenticated, supported patched Node binary and its
official license. It installs only production dependencies with scripts
disabled, packages the CLI, emits file hashes and checks the version.
The builder must be trusted and match the target platform.

On 2026-12-02 Linux x64 with Node 24.22.3, a portable bundle using the official
Node archive checked against Node's HTTPS-published SHA-256 list passed
version and self-test without Node on PATH. This was a feasibility run,
not independently signed release provenance. A directory-based bundle is
not a single-file native executable. macOS/Windows and other architectures
remain unqualified.

The Unix installer at integrations/distribution/install.sh takes a local
archive, separately authenticated SHA-256, exact version and new absolute
user-owned destination. It requires Python 3 for bounded extraction;
does not download or execute the installed artifact, use sudo, or edit PATH.
Review the script first; never trust a digest merely because it accompanies
an untrusted download. The installer rejects tampering, traversal, duplicate
paths, links and unsupported special files. Four fixture tests passed and
a real Linux bundle installation passed version and self-test.

Download only immutable owner-approved assets after final release. Obtain
the expected digest through authenticated release evidence, not an arbitrary
URL. Keep versioned directories for rollback and uninstall by removing the
specific versioned directory you installed. No official installer endpoint,
published Homebrew formula, OCI image or Windows installer is claimed.

## Additional candidate distribution paths

- Homebrew: the existing wbizmo/homebrew-tap has a verified formula-generator
  draft PR. Formula activation requires all four immutable, attested released
  assets. No fabricated checksum or candidate formula is published.
- Windows: integrations/distribution/install.ps1 verifies a separately
  authenticated ZIP digest before bounded extraction, refuses path traversal,
  links, Windows reserved names, case collisions and existing destinations.
  Use a private user-owned installation directory. The real PowerShell 7.7
  runtime on Linux passed six archive-contract cases, not native Windows OS
  qualification.
- OCI: prepare-oci-context.sh authenticates the local architecture-specific
  runtime archives, validates ELF architecture, normalizes read-only modes and
  creates a build-only context. build-oci.sh requires both amd64 and arm64
  verified contexts and builds a local multi-platform OCI archive with SBOM
  and provenance using buildx; it never publishes. The pinned SCM base includes
  Git and CA roots for CLI feature parity, rather than using a smaller image
  that silently omits Git audit capabilities. Run approved digest-pinned images
  with --network none --read-only --cap-drop ALL --security-opt no-new-privileges,
  a read-only repository mount at /workspace, and a bounded writable tmpfs
  at /tmp. A fixture amd64 OCI archive built with BuildKit; multiarchitecture
  execution, signed release attestations and SBOM review are release gates.

## Distribution license

The v3.2.1 templates describe PolyForm Noncommercial 1.0.0. Use these templates only for the authorized v3.2.1 release; reproduce earlier MIT distributions from their original release source and metadata. Portable bundles include the applicable Toolip license and historical MIT notice; the bundled Node runtime retains its own license. See the [commercial licensing guide](../COMMERCIAL-LICENSING.md).
