# Homebrew distribution

Install Toolip from the [Homebrew tap](https://github.com/wbizmo/homebrew-tap) after the formula is published:

```sh
brew install wbizmo/tap/toolip
toolip self-test
```

The formula installs the verified macOS or Linux runtime bundle for your architecture. The tap supports x64 and arm64 release assets. The formula pins each versioned download URL and SHA-256. Before generating the formula, the tap workflow independently verifies the release commit and each archive's provenance. Homebrew checks the pinned archive checksum during installation.

## Upgrade and remove

```sh
brew update
brew upgrade toolip
toolip --version
toolip self-test
brew uninstall toolip
```

The tap formula is activated only after the matching immutable release assets and their attestations exist. The native formula matrix verifies installation, offline scanning and removal.

See [installation](DISTRIBUTION.md) and [release validation](RELEASE-VALIDATION.md).
