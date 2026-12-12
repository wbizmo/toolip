# Homebrew distribution

Install Toolip from the [Homebrew tap](https://github.com/wbizmo/homebrew-tap) after the formula is published:

```sh
brew install wbizmo/tap/toolip
toolip self-test
```

The formula installs the verified macOS or Linux runtime bundle for your architecture. The tap supports x64 and arm64 release assets. Maintainers generate the formula from the immutable GitHub release using the tap workflow and verify each archive's SHA-256 and provenance before publishing the formula.

See [installation](DISTRIBUTION.md) and [release validation](RELEASE-VALIDATION.md).
