# Homebrew distribution

The [Toolip Homebrew tap](https://github.com/wbizmo/homebrew-tap) hosts the formula generator for signed, immutable release assets.

Once the formula is published:

```sh
brew install wbizmo/tap/toolip
toolip self-test
```

The formula targets macOS and Linux on x64 and arm64. It binds each archive to the release version, source commit, digest and attestation. See [distribution](DISTRIBUTION.md) for npm installation and [release validation](RELEASE-VALIDATION.md) for platform qualification.
