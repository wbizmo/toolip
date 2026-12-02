# Homebrew distribution

The existing public tap is https://github.com/wbizmo/homebrew-tap.
Its release-only generator validates exact stable immutable release identity,
source commit, asset digest and artifact attestation for macOS x64/arm64 and
Linux x64/arm64. Review and merge the generated formula only after approved
release assets exist, then run brew style, brew audit, installation, self-test,
offline scan, upgrade and uninstall qualification on supported platforms.
The intended command after formula activation is brew install wbizmo/tap/toolip.
Do not advertise it as available before release approval.
