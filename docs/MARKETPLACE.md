# Publish the GitHub Action

Toolip Security Policy evaluates repository policy and exports redacted SARIF. The root [action metadata](../action.yml) defines its inputs, runtime and branding.

## Listing

- Name: Toolip Security Policy
- Description: Scan repository security policy and export redacted SARIF reports.
- Primary category: Security
- Secondary category: Code quality, if available
- Branding: Feather icon on a black background
- Release title and tag: Toolip v3.2.1 / v3.2.1

## Publish

1. Merge the reviewed release source and verify the immutable release commit, package and assets using [RELEASING.md](../RELEASING.md).
2. Open the repository's root `action.yml` on GitHub and select **Draft a release**.
3. Select **Publish this Action to the GitHub Marketplace**. Accept the Developer Agreement if GitHub prompts the repository owner.
4. Resolve metadata validation messages, select categories and choose the exact approved release commit/tag.
5. Add the release notes and approved release assets. Publish using the GitHub account's two-factor authentication.
6. Open the Marketplace listing and verify its name, icon, version, README and installation example.

[GitHub's publishing guide](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace) describes eligibility and the release flow. GitHub Actions use a supported Feather icon, not a custom image; the Toolip logo appears in the README.

This listing is for the composite Action, not the separate managed GitHub App. Use [GitHub App setup](GITHUB-APP.md) for installation-scoped review runners.
