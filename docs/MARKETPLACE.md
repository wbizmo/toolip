# GitHub Marketplace

Toolip has two separate products: **Toolip Security**, the existing GitHub App
backed by the deployed runtime, and **Toolip Security Policy**, the composite
GitHub Action. The App provides automated reviews and checks through a
controlled hosted pilot; public onboarding follows Batch 20 qualification.
The Action runs independently in a repository workflow.

## Toolip Security Policy Action

Toolip Security Policy evaluates repository policy and exports redacted SARIF. The root [action metadata](../action.yml) defines its inputs, runtime and branding.

## Listing

- Name: Toolip Security Policy
- Description: Scan repository security policy and export redacted SARIF reports.
- Primary category: Security
- Secondary category: Code quality, if available
- Branding: Feather icon on a black background
- Release title and tag: Toolip v3.2.1 / v3.2.1

## Release publication procedure

1. Merge the reviewed source and complete the protected `github-release.yml` workflow using [RELEASING.md](../RELEASING.md).
2. Open the approved v3.2.1 release on GitHub. Use its existing tag and assets; do not create a second release or replace assets.
3. Open the release's Marketplace publication settings and select **Publish this Action to the GitHub Marketplace** when GitHub offers the option. Accept the Developer Agreement if prompted.
4. Resolve metadata validation messages and select the categories above.
5. Complete Marketplace publication using the existing approved release. If GitHub does not offer the option for that release, resolve the listing eligibility before proceeding.
6. Verify the listing name, icon, version, README and installation example.

[GitHub's publishing guide](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace) describes eligibility and the release flow. GitHub Actions use a supported Feather icon, not a custom image; the Toolip logo appears in the README.

The v3.2.1 release was updated with Marketplace publication selected on December 13, 2026. Use the immutable release reference in workflows; the [public Marketplace listing](https://github.com/marketplace/actions/toolip-security-policy) was independently retrieved and identified v3.2.1 as latest, under Security and Code quality.

This listing is for the composite Action, not the separate managed GitHub App. Use [GitHub App setup](GITHUB-APP.md) for installation-scoped review runners.

## Publish Toolip Security (GitHub App)

Reuse the existing App registration and hosted runtime. Review the remaining
public beta requirements in [Batch 20](https://github.com/wbizmo/toolip/issues/157)
and the [App guide](GITHUB-APP.md). Confirm authorized repository selection,
least-privilege permissions, privacy policy, support, quotas, deletion,
tenant separation and live onboarding/uninstall evidence. Complete the free
App listing from its own Marketplace settings only after owner approval.
Do not create a second App or publish the Action as a substitute.
