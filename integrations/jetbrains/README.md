# Toolip JetBrains integration

Target IntelliJ Platform build 253 / Java 21. With trusted Gradle 9.2.1 and
JDK 21, run gradle buildPlugin verifyPluginStructure. Searchable settings
index generation is disabled because configuration is through explicit actions.
The plugin uses the same local versioned analyzer protocol as VS Code.

In a trusted project, Tools > Configure Toolip Local Analyzer selects verified
absolute Node and CLI paths outside the project. Optional comma-separated rule
IDs hide only IDE annotations; this is a display filter, not a policy suppression,
and never changes scanner evidence. No workspace settings, arbitrary commands,
automatic fixes, or telemetry are accepted. Unsaved buffer diagnostics have
bounded workers, deadlines and stale-revision checks. Truncated diagnostics are
identified; editor results do not establish a whole-project policy pass.

Tools > Inspect Toolip PR Context accepts exact local base and head SHAs,
runs read-only offline PR analysis and displays bounded counts. No remote fetch
or PR write occurs. Tools > Verify Toolip Policy Evidence requires independently
trusted key, report and exact subject pins; the existing CLI verifies the
signed evidence. No pass is inferred from editor findings. Signed policy
exceptions remain explicit in the existing Toolip policy workflow.

The IntelliJ 2025.3.3 SDK candidate ZIP and structure checks passed in Linux
validation. Marketplace signing, actual installed IDE host behavior and
cross-platform verification remain separate from this build.

## License

The v3.2.1 integration is distributed under PolyForm Noncommercial 1.0.0. Earlier MIT grants remain valid. See the included license notices and [commercial licensing](../../COMMERCIAL-LICENSING.md).
