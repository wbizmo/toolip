# Toolip JetBrains integration

Scan source and inspect pull request security from IntelliJ Platform IDEs (build 253, Java 21). Build the plugin with Gradle 9.2.1 and JDK 21 using `gradle buildPlugin verifyPluginStructure`.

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

## Distribution

The IntelliJ 2025.3.3 plugin ZIP passed Linux build and structure checks.
In a compatible IDE, open Settings > Plugins > gear menu > Install Plugin
from Disk, select the verified ZIP and restart when prompted. Upgrade using
a newer verified ZIP; disable or uninstall the plugin from the Installed
plugins tab. Marketplace signing and interactive installed-host verification
remain separate qualification steps. See [release validation](../../docs/RELEASE-VALIDATION.md).

## License

The v3.2.1 integration is distributed under PolyForm Noncommercial 1.0.0. Earlier MIT grants remain valid. See the included license notices and [commercial licensing](../../COMMERCIAL-LICENSING.md).
