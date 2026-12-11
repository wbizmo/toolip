import type { AnalysisCoverage, AnalysisState } from '../contracts/analysis.js';
import type { Finding, FindingSeverity } from '../contracts/finding.js';
import { redactSensitiveText, sanitizeOutput } from './safe-output.js';
import type { ReportEvidenceSignature } from './report-signature.js';
import type { NpmProvenanceVerification } from '../providers/npm/provenance.js';
import type { AdvisoryEvidenceBundle } from '../providers/intelligence/advisory-enrichment.js';

export type SerializedFinding = {
  id: string;
  title: string;
  severity: FindingSeverity;
  category: string;
  message: string;
  recommendation: string;
  file?: string;
  evidence?: string;
  advisoryEnrichmentId?: string;
};

/** @deprecated Use Finding internally. This alias exists only for report-shape compatibility. */
export type ToolipFinding = SerializedFinding;

export type PolicyReportEvidence = {
  schema: 'toolip.dev/policy-evidence/v1';
  decision: 'pass' | 'fail' | 'incomplete' | 'misconfigured' | 'error';
  policySha256: string;
  scope: 'captured-project';
  organizationTrusted: boolean;
  ruleSets: string[];
  suppressed: number;
};

export type ToolipReport = {
  tool: 'toolip';
  version: string;
  command: string;
  generatedAt: string;
  root: string;
  summary: {
    totalFindings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: SerializedFinding[];
  advisoryEnrichment?: AdvisoryEvidenceBundle;
  /**
   * Completeness of the analysis behind this report. When present and not
   * `complete`, an empty findings list is NOT an all-clear.
   */
  analysis?: {
    state: AnalysisState;
    reasons: string[];
    /** Canonical totals for enumerated dependency and file inputs. */
    coverage?: AnalysisCoverage;
  };
  /** Signed analyzer extensions and their truthful coverage state. */
  analyzerPlugins?: Array<{
    id: string;
    sha256: string;
    keyId: string;
    state: AnalysisState;
    findings: number;
  }>;
  /** Exact npm provenance results when verification was explicitly configured. */
  npmProvenance?: NpmProvenanceVerification[];
  /** Present only when this exact report has a verifiable signed attestation. */
  evidenceSignature?: ReportEvidenceSignature;
  policyEvidence?: PolicyReportEvidence;
};

/** Serializes a finding through the legacy, secret-safe report contract. */
export function serializeFinding(finding: Finding): SerializedFinding {
  return sanitizeOutput({
    id: finding.id,
    title: finding.title,
    severity: finding.severity,
    category: finding.category,
    message: redactSensitiveText(finding.message),
    recommendation: redactSensitiveText(
      finding.remediation?.summary ??
        'Review this finding and apply an appropriate mitigation.'
    ),
    file: finding.location?.file,
    ...(typeof finding.metadata?.advisoryEnrichmentId === 'string'
      ? { advisoryEnrichmentId: finding.metadata.advisoryEnrichmentId }
      : {}),
    evidence: finding.evidence?.[0]?.summary
      ? redactSensitiveText(finding.evidence[0].summary)
      : undefined
  });
}

/** Builds a sanitized report for every downstream output format. */
export function createReport(input: {
  version: string;
  command: string;
  root: string;
  findings: Finding[];
  advisoryEnrichment?: AdvisoryEvidenceBundle;
  analysis?: ToolipReport['analysis'];
  analyzerPlugins?: Array<{
    id: string;
    sha256: string;
    keyId: string;
    state: AnalysisState;
    findings: number;
  }>;
  npmProvenance?: NpmProvenanceVerification[];
}): ToolipReport {
  return sanitizeOutput({
    tool: 'toolip',
    version: input.version,
    command: input.command,
    generatedAt: new Date().toISOString(),
    root: input.root,
    summary: summarizeFindings(input.findings),
    findings: input.findings.map(serializeFinding),
    ...(input.advisoryEnrichment
      ? { advisoryEnrichment: input.advisoryEnrichment }
      : {}),
    ...(input.analysis ? { analysis: input.analysis } : {}),
    ...(input.analyzerPlugins
      ? { analyzerPlugins: input.analyzerPlugins }
      : {}),
    ...(input.npmProvenance ? { npmProvenance: input.npmProvenance } : {})
  });
}

/** Counts findings by canonical severity for the report summary. */
export function summarizeFindings(
  findings: Pick<Finding, 'severity'>[]
): ToolipReport['summary'] {
  return findings.reduce<ToolipReport['summary']>(
    (summary, finding) => {
      summary.totalFindings += 1;
      summary[finding.severity] += 1;
      return summary;
    },
    {
      totalFindings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0
    }
  );
}
