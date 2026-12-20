import { getAllRules } from '../detectors/index.js';
import type { Finding, RuleDefinition, ScanResult, Severity } from '../types.js';

type SarifLevel = 'error' | 'warning' | 'note';

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: SarifLevel };
  properties: {
    tags: string[];
    'security-severity': string;
  };
}

interface SarifResultItem {
  ruleId: string;
  level: SarifLevel;
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: {
        startLine: number;
        startColumn: number;
        endColumn?: number;
      };
    };
  }>;
  partialFingerprints: {
    primaryLocationLineHash: string;
  };
}

interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResultItem[];
  }>;
}

function severityToSarifLevel(severity: Severity): SarifLevel {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'note';
  }
}

function severityToSecurityScore(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '8.0';
    case 'medium':
      return '5.5';
    case 'low':
      return '3.0';
  }
}

function toPascalCase(input: string): string {
  const words = input
    .replace(/[^A-Za-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((word) => word.length > 0);

  if (words.length === 0) {
    return 'AgentGuardRule';
  }

  return words
    .map((word) => {
      const first = word.charAt(0).toUpperCase();
      const rest = word.slice(1);
      return `${first}${rest}`;
    })
    .join('');
}

function normalizeSarifUri(filePath: string): string {
  const posix = filePath.replace(/\\/g, '/').replace(/^(\.\/)+/, '');
  return posix.length > 0 ? posix : '.';
}

function buildSarifRule(rule: RuleDefinition): SarifRule {
  const tags = ['security', 'secrets', 'ai-agents'];
  if (rule.cwe) {
    tags.push(rule.cwe);
  }
  return {
    id: rule.id,
    name: toPascalCase(rule.name),
    shortDescription: { text: rule.name },
    fullDescription: { text: rule.description },
    help: { text: rule.remediation },
    defaultConfiguration: { level: severityToSarifLevel(rule.defaultSeverity) },
    properties: {
      tags,
      'security-severity': severityToSecurityScore(rule.defaultSeverity),
    },
  };
}

function buildSarifMessage(finding: Finding): string {
  const parts: string[] = [finding.message];
  if (finding.maskedMatch) {
    parts.push(`Match: ${finding.maskedMatch}.`);
  }
  if (finding.remediation) {
    parts.push(finding.remediation);
  }
  return parts.join(' ');
}

function buildSarifResult(finding: Finding): SarifResultItem {
  const startLine = Math.max(1, finding.line);
  const startColumn = Math.max(1, finding.column);
  const region: { startLine: number; startColumn: number; endColumn?: number } = {
    startLine,
    startColumn,
  };
  if (finding.endColumn > startColumn) {
    region.endColumn = finding.endColumn;
  }

  return {
    ruleId: finding.ruleId,
    level: severityToSarifLevel(finding.severity),
    message: { text: buildSarifMessage(finding) },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: normalizeSarifUri(finding.file) },
          region,
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: finding.id,
    },
  };
}

export function formatSarif(result: ScanResult): string {
  const allRules = getAllRules();
  const sarif: SarifLog = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'agent-guard',
            version: result.version,
            informationUri: 'https://github.com/LostBee/agent-guard',
            rules: allRules.map(buildSarifRule),
          },
        },
        results: result.findings.map(buildSarifResult),
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}
