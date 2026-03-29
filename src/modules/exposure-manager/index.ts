/**
 * ExposureManagerModule — 12 MCP tools for vulnerability, identity,
 * session, and information exposures plus risk scoring, trends,
 * false-positive management, and filter rules.
 */

import { z } from 'zod';
import {
  type CapabilityModule,
  type ToolDef,
  textResult,
  formatTable,
} from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { VulnerabilityExposure, IdentityExposure, RiskScore } from '../../types/utem.js';

// ---------------------------------------------------------------------------
// Response shapes (kept local — only this module needs them)
// ---------------------------------------------------------------------------

interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

interface LeakedSession {
  id: string;
  session_type: string;
  source: string;
  status: string;
  discovered_at: string;
}

interface ExposureTrend {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

interface ThreatTrend {
  date: string;
  score: number;
  threats: number;
}

interface InformationExposure {
  id: string;
  type: string;
  source: string;
  severity: string;
  status: string;
  discovered_at: string;
}

interface FalsePositive {
  id: string;
  finding_id: string;
  reason: string;
  created_at: string;
  status: string;
}

interface FilterRule {
  id: string;
  criteria: string;
  action: string;
  created_at: string;
}

interface ExposureSummary {
  total_threats: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  categories: Record<string, number>;
}

// ---------------------------------------------------------------------------
// Tool schemas
// ---------------------------------------------------------------------------

const ListVulnerabilitiesSchema = z.object({
  severity: z.string().optional().describe('Filter by severity (critical, high, medium, low)'),
  status: z.string().optional().describe('Filter by status (open, resolved, mitigated)'),
  page: z.number().optional().default(1).describe('Page number (default 1)'),
  page_size: z.number().optional().default(20).describe('Items per page (default 20)'),
});

const GetVulnerabilitySchema = z.object({
  exposure_id: z.string().describe('Unique vulnerability exposure ID'),
});

const PaginationSchema = z.object({
  page: z.number().optional().default(1).describe('Page number (default 1)'),
  page_size: z.number().optional().default(20).describe('Items per page (default 20)'),
});

const ExposureTrendsSchema = z.object({
  period: z
    .enum(['7d', '30d', '90d'])
    .optional()
    .describe('Time period for trend data (7d, 30d, 90d)'),
});

const MarkFalsePositiveSchema = z.object({
  finding_id: z.string().describe('ID of the finding to mark as false positive'),
  reason: z.string().describe('Justification for marking as false positive'),
});

const CreateFilterRuleSchema = z.object({
  criteria: z.string().describe('Filter criteria expression'),
  action: z.string().describe('Action to take when criteria matches (suppress, tag, escalate)'),
});

const EmptySchema = z.object({});

// ---------------------------------------------------------------------------
// Module
// ---------------------------------------------------------------------------

export class ExposureManagerModule implements CapabilityModule {
  readonly name = 'exposure-manager';
  readonly description =
    'Manage vulnerability, identity, session, and information exposures. ' +
    'Risk scoring, trend analysis, false-positive management, and filter rules.';

  private client!: UtemApiClient;
  private _jobManager!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this._jobManager = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_list_vulnerabilities',
        title: 'List Vulnerabilities',
        description:
          'List vulnerability exposures with optional severity/status filters and pagination.',
        inputSchema: ListVulnerabilitiesSchema,
      },
      {
        name: 'utem_get_vulnerability',
        title: 'Get Vulnerability Detail',
        description: 'Get full details for a single vulnerability exposure by ID.',
        inputSchema: GetVulnerabilitySchema,
      },
      {
        name: 'utem_list_identity_exposures',
        title: 'List Identity Exposures',
        description: 'List compromised identity exposures (leaked credentials, emails).',
        inputSchema: PaginationSchema,
      },
      {
        name: 'utem_list_leaked_sessions',
        title: 'List Leaked Sessions',
        description: 'List leaked or hijacked session tokens discovered by UTEM.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_get_exposure_trends',
        title: 'Get Exposure Trends',
        description: 'Get exposure trend data over a time period (7d, 30d, 90d).',
        inputSchema: ExposureTrendsSchema,
      },
      {
        name: 'utem_get_risk_score',
        title: 'Get Risk Score',
        description:
          'Get the current Cyber Risk Index (CRI) score with contributing factors.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_get_threat_trends',
        title: 'Get Threat Trends',
        description: 'Get threat trend data showing risk scores and threat counts over time.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_list_information_exposures',
        title: 'List Information Exposures',
        description: 'List information-type exposures (data leaks, sensitive file exposure).',
        inputSchema: PaginationSchema,
      },
      {
        name: 'utem_mark_false_positive',
        title: 'Mark False Positive',
        description: 'Mark a finding as a false positive with a reason.',
        inputSchema: MarkFalsePositiveSchema,
      },
      {
        name: 'utem_list_false_positives',
        title: 'List False Positives',
        description: 'List all findings that have been marked as false positives.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_create_filter_rule',
        title: 'Create Filter Rule',
        description: 'Create a filter rule to automatically process matching findings.',
        inputSchema: CreateFilterRuleSchema,
      },
      {
        name: 'utem_get_exposure_summary',
        title: 'Get Exposure Summary',
        description:
          'Get a high-level exposure/threat summary with counts by severity and category.',
        inputSchema: EmptySchema,
      },
    ];
  }

  async handleToolCall(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    switch (toolName) {
      case 'utem_list_vulnerabilities':
        return this.listVulnerabilities(args);
      case 'utem_get_vulnerability':
        return this.getVulnerability(args);
      case 'utem_list_identity_exposures':
        return this.listIdentityExposures(args);
      case 'utem_list_leaked_sessions':
        return this.listLeakedSessions();
      case 'utem_get_exposure_trends':
        return this.getExposureTrends(args);
      case 'utem_get_risk_score':
        return this.getRiskScore();
      case 'utem_get_threat_trends':
        return this.getThreatTrends();
      case 'utem_list_information_exposures':
        return this.listInformationExposures(args);
      case 'utem_mark_false_positive':
        return this.markFalsePositive(args);
      case 'utem_list_false_positives':
        return this.listFalsePositives();
      case 'utem_create_filter_rule':
        return this.createFilterRule(args);
      case 'utem_get_exposure_summary':
        return this.getExposureSummary();
      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }

  // -----------------------------------------------------------------------
  // Tool implementations
  // -----------------------------------------------------------------------

  private async listVulnerabilities(args: Record<string, unknown>) {
    const { severity, status, page, page_size } = ListVulnerabilitiesSchema.parse(args);

    const params: Record<string, unknown> = { page, page_size };
    if (severity) params.severity = severity;
    if (status) params.status = status;

    const data = await this.client.get<PaginatedResponse<VulnerabilityExposure>>(
      '/api/v1/exposures/vulnerability',
      params,
    );

    if (!data.items.length) {
      return textResult('No vulnerability exposures found.');
    }

    const table = formatTable(
      ['ID', 'Title', 'Severity', 'CVSS', 'Status', 'Asset', 'Discovered'],
      data.items.map((v) => [
        v.id,
        v.title,
        v.severity,
        v.cvss_score ?? '-',
        v.status,
        v.asset ?? '-',
        v.discovered_at,
      ]),
    );

    return textResult(
      `## Vulnerability Exposures (page ${data.page}/${Math.ceil(data.total / data.page_size)})\n\n` +
        `**Total:** ${data.total}\n\n` +
        table,
    );
  }

  private async getVulnerability(args: Record<string, unknown>) {
    const { exposure_id } = GetVulnerabilitySchema.parse(args);

    const v = await this.client.get<VulnerabilityExposure>(
      `/api/v1/exposures/vulnerability/${exposure_id}`,
    );

    const lines = [
      `## Vulnerability: ${v.title}`,
      '',
      `| Field | Value |`,
      `| --- | --- |`,
      `| ID | ${v.id} |`,
      `| CVE | ${v.cve_id ?? '-'} |`,
      `| Severity | ${v.severity} |`,
      `| CVSS Score | ${v.cvss_score ?? '-'} |`,
      `| Status | ${v.status} |`,
      `| Asset | ${v.asset ?? '-'} |`,
      `| Discovered | ${v.discovered_at} |`,
    ];

    return textResult(lines.join('\n'));
  }

  private async listIdentityExposures(args: Record<string, unknown>) {
    const { page, page_size } = PaginationSchema.parse(args);

    const data = await this.client.get<PaginatedResponse<IdentityExposure>>(
      '/api/v1/exposures/identity',
      { page, page_size },
    );

    if (!data.items.length) {
      return textResult('No identity exposures found.');
    }

    const table = formatTable(
      ['ID', 'Email', 'Username', 'Source', 'Type', 'Discovered'],
      data.items.map((e) => [
        e.id,
        e.email ?? '-',
        e.username ?? '-',
        e.source,
        e.exposure_type,
        e.discovered_at,
      ]),
    );

    return textResult(
      `## Identity Exposures (page ${data.page}/${Math.ceil(data.total / data.page_size)})\n\n` +
        `**Total:** ${data.total}\n\n` +
        table,
    );
  }

  private async listLeakedSessions() {
    const data = await this.client.get<LeakedSession[]>('/api/v1/exposures/sessions');

    if (!data.length) {
      return textResult('No leaked sessions found.');
    }

    const table = formatTable(
      ['ID', 'Type', 'Source', 'Status', 'Discovered'],
      data.map((s) => [s.id, s.session_type, s.source, s.status, s.discovered_at]),
    );

    return textResult(`## Leaked Sessions\n\n**Total:** ${data.length}\n\n` + table);
  }

  private async getExposureTrends(args: Record<string, unknown>) {
    const { period } = ExposureTrendsSchema.parse(args);

    const params: Record<string, unknown> = {};
    if (period) params.period = period;

    const data = await this.client.get<ExposureTrend[]>('/api/v1/exposures/trends', params);

    if (!data.length) {
      return textResult('No exposure trend data available.');
    }

    const table = formatTable(
      ['Date', 'Critical', 'High', 'Medium', 'Low', 'Total'],
      data.map((t) => [t.date, t.critical, t.high, t.medium, t.low, t.total]),
    );

    return textResult(
      `## Exposure Trends${period ? ` (${period})` : ''}\n\n` + table,
    );
  }

  private async getRiskScore() {
    const data = await this.client.get<RiskScore>('/api/v1/cri/risk-score');

    const factorRows = Object.entries(data.factors).map(([k, v]) => `| ${k} | ${v} |`);

    const lines = [
      '## Cyber Risk Index (CRI)',
      '',
      `**Score:** ${data.score}  `,
      `**Trend:** ${data.trend}`,
      '',
      '### Contributing Factors',
      '',
      '| Factor | Score |',
      '| --- | --- |',
      ...factorRows,
    ];

    return textResult(lines.join('\n'));
  }

  private async getThreatTrends() {
    const data = await this.client.get<ThreatTrend[]>('/api/v1/cri/threat-trends');

    if (!data.length) {
      return textResult('No threat trend data available.');
    }

    const table = formatTable(
      ['Date', 'Score', 'Threats'],
      data.map((t) => [t.date, t.score, t.threats]),
    );

    return textResult(`## Threat Trends\n\n` + table);
  }

  private async listInformationExposures(args: Record<string, unknown>) {
    const { page, page_size } = PaginationSchema.parse(args);

    const data = await this.client.get<PaginatedResponse<InformationExposure>>(
      '/api/v1/exposures/information',
      { page, page_size },
    );

    if (!data.items.length) {
      return textResult('No information exposures found.');
    }

    const table = formatTable(
      ['ID', 'Type', 'Source', 'Severity', 'Status', 'Discovered'],
      data.items.map((e) => [e.id, e.type, e.source, e.severity, e.status, e.discovered_at]),
    );

    return textResult(
      `## Information Exposures (page ${data.page}/${Math.ceil(data.total / data.page_size)})\n\n` +
        `**Total:** ${data.total}\n\n` +
        table,
    );
  }

  private async markFalsePositive(args: Record<string, unknown>) {
    const { finding_id, reason } = MarkFalsePositiveSchema.parse(args);

    const result = await this.client.post<FalsePositive>('/api/v1/false-positives', {
      finding_id,
      reason,
    });

    return textResult(
      `## False Positive Created\n\n` +
        `| Field | Value |\n` +
        `| --- | --- |\n` +
        `| ID | ${result.id} |\n` +
        `| Finding ID | ${result.finding_id} |\n` +
        `| Reason | ${result.reason} |\n` +
        `| Status | ${result.status} |\n` +
        `| Created | ${result.created_at} |`,
    );
  }

  private async listFalsePositives() {
    const data = await this.client.get<FalsePositive[]>('/api/v1/false-positives');

    if (!data.length) {
      return textResult('No false positives recorded.');
    }

    const table = formatTable(
      ['ID', 'Finding ID', 'Reason', 'Status', 'Created'],
      data.map((fp) => [fp.id, fp.finding_id, fp.reason, fp.status, fp.created_at]),
    );

    return textResult(`## False Positives\n\n**Total:** ${data.length}\n\n` + table);
  }

  private async createFilterRule(args: Record<string, unknown>) {
    const { criteria, action } = CreateFilterRuleSchema.parse(args);

    const result = await this.client.post<FilterRule>('/api/v1/filtered-results', {
      criteria,
      action,
    });

    return textResult(
      `## Filter Rule Created\n\n` +
        `| Field | Value |\n` +
        `| --- | --- |\n` +
        `| ID | ${result.id} |\n` +
        `| Criteria | ${result.criteria} |\n` +
        `| Action | ${result.action} |\n` +
        `| Created | ${result.created_at} |`,
    );
  }

  private async getExposureSummary() {
    const data = await this.client.get<ExposureSummary>('/api/v1/cri/threats');

    const categoryRows = Object.entries(data.categories).map(([k, v]) => `| ${k} | ${v} |`);

    const lines = [
      '## Exposure Summary',
      '',
      `**Total Threats:** ${data.total_threats}`,
      '',
      '### By Severity',
      '',
      '| Severity | Count |',
      '| --- | --- |',
      `| Critical | ${data.critical} |`,
      `| High | ${data.high} |`,
      `| Medium | ${data.medium} |`,
      `| Low | ${data.low} |`,
      '',
      '### By Category',
      '',
      '| Category | Count |',
      '| --- | --- |',
      ...categoryRows,
    ];

    return textResult(lines.join('\n'));
  }
}
