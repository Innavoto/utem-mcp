/**
 * SspmModule — SaaS Security Posture Management: connectors, scans, findings, posture, and DLP.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class SspmModule implements CapabilityModule {
  readonly name = 'sspm';
  readonly description = 'SaaS Security Posture Management — connectors, scans, findings, posture scores, and DLP';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_sspm_connectors',
        title: 'List SaaS Connectors',
        description: 'List SaaS connectors (Google Workspace, M365, Slack, etc.) and their connection status.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_sspm_scan',
        title: 'Start SaaS Security Scan',
        description: 'Start a SaaS security scan on a specific connector.',
        inputSchema: z.object({
          connector_id: z.string().describe('ID of the SaaS connector to scan'),
          scan_type: z.string().describe('Type of scan (e.g. full, quick, config_audit, permissions)'),
        }),
      },
      {
        name: 'utem_sspm_findings',
        title: 'List SaaS Misconfigurations',
        description: 'List SaaS security misconfigurations and findings.',
        inputSchema: z.object({
          severity: z.string().optional().describe('Filter by severity (critical, high, medium, low)'),
          connector_id: z.string().optional().describe('Filter by connector ID'),
        }),
      },
      {
        name: 'utem_sspm_posture',
        title: 'Get SaaS Security Posture',
        description: 'Get overall SaaS security posture score across all connected SaaS applications.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_sspm_dlp_scan',
        title: 'Run DLP Scan',
        description: 'Run a Data Loss Prevention scan for sensitive data exposure in a SaaS connector.',
        inputSchema: z.object({
          connector_id: z.string().describe('ID of the SaaS connector to scan for data exposure'),
          patterns: z.string().describe('Comma-separated DLP patterns to detect (e.g. pii, credit_card, ssn, api_key, password)'),
        }),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_sspm_connectors': {
        const result = await this.client.get<{
          items: Array<{
            id: string;
            name: string;
            type: string;
            status: string;
            last_sync: string;
            user_count: number;
          }>;
          total: number;
        }>('/api/v1/sspm/connectors');
        if (!result.items?.length) return textResult('No SaaS connectors configured. Add connectors first.');
        const table = formatTable(
          ['ID', 'Name', 'Type', 'Status', 'Last Sync', 'Users'],
          result.items.map((c) => [c.id, c.name, c.type, c.status, c.last_sync ?? '-', c.user_count ?? '-']),
        );
        return textResult(`SaaS Connectors (${result.total} total):\n\n${table}`);
      }

      case 'utem_sspm_scan': {
        const { connector_id, scan_type } = args as { connector_id: string; scan_type: string };
        const result = await this.client.post<{
          scan_id: string;
          status: string;
          connector_id: string;
          scan_type: string;
        }>('/api/v1/sspm/scan', { connector_id, scan_type });
        if (result.scan_id) {
          this.jobs.startJob(result.scan_id, 'sspm-scan');
        }
        return textResult(
          `SaaS security scan started:\n- Scan ID: ${result.scan_id}\n- Connector: ${result.connector_id}\n- Type: ${result.scan_type}\n- Status: ${result.status}`,
        );
      }

      case 'utem_sspm_findings': {
        const { severity, connector_id } = args as { severity?: string; connector_id?: string };
        const params: Record<string, unknown> = {};
        if (severity) params.severity = severity;
        if (connector_id) params.connector_id = connector_id;
        const result = await this.client.get<{
          items: Array<{
            id: string;
            title: string;
            severity: string;
            connector: string;
            category: string;
            status: string;
          }>;
          total: number;
        }>('/api/v1/sspm/findings', params);
        if (!result.items?.length) return textResult('No SaaS misconfigurations found. Run a scan first.');
        const table = formatTable(
          ['ID', 'Title', 'Severity', 'Connector', 'Category', 'Status'],
          result.items.map((f) => [f.id, f.title, f.severity, f.connector, f.category, f.status]),
        );
        return textResult(`SaaS Misconfigurations (${result.total} total):\n\n${table}`);
      }

      case 'utem_sspm_posture': {
        const result = await this.client.get<{
          overall_score: number;
          grade: string;
          connectors_monitored: number;
          critical_findings: number;
          high_findings: number;
          medium_findings: number;
          low_findings: number;
        }>('/api/v1/sspm/posture');
        return textResult(
          `SaaS Security Posture:\n\n` +
          `- Overall Score: ${result.overall_score}/100 (${result.grade})\n` +
          `- Connectors Monitored: ${result.connectors_monitored}\n` +
          `- Critical Findings: ${result.critical_findings}\n` +
          `- High Findings: ${result.high_findings}\n` +
          `- Medium Findings: ${result.medium_findings}\n` +
          `- Low Findings: ${result.low_findings}`,
        );
      }

      case 'utem_sspm_dlp_scan': {
        const { connector_id, patterns } = args as { connector_id: string; patterns: string };
        const result = await this.client.post<{
          scan_id: string;
          status: string;
          connector_id: string;
          patterns_matched: number;
          exposures_found: number;
        }>('/api/v1/sspm/dlp/scan', { connector_id, patterns: patterns.split(',').map((p) => p.trim()) });
        if (result.scan_id) {
          this.jobs.startJob(result.scan_id, 'sspm-dlp-scan');
        }
        return textResult(
          `DLP scan started:\n- Scan ID: ${result.scan_id}\n- Connector: ${result.connector_id}\n- Status: ${result.status}\n- Patterns Matched: ${result.patterns_matched ?? 'pending'}\n- Exposures Found: ${result.exposures_found ?? 'pending'}`,
        );
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
