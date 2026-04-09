/**
 * ComplianceModule — compliance scoring, gap analysis, controls, and SIEM integration.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class ComplianceModule implements CapabilityModule {
  readonly name = 'compliance';
  readonly description = 'Compliance scoring, gap analysis, control tracking, and SIEM integration';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_get_compliance_scores',
        title: 'Get Compliance Scores',
        description: 'Get compliance scores across all frameworks or for a specific framework (e.g. SOC2, ISO27001, PCI-DSS, HIPAA).',
        inputSchema: z.object({
          framework: z.string().optional().describe('Filter by framework (e.g. SOC2, ISO27001, PCI-DSS, HIPAA)'),
        }),
      },
      {
        name: 'utem_get_compliance_gaps',
        title: 'Get Compliance Gaps',
        description: 'Get compliance gaps — controls that are failing or missing for a framework.',
        inputSchema: z.object({
          framework: z.string().optional().describe('Filter by framework'),
        }),
      },
      {
        name: 'utem_get_compliance_controls',
        title: 'Get Compliance Controls',
        description: 'List compliance controls with their implementation status.',
        inputSchema: z.object({
          framework: z.string().optional().describe('Filter by framework'),
          status: z.string().optional().describe('Filter by status (passing, failing, not_implemented)'),
        }),
      },
      {
        name: 'utem_get_compliance_history',
        title: 'Get Compliance History',
        description: 'Get historical compliance score trends over a time period.',
        inputSchema: z.object({
          period: z.string().optional().describe('Time period (e.g. 7d, 30d, 90d, 1y)'),
        }),
      },
      {
        name: 'utem_run_compliance_assessment',
        title: 'Run Compliance Assessment',
        description: 'Trigger a fresh compliance assessment for a specific framework.',
        inputSchema: z.object({
          framework: z.string().describe('Framework to assess (e.g. SOC2, ISO27001, PCI-DSS, HIPAA)'),
        }),
      },
      {
        name: 'utem_configure_siem',
        title: 'Configure SIEM',
        description: 'Configure a SIEM integration for log forwarding and event correlation.',
        inputSchema: z.object({
          type: z.string().describe('SIEM type (e.g. splunk, elastic, sentinel, qradar)'),
          config: z.string().describe('SIEM configuration as JSON string (endpoint, credentials, format)'),
        }),
      },
      {
        name: 'utem_test_siem_connection',
        title: 'Test SIEM Connection',
        description: 'Test the configured SIEM connection by sending a test event.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_get_siem_config',
        title: 'Get SIEM Config',
        description: 'Get the current SIEM integration configuration.',
        inputSchema: z.object({}),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_get_compliance_scores': {
        const { framework } = args as { framework?: string };
        const params: Record<string, unknown> = {};
        if (framework) params.framework = framework;
        const result = await this.client.get<{
          items: Array<{ id: number; name: string; display_name: string; enabled: boolean; total_controls: number }>;
          total: number;
        }>('/api/v1/compliance/compliance/frameworks', params);
        if (!result.items?.length) return textResult('No compliance frameworks available. Seed frameworks first.');
        const table = formatTable(
          ['ID', 'Name', 'Display Name', 'Enabled', 'Controls'],
          result.items.map((f) => [f.id, f.name, f.display_name, f.enabled ? '✅' : '❌', f.total_controls ?? '-']),
        );
        return textResult(`Compliance Frameworks (${result.total} total):\n\n${table}`);
      }

      case 'utem_get_compliance_gaps': {
        const { framework } = args as { framework?: string };
        const params: Record<string, unknown> = {};
        if (framework) params.framework = framework;
        const result = await this.client.get<{
          gaps: Array<{ control_id: string; control_name: string; framework: string; severity: string; remediation: string }>;
        }>('/api/v1/compliance/compliance/stats', params);
        if (!result.gaps?.length) return textResult('No compliance gap data available. Run an assessment first.');
        const table = formatTable(
          ['Control ID', 'Control', 'Framework', 'Severity', 'Remediation'],
          result.gaps.map((g) => [g.control_id, g.control_name, g.framework, g.severity, g.remediation]),
        );
        return textResult(`Compliance Gaps (${result.gaps.length}):\n\n${table}`);
      }

      case 'utem_get_compliance_controls': {
        const { framework, status } = args as { framework?: string; status?: string };
        const params: Record<string, unknown> = {};
        if (framework) params.framework = framework;
        if (status) params.status = status;
        const result = await this.client.get<{
          items: Array<{ id: string; name: string; framework: string; status: string; last_assessed: string }>;
          total: number;
        }>('/api/v1/compliance/compliance/frameworks', params);
        if (!result.items?.length) return textResult('No compliance controls found.');
        const table = formatTable(
          ['ID', 'Name', 'Framework', 'Status', 'Last Assessed'],
          result.items.map((c) => [c.id, c.name, c.framework, c.status, c.last_assessed]),
        );
        return textResult(`Compliance Controls (${result.total} total):\n\n${table}`);
      }

      case 'utem_get_compliance_history': {
        const { period } = args as { period?: string };
        const params: Record<string, unknown> = {};
        if (period) params.period = period;
        const result = await this.client.get<{
          history: Array<{ date: string; score: number; framework: string }>;
        }>('/api/v1/compliance/compliance/stats', params);
        if (!result.history?.length) return textResult('No compliance history available.');
        const table = formatTable(
          ['Date', 'Framework', 'Score'],
          result.history.map((h) => [h.date, h.framework, h.score]),
        );
        return textResult(`Compliance Score History:\n\n${table}`);
      }

      case 'utem_run_compliance_assessment': {
        const { framework } = args as { framework: string };
        const result = await this.client.post<{ assessment_id: string; status: string; framework: string }>(
          '/api/v1/compliance/compliance/seed',
          { framework },
        );
        if (result.assessment_id) {
          this.jobs.startJob(result.assessment_id, 'compliance-assessment');
        }
        return textResult(
          `Compliance assessment started:\n- Framework: ${result.framework}\n- Assessment ID: ${result.assessment_id}\n- Status: ${result.status}`,
        );
      }

      case 'utem_configure_siem': {
        const { type, config } = args as { type: string; config: string };
        const result = await this.client.post<{ id: string; type: string; status: string }>(
          '/api/v1/siem',
          { type, config: JSON.parse(config) },
        );
        return textResult(`SIEM configured:\n- Type: ${result.type}\n- ID: ${result.id}\n- Status: ${result.status}`);
      }

      case 'utem_test_siem_connection': {
        const result = await this.client.post<{ success: boolean; message: string; latency_ms: number }>(
          '/api/v1/siem/test',
        );
        return textResult(
          `SIEM Connection Test:\n- Success: ${result.success}\n- Message: ${result.message}\n- Latency: ${result.latency_ms}ms`,
        );
      }

      case 'utem_get_siem_config': {
        const result = await this.client.get<{ type: string; endpoint: string; status: string; last_event: string }>(
          '/api/v1/siem',
        );
        return textResult(
          `SIEM Configuration:\n- Type: ${result.type}\n- Endpoint: ${result.endpoint}\n- Status: ${result.status}\n- Last event: ${result.last_event}`,
        );
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
