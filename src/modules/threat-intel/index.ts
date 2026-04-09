/**
 * ThreatIntelModule — risk management, threat hunting, correlation, and threat feeds.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class ThreatIntelModule implements CapabilityModule {
  readonly name = 'threat-intel';
  readonly description = 'Risk management, AI threat hunting, correlation engine, and threat intelligence feeds';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_list_risks',
        title: 'List Risks',
        description: 'List all tracked risks with optional severity and status filters.',
        inputSchema: z.object({
          severity: z.string().optional().describe('Filter by severity (critical, high, medium, low)'),
          status: z.string().optional().describe('Filter by status (open, mitigated, accepted, closed)'),
        }),
      },
      {
        name: 'utem_create_risk',
        title: 'Create Risk',
        description: 'Register a new risk in the risk register with severity, likelihood, and impact.',
        inputSchema: z.object({
          title: z.string().describe('Risk title/description'),
          severity: z.string().describe('Severity level (critical, high, medium, low)'),
          likelihood: z.string().describe('Likelihood (very_high, high, medium, low, very_low)'),
          impact: z.string().describe('Impact level (catastrophic, major, moderate, minor, negligible)'),
        }),
      },
      {
        name: 'utem_update_risk',
        title: 'Update Risk',
        description: 'Update a risk entry — change its status or severity.',
        inputSchema: z.object({
          risk_id: z.string().describe('Risk ID to update'),
          status: z.string().optional().describe('New status (open, mitigated, accepted, closed)'),
          severity: z.string().optional().describe('New severity (critical, high, medium, low)'),
        }),
      },
      {
        name: 'utem_get_risk_heatmap',
        title: 'Get Risk Heatmap',
        description: 'Get the risk heatmap — likelihood vs impact matrix with risk counts per cell.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_hunt_threats',
        title: 'Hunt Threats',
        description: 'Start an AI-powered threat hunt using natural language queries across all collected telemetry.',
        inputSchema: z.object({
          query: z.string().describe('Natural language threat hunting query'),
          scope: z.string().optional().describe('Scope to search (all, network, cloud, endpoint, identity)'),
        }),
      },
      {
        name: 'utem_get_hunt_findings',
        title: 'Get Hunt Findings',
        description: 'Get findings from a threat hunt session.',
        inputSchema: z.object({
          session_id: z.string().optional().describe('Hunt session ID (latest if omitted)'),
        }),
      },
      {
        name: 'utem_list_hunt_sessions',
        title: 'List Hunt Sessions',
        description: 'List all threat hunt sessions and their status.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_run_threat_correlation',
        title: 'Run Threat Correlation',
        description: 'Run the threat correlation engine to find connections between alerts, vulnerabilities, and assets.',
        inputSchema: z.object({
          rules: z.array(z.string()).optional().describe('Specific correlation rules to run (default: all active)'),
        }),
      },
      {
        name: 'utem_get_threat_indicators',
        title: 'Get Threat Indicators',
        description: 'Get threat indicators (IOCs) from the correlation engine.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_manage_threat_feeds',
        title: 'Manage Threat Feeds',
        description: 'Enable, disable, or test a threat intelligence feed.',
        inputSchema: z.object({
          feed_id: z.string().describe('Threat feed ID'),
          action: z.enum(['enable', 'disable', 'test']).describe('Action to perform on the feed'),
        }),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_list_risks': {
        const { severity, status } = args as { severity?: string; status?: string };
        const params: Record<string, unknown> = {};
        if (severity) params.severity = severity;
        if (status) params.status = status;
        const result = await this.client.get<{
          items: Array<{ id: string; title: string; severity: string; likelihood: string; impact: string; status: string }>;
          total: number;
        }>('/api/v1/crm/risks', params);
        if (!result.items?.length) return textResult('No risks found.');
        const table = formatTable(
          ['ID', 'Title', 'Severity', 'Likelihood', 'Impact', 'Status'],
          result.items.map((r) => [r.id, r.title, r.severity, r.likelihood, r.impact, r.status]),
        );
        return textResult(`Risks (${result.total} total):\n\n${table}`);
      }

      case 'utem_create_risk': {
        const { title, severity, likelihood, impact } = args as {
          title: string; severity: string; likelihood: string; impact: string;
        };
        const result = await this.client.post<{ id: string; title: string; severity: string }>(
          '/api/v1/crm/risks',
          { title, severity, likelihood, impact },
        );
        return textResult(`Risk created:\n- ID: ${result.id}\n- Title: ${result.title}\n- Severity: ${result.severity}`);
      }

      case 'utem_update_risk': {
        const { risk_id, status, severity } = args as { risk_id: string; status?: string; severity?: string };
        const body: Record<string, unknown> = {};
        if (status) body.status = status;
        if (severity) body.severity = severity;
        const result = await this.client.put<{ id: string; status: string; severity: string }>(
          `/api/v1/crm/risks/${risk_id}`,
          body,
        );
        return textResult(`Risk ${result.id} updated:\n- Status: ${result.status}\n- Severity: ${result.severity}`);
      }

      case 'utem_get_risk_heatmap': {
        const result = await this.client.get<{
          matrix: Array<{ likelihood: string; impact: string; count: number; risks: string[] }>;
          total_risks: number;
        }>('/api/v1/crm/heatmap');
        if (!result.matrix?.length) return textResult('No risk data available for heatmap.');
        const table = formatTable(
          ['Likelihood', 'Impact', 'Count', 'Risk IDs'],
          result.matrix.map((cell) => [cell.likelihood, cell.impact, cell.count, cell.risks.join(', ')]),
        );
        return textResult(`Risk Heatmap (${result.total_risks} total risks):\n\n${table}`);
      }

      case 'utem_hunt_threats': {
        const { query, scope } = args as { query: string; scope?: string };
        // Backend expects POST /hunt-ai/sessions with name + allowed_targets
        const result = await this.client.post<{
          session_id: string; name: string; status: string;
          allowed_targets: string[]; mode: string; workflow: string;
        }>(
          '/api/v1/hunt-ai/sessions',
          {
            name: `Threat Hunt: ${query.slice(0, 60)}`,
            allowed_targets: [scope || '*'],
            mode: 'automated',
            workflow: 'full_auto',
          },
        );
        if (result.session_id) {
          this.jobs.startJob(result.session_id, 'threat-hunt');
        }
        return textResult(
          `Threat hunt session created:\n- Session ID: ${result.session_id}\n- Name: ${result.name}\n- Targets: ${(result.allowed_targets || []).join(', ')}\n- Mode: ${result.mode}\n\nUse \`utem_get_hunt_findings\` with this session_id to check results.`,
        );
      }

      case 'utem_get_hunt_findings': {
        const { session_id } = args as { session_id: string };
        if (!session_id) {
          return textResult('Error: session_id is required. Use utem_list_hunt_sessions to find available sessions.');
        }
        const result = await this.client.get<{
          items: Array<{ id: string; finding_type: string; severity: string; description: string; evidence: unknown }>;
          total: number;
        }>(`/api/v1/hunt-ai/sessions/${session_id}/findings`);
        const findings = result.items || [];
        if (!findings.length) {
          return textResult(`Hunt session ${session_id}: No findings yet (${result.total} total).`);
        }
        const table = formatTable(
          ['ID', 'Type', 'Severity', 'Description'],
          findings.map((f) => [
            f.id,
            f.finding_type,
            f.severity,
            (f.description || '').length > 80 ? f.description.slice(0, 77) + '...' : f.description,
          ]),
        );
        return textResult(`Hunt Findings — session ${session_id} (${result.total} total):\n\n${table}`);
      }

      case 'utem_list_hunt_sessions': {
        const result = await this.client.get<{
          items: Array<{ session_id: string; name: string; status: string; mode: string; created_at: string }>;
          total: number;
        }>('/api/v1/hunt-ai/sessions');
        const sessions = result.items || [];
        if (!sessions.length) return textResult('No hunt sessions found.');
        const table = formatTable(
          ['Session ID', 'Name', 'Status', 'Mode', 'Created'],
          sessions.map((s) => [s.session_id, s.name, s.status, s.mode, s.created_at]),
        );
        return textResult(`Hunt Sessions (${result.total}):\n\n${table}`);
      }

      case 'utem_run_threat_correlation': {
        const { rules } = args as { rules?: string[] };
        const result = await this.client.post<{ job_id: string; status: string; rules_executed: number }>(
          '/api/v1/apm/correlation/run',
          rules ? { rules } : undefined,
        );
        if (result.job_id) {
          this.jobs.startJob(result.job_id, 'threat-correlation');
        }
        return textResult(
          `Threat correlation started:\n- Job ID: ${result.job_id}\n- Rules executed: ${result.rules_executed}\n- Status: ${result.status}`,
        );
      }

      case 'utem_get_threat_indicators': {
        const result = await this.client.get<{
          indicators: Array<{ id: string; type: string; value: string; confidence: number; source: string; last_seen: string }>;
        }>('/api/v1/apm/correlation/indicators');
        if (!result.indicators?.length) return textResult('No threat indicators found.');
        const table = formatTable(
          ['ID', 'Type', 'Value', 'Confidence', 'Source', 'Last Seen'],
          result.indicators.map((i) => [i.id, i.type, i.value, i.confidence, i.source, i.last_seen]),
        );
        return textResult(`Threat Indicators (${result.indicators.length}):\n\n${table}`);
      }

      case 'utem_manage_threat_feeds': {
        const { feed_id, action } = args as { feed_id: string; action: string };
        const result = await this.client.post<{ feed_id: string; status: string; message: string }>(
          `/api/v1/apm/correlation/feeds/${feed_id}/${action}`,
        );
        return textResult(`Feed ${result.feed_id}:\n- Action: ${action}\n- Status: ${result.status}\n- ${result.message}`);
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
