/**
 * PlatformOpsModule — dashboard, health, notifications, integrations, audit, and billing.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class PlatformOpsModule implements CapabilityModule {
  readonly name = 'platform-ops';
  readonly description = 'Platform operations — dashboard, health monitoring, notifications, integrations, audit trail, and billing';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_get_dashboard',
        title: 'Get Dashboard',
        description: 'Get the executive dashboard overview — risk score, asset counts, open findings, and recent activity.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_get_platform_health',
        title: 'Get Platform Health',
        description: 'Get platform health status — service availability, database connectivity, and queue depths.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_list_notifications',
        title: 'List Notifications',
        description: 'List platform notifications. Optionally filter to unread only.',
        inputSchema: z.object({
          unread_only: z.boolean().optional().describe('Show only unread notifications'),
        }),
      },
      {
        name: 'utem_get_executive_kpis',
        title: 'Get Executive KPIs',
        description: 'Get key performance indicators for executive reporting — MTTD, MTTR, risk reduction, compliance posture.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_list_alerts',
        title: 'List Alerts',
        description: 'List active platform alerts with optional severity filter.',
        inputSchema: z.object({
          severity: z.string().optional().describe('Filter by severity (critical, high, medium, low)'),
        }),
      },
      {
        name: 'utem_get_integration_status',
        title: 'Get Integration Status',
        description: 'Get the health and connection status of all configured integrations.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_list_integrations',
        title: 'List Integrations',
        description: 'List all available and configured integrations.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_configure_integration',
        title: 'Configure Integration',
        description: 'Configure an external integration (Jira, ServiceNow, AWS SNS, etc.).',
        inputSchema: z.object({
          type: z.enum(['jira', 'servicenow', 'aws_sns']).describe('Integration type'),
          config: z.string().describe('Integration configuration as JSON string'),
        }),
      },
      {
        name: 'utem_get_audit_trail',
        title: 'Get Audit Trail',
        description: 'Get the platform audit trail — who did what and when.',
        inputSchema: z.object({
          action: z.string().optional().describe('Filter by action type'),
          user: z.string().optional().describe('Filter by user email or ID'),
        }),
      },
      {
        name: 'utem_get_billing_usage',
        title: 'Get Billing Usage',
        description: 'Get current billing period usage — scans, assets, API calls, and storage.',
        inputSchema: z.object({}),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_get_dashboard': {
        const result = await this.client.get<{
          risk_score: number;
          total_assets: number;
          open_findings: number;
          critical_findings: number;
          compliance_score: number;
          recent_scans: number;
          active_threats: number;
        }>('/api/v1/dashboard/overview');
        return textResult(
          `Dashboard Overview:\n` +
          `- Risk Score: ${result.risk_score}/100\n` +
          `- Total Assets: ${result.total_assets}\n` +
          `- Open Findings: ${result.open_findings} (${result.critical_findings} critical)\n` +
          `- Compliance Score: ${result.compliance_score}%\n` +
          `- Recent Scans: ${result.recent_scans}\n` +
          `- Active Threats: ${result.active_threats}`,
        );
      }

      case 'utem_get_platform_health': {
        // Backend returns {overall_status, services_up, services_down, pipelines, integrations}
        const summary = await this.client.get<{
          overall_status: string;
          services_up: number;
          services_down: number;
          services_degraded: number;
          pipelines: Array<{ name: string; status: string; metrics: Record<string, unknown> }>;
          integrations: Array<{ name: string; connected: boolean }>;
        }>('/api/v1/platform-health');
        // Also fetch per-service health
        const services = await this.client.get<{
          items: Array<{ name: string; port: number; status: string; category: string; last_heartbeat: string | null }>;
          total: number;
        }>('/api/v1/platform-health/services');
        const svcTable = formatTable(
          ['Service', 'Port', 'Status', 'Category'],
          (services.items || []).map((s) => [s.name, s.port, s.status === 'up' ? 'Healthy' : 'Down', s.category]),
        );
        const up = services.items?.filter((s) => s.status === 'up').length ?? summary.services_up;
        const total = services.total ?? (summary.services_up + summary.services_down);
        return textResult(
          `Platform Health: ${summary.overall_status.toUpperCase()} — ${up}/${total} services healthy\n\n${svcTable}`,
        );
      }

      case 'utem_list_notifications': {
        const { unread_only } = args as { unread_only?: boolean };
        const params: Record<string, unknown> = {};
        if (unread_only !== undefined) params.unread_only = unread_only;
        const result = await this.client.get<{
          items: Array<{ id: string; title: string; type: string; read: boolean; created_at: string }>;
          total: number;
          unread: number;
        }>('/api/v1/notifications', params);
        if (!result.items?.length) return textResult('No notifications.');
        const table = formatTable(
          ['ID', 'Title', 'Type', 'Read', 'Created'],
          result.items.map((n) => [n.id, n.title, n.type, n.read ? 'Yes' : 'No', n.created_at]),
        );
        return textResult(`Notifications (${result.total} total, ${result.unread} unread):\n\n${table}`);
      }

      case 'utem_get_executive_kpis': {
        const result = await this.client.get<{
          mttd_hours: number;
          mttr_hours: number;
          risk_reduction_pct: number;
          compliance_score: number;
          assets_monitored: number;
          vulnerabilities_remediated: number;
          sla_compliance_pct: number;
        }>('/api/v1/executive/kpis');
        return textResult(
          `Executive KPIs:\n` +
          `- MTTD (Mean Time to Detect): ${result.mttd_hours}h\n` +
          `- MTTR (Mean Time to Remediate): ${result.mttr_hours}h\n` +
          `- Risk Reduction: ${result.risk_reduction_pct}%\n` +
          `- Compliance Score: ${result.compliance_score}%\n` +
          `- Assets Monitored: ${result.assets_monitored}\n` +
          `- Vulnerabilities Remediated: ${result.vulnerabilities_remediated}\n` +
          `- SLA Compliance: ${result.sla_compliance_pct}%`,
        );
      }

      case 'utem_list_alerts': {
        const { severity } = args as { severity?: string };
        const params: Record<string, unknown> = {};
        if (severity) params.severity = severity;
        const result = await this.client.get<{
          items: Array<{ id: string; title: string; severity: string; source: string; status: string; created_at: string }>;
          total: number;
        }>('/api/v1/alerts', params);
        if (!result.items?.length) return textResult('No active alerts.');
        const table = formatTable(
          ['ID', 'Title', 'Severity', 'Source', 'Status', 'Created'],
          result.items.map((a) => [a.id, a.title, a.severity, a.source, a.status, a.created_at]),
        );
        return textResult(`Alerts (${result.total} total):\n\n${table}`);
      }

      case 'utem_get_integration_status': {
        const result = await this.client.get<{
          integrations: Array<{ type: string; status: string; last_sync: string; error: string }>;
        }>('/api/v1/integrations');
        if (!result.integrations?.length) return textResult('No integrations configured.');
        const table = formatTable(
          ['Type', 'Status', 'Last Sync', 'Error'],
          result.integrations.map((i) => [i.type, i.status, i.last_sync, i.error || '-']),
        );
        return textResult(`Integration Status:\n\n${table}`);
      }

      case 'utem_list_integrations': {
        const result = await this.client.get<{
          integrations: Array<{ type: string; name: string; status: string; configured: boolean }>;
        }>('/api/v1/integrations');
        if (!result.integrations?.length) return textResult('No integrations available.');
        const table = formatTable(
          ['Type', 'Name', 'Status', 'Configured'],
          result.integrations.map((i) => [i.type, i.name, i.status, i.configured ? 'Yes' : 'No']),
        );
        return textResult(`Integrations:\n\n${table}`);
      }

      case 'utem_configure_integration': {
        const { type, config } = args as { type: string; config: string };
        const result = await this.client.post<{ type: string; status: string; message: string }>(
          `/api/v1/integrations/${type}`,
          { config: JSON.parse(config) },
        );
        return textResult(
          `Integration configured:\n- Type: ${result.type}\n- Status: ${result.status}\n- ${result.message}`,
        );
      }

      case 'utem_get_audit_trail': {
        const { action, user } = args as { action?: string; user?: string };
        const params: Record<string, unknown> = {};
        if (action) params.action = action;
        if (user) params.user = user;
        const result = await this.client.get<{
          items: Array<{ id: string; action: string; user: string; resource: string; timestamp: string; details: string }>;
          total: number;
        }>('/api/v1/audit/trail', params);
        if (!result.items?.length) return textResult('No audit entries found.');
        const table = formatTable(
          ['ID', 'Action', 'User', 'Resource', 'Timestamp', 'Details'],
          result.items.map((e) => [e.id, e.action, e.user, e.resource, e.timestamp, e.details]),
        );
        return textResult(`Audit Trail (${result.total} entries):\n\n${table}`);
      }

      case 'utem_get_billing_usage': {
        const result = await this.client.get<{
          period: string;
          scans_used: number;
          scans_limit: number;
          assets_monitored: number;
          assets_limit: number;
          api_calls: number;
          storage_gb: number;
        }>('/api/v1/billing/usage');
        return textResult(
          `Billing Usage (${result.period}):\n` +
          `- Scans: ${result.scans_used} / ${result.scans_limit}\n` +
          `- Assets Monitored: ${result.assets_monitored} / ${result.assets_limit}\n` +
          `- API Calls: ${result.api_calls}\n` +
          `- Storage: ${result.storage_gb} GB`,
        );
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
