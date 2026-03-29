/**
 * CloudAssetsModule — cloud and on-prem infrastructure asset discovery.
 * Covers AWS, GCP, Azure, VMware, Hyper-V, OpenStack, and Nutanix.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class CloudAssetsModule implements CapabilityModule {
  readonly name = 'cloud-assets';
  readonly description = 'Cloud and on-prem infrastructure asset discovery across AWS, GCP, Azure, VMware, Hyper-V, OpenStack, and Nutanix';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_discover_cloud_assets',
        title: 'Discover Cloud Assets',
        description: 'Start a cloud asset discovery scan for AWS, GCP, or Azure. Optionally limit to specific regions.',
        inputSchema: z.object({
          provider: z.enum(['aws', 'gcp', 'azure']).describe('Cloud provider to scan'),
          regions: z.array(z.string()).optional().describe('Regions to scan (default: all configured)'),
        }),
      },
      {
        name: 'utem_list_cloud_assets',
        title: 'List Cloud Assets',
        description: 'List discovered cloud assets with optional filters for provider and asset type.',
        inputSchema: z.object({
          provider: z.string().optional().describe('Filter by provider (aws, gcp, azure)'),
          asset_type: z.string().optional().describe('Filter by asset type (vm, bucket, database, network, etc.)'),
          page: z.number().optional().describe('Page number for pagination'),
        }),
      },
      {
        name: 'utem_get_asset_stats',
        title: 'Get Asset Statistics',
        description: 'Get summary statistics of discovered assets — counts by provider, type, and risk level.',
        inputSchema: z.object({
          tenant_id: z.string().optional().describe('Tenant ID (defaults to current tenant)'),
        }),
      },
      {
        name: 'utem_get_discovery_status',
        title: 'Get Discovery Status',
        description: 'Check the status and progress of a running cloud discovery scan.',
        inputSchema: z.object({
          tenant_id: z.string().describe('Tenant ID'),
          scan_id: z.string().describe('Scan/discovery job ID'),
        }),
      },
      {
        name: 'utem_cancel_discovery',
        title: 'Cancel Discovery',
        description: 'Cancel a running cloud discovery scan.',
        inputSchema: z.object({
          tenant_id: z.string().describe('Tenant ID'),
          scan_id: z.string().describe('Scan/discovery job ID to cancel'),
        }),
      },
      {
        name: 'utem_test_cloud_credentials',
        title: 'Test Cloud Credentials',
        description: 'Test the configured cloud credentials for a provider to verify connectivity.',
        inputSchema: z.object({
          provider: z.string().describe('Cloud provider to test (aws, gcp, azure)'),
        }),
      },
      {
        name: 'utem_discover_vmware',
        title: 'Discover VMware Assets',
        description: 'Start asset discovery on a VMware vCenter/vSphere environment.',
        inputSchema: z.object({
          vcenter_url: z.string().optional().describe('vCenter URL (uses configured default if omitted)'),
        }),
      },
      {
        name: 'utem_discover_hyperv',
        title: 'Discover Hyper-V Assets',
        description: 'Start asset discovery on a Microsoft Hyper-V environment.',
        inputSchema: z.object({
          host: z.string().optional().describe('Hyper-V host (uses configured default if omitted)'),
        }),
      },
      {
        name: 'utem_discover_openstack',
        title: 'Discover OpenStack Assets',
        description: 'Start asset discovery on an OpenStack environment.',
        inputSchema: z.object({
          auth_url: z.string().optional().describe('OpenStack auth URL (uses configured default if omitted)'),
        }),
      },
      {
        name: 'utem_discover_nutanix',
        title: 'Discover Nutanix Assets',
        description: 'Start asset discovery on a Nutanix cluster.',
        inputSchema: z.object({
          cluster_url: z.string().optional().describe('Nutanix cluster URL (uses configured default if omitted)'),
        }),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_discover_cloud_assets': {
        const { provider, regions } = args as { provider: string; regions?: string[] };
        const result = await this.client.post<{ scan_id: string; status: string; provider: string }>(
          '/api/v1/cloud-scanner/start',
          { provider, ...(regions ? { regions } : {}) },
        );
        if (result.scan_id) {
          this.jobs.startJob(result.scan_id, 'cloud-discovery');
        }
        return textResult(
          `Cloud discovery started:\n- Provider: ${result.provider}\n- Scan ID: ${result.scan_id}\n- Status: ${result.status}`,
        );
      }

      case 'utem_list_cloud_assets': {
        const { provider, asset_type, page } = args as { provider?: string; asset_type?: string; page?: number };
        const params: Record<string, unknown> = {};
        if (provider) params.provider = provider;
        if (asset_type) params.asset_type = asset_type;
        if (page) params.page = page;
        const result = await this.client.get<{
          items: Array<{ id: string; name: string; provider: string; type: string; region: string; risk_level: string }>;
          total: number;
          page: number;
          page_size: number;
        }>('/api/v1/cloud-scanner/discovery/assets', params);
        if (!result.items?.length) return textResult('No cloud assets found.');
        const table = formatTable(
          ['ID', 'Name', 'Provider', 'Type', 'Region', 'Risk'],
          result.items.map((a) => [a.id, a.name, a.provider, a.type, a.region, a.risk_level]),
        );
        return textResult(`Cloud Assets (${result.total} total, page ${result.page}):\n\n${table}`);
      }

      case 'utem_get_asset_stats': {
        const { tenant_id } = args as { tenant_id?: string };
        const params: Record<string, unknown> = {};
        if (tenant_id) params.tenant_id = tenant_id;
        const result = await this.client.get<{
          total_assets: number;
          by_provider: Record<string, number>;
          by_type: Record<string, number>;
          by_risk: Record<string, number>;
        }>('/api/v1/cloud-scanner/discovery/stats', params);
        const providers = Object.entries(result.by_provider || {})
          .map(([k, v]) => `  - ${k}: ${v}`)
          .join('\n');
        const types = Object.entries(result.by_type || {})
          .map(([k, v]) => `  - ${k}: ${v}`)
          .join('\n');
        const risks = Object.entries(result.by_risk || {})
          .map(([k, v]) => `  - ${k}: ${v}`)
          .join('\n');
        return textResult(
          `Asset Statistics:\n- Total: ${result.total_assets}\n\nBy Provider:\n${providers}\n\nBy Type:\n${types}\n\nBy Risk:\n${risks}`,
        );
      }

      case 'utem_get_discovery_status': {
        const { tenant_id, scan_id } = args as { tenant_id: string; scan_id: string };
        const result = await this.client.get<{
          status: string;
          progress: number;
          assets_found: number;
          started_at: string;
        }>(`/api/v1/cloud-scanner/scans/${tenant_id}/${scan_id}`);
        return textResult(
          `Discovery Status:\n- Scan ID: ${scan_id}\n- Status: ${result.status}\n- Progress: ${result.progress}%\n- Assets found: ${result.assets_found}\n- Started: ${result.started_at}`,
        );
      }

      case 'utem_cancel_discovery': {
        const { tenant_id, scan_id } = args as { tenant_id: string; scan_id: string };
        await this.client.post(`/api/v1/cloud-scanner/scans/${tenant_id}/${scan_id}/cancel`);
        this.jobs.cancelJob(scan_id);
        return textResult(`Discovery scan ${scan_id} cancelled.`);
      }

      case 'utem_test_cloud_credentials': {
        const { provider } = args as { provider: string };
        const result = await this.client.post<{ success: boolean; message: string; details: string }>(
          '/api/v1/cloud-scanner-settings/test-connection',
          { provider },
        );
        return textResult(
          `Credential Test (${provider}):\n- Success: ${result.success}\n- Message: ${result.message}${result.details ? `\n- Details: ${result.details}` : ''}`,
        );
      }

      case 'utem_discover_vmware': {
        const { vcenter_url } = args as { vcenter_url?: string };
        const result = await this.client.post<{ scan_id: string; status: string }>(
          '/api/v1/vmware-scanner/start',
          vcenter_url ? { vcenter_url } : undefined,
        );
        if (result.scan_id) {
          this.jobs.startJob(result.scan_id, 'vmware-discovery');
        }
        return textResult(`VMware discovery started:\n- Scan ID: ${result.scan_id}\n- Status: ${result.status}`);
      }

      case 'utem_discover_hyperv': {
        const { host } = args as { host?: string };
        const result = await this.client.post<{ scan_id: string; status: string }>(
          '/api/v1/hyperv-scanner/start',
          host ? { host } : undefined,
        );
        if (result.scan_id) {
          this.jobs.startJob(result.scan_id, 'hyperv-discovery');
        }
        return textResult(`Hyper-V discovery started:\n- Scan ID: ${result.scan_id}\n- Status: ${result.status}`);
      }

      case 'utem_discover_openstack': {
        const { auth_url } = args as { auth_url?: string };
        const result = await this.client.post<{ scan_id: string; status: string }>(
          '/api/v1/openstack-scanner/start',
          auth_url ? { auth_url } : undefined,
        );
        if (result.scan_id) {
          this.jobs.startJob(result.scan_id, 'openstack-discovery');
        }
        return textResult(`OpenStack discovery started:\n- Scan ID: ${result.scan_id}\n- Status: ${result.status}`);
      }

      case 'utem_discover_nutanix': {
        const { cluster_url } = args as { cluster_url?: string };
        const result = await this.client.post<{ scan_id: string; status: string }>(
          '/api/v1/cloud-scanner/start',
          { provider: 'nutanix', ...(cluster_url ? { cluster_url } : {}) },
        );
        if (result.scan_id) {
          this.jobs.startJob(result.scan_id, 'nutanix-discovery');
        }
        return textResult(`Nutanix discovery started:\n- Scan ID: ${result.scan_id}\n- Status: ${result.status}`);
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
