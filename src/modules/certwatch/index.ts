/**
 * CertWatchModule — certificate discovery, monitoring, expiry tracking, and health checks.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class CertWatchModule implements CapabilityModule {
  readonly name = 'certwatch';
  readonly description = 'Certificate discovery, monitoring, expiry tracking, and health checks';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_certwatch_discover',
        title: 'Discover Certificates',
        description: 'Discover SSL/TLS certificates for one or more domains using CT logs, DNS, and active scanning.',
        inputSchema: z.object({
          domains: z.array(z.string()).describe('List of domains to discover certificates for'),
        }),
      },
      {
        name: 'utem_certwatch_list',
        title: 'List Certificates',
        description: 'List monitored certificates with filtering by status and pagination.',
        inputSchema: z.object({
          page: z.number().optional().describe('Page number (default 1)'),
          page_size: z.number().optional().describe('Items per page (default 25)'),
          status: z.string().optional().describe('Filter by status (valid, expiring, expired, revoked)'),
        }),
      },
      {
        name: 'utem_certwatch_expiring',
        title: 'List Expiring Certificates',
        description: 'List certificates expiring within a specified number of days.',
        inputSchema: z.object({
          days: z.number().describe('Number of days to look ahead for expiring certificates'),
        }),
      },
      {
        name: 'utem_certwatch_stats',
        title: 'Get CertWatch Statistics',
        description: 'Get certificate monitoring dashboard stats — totals, expiry breakdown, issuer distribution, and PQC readiness.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_certwatch_check',
        title: 'Check Domain Certificate',
        description: 'Check a single domain\'s current SSL/TLS certificate for validity, chain issues, and configuration.',
        inputSchema: z.object({
          domain: z.string().describe('Domain to check (e.g. example.com)'),
        }),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_certwatch_discover': {
        const { domains } = args as { domains: string[] };
        // certwatch /scan expects ScanRequest { scan_type, targets } — NOT
        // { domains }. 'full' = CT-log + network discovery of the targets.
        // The response is ScanResponse { id, scan_type, status, certs_found, ... }.
        const result = await this.client.post<{
          id: string;
          scan_type: string;
          status: string;
          certs_found: number;
          new_certs: number;
        }>('/api/v1/certwatch/scan', { scan_type: 'full', targets: domains });
        if (result.id) {
          this.jobs.startJob(result.id, 'certwatch-discovery');
        }
        return textResult(
          `Certificate discovery started:\n- Scan ID: ${result.id}\n- Type: ${result.scan_type}\n- Status: ${result.status}\n- Domains queued: ${domains.length}\n- Certificates found so far: ${result.certs_found ?? 0}`,
        );
      }

      case 'utem_certwatch_list': {
        const { page, page_size, status } = args as { page?: number; page_size?: number; status?: string };
        const params: Record<string, unknown> = {};
        if (page) params.page = page;
        if (page_size) params.page_size = page_size;
        if (status) params.status = status;
        const result = await this.client.get<{
          items: Array<{
            id: string;
            domain: string;
            issuer: string;
            status: string;
            not_after: string;
            days_remaining: number;
            serial: string;
          }>;
          total: number;
          page: number;
          page_size: number;
        }>('/api/v1/certwatch/inventory', params);
        if (!result.items?.length) return textResult('No certificates found matching the criteria.');
        const table = formatTable(
          ['ID', 'Domain', 'Issuer', 'Status', 'Expires', 'Days Left', 'Serial'],
          result.items.map((c) => [c.id, c.domain, c.issuer, c.status, c.not_after, c.days_remaining, c.serial]),
        );
        return textResult(`Certificates (page ${result.page}, ${result.total} total):\n\n${table}`);
      }

      case 'utem_certwatch_expiring': {
        const { days } = args as { days: number };
        const result = await this.client.get<{
          items: Array<{
            id: string;
            domain: string;
            issuer: string;
            not_after: string;
            days_remaining: number;
            auto_renew: boolean;
          }>;
          total: number;
        }>('/api/v1/certwatch/expiry', { days });
        if (!result.items?.length) return textResult(`No certificates expiring within ${days} days.`);
        const table = formatTable(
          ['ID', 'Domain', 'Issuer', 'Expires', 'Days Left', 'Auto-Renew'],
          result.items.map((c) => [c.id, c.domain, c.issuer, c.not_after, c.days_remaining, c.auto_renew ? 'Yes' : 'No']),
        );
        return textResult(`Certificates expiring within ${days} days (${result.total} total):\n\n${table}`);
      }

      case 'utem_certwatch_stats': {
        const result = await this.client.get<{
          total_certificates: number;
          valid: number;
          expiring_soon: number;
          expired: number;
          revoked: number;
          pqc_ready: number;
          issuers: Array<{ name: string; count: number }>;
          avg_days_to_expiry: number;
        }>('/api/v1/certwatch/dashboard');
        let text = `CertWatch Statistics:\n- Total Certificates: ${result.total_certificates}\n- Valid: ${result.valid}\n- Expiring Soon: ${result.expiring_soon}\n- Expired: ${result.expired}\n- Revoked: ${result.revoked}\n- PQC Ready: ${result.pqc_ready}\n- Avg Days to Expiry: ${result.avg_days_to_expiry}`;
        if (result.issuers?.length) {
          const table = formatTable(
            ['Issuer', 'Certificates'],
            result.issuers.map((i) => [i.name, i.count]),
          );
          text += `\n\nIssuer Distribution:\n\n${table}`;
        }
        return textResult(text);
      }

      case 'utem_certwatch_check': {
        const { domain } = args as { domain: string };
        const result = await this.client.post<{
          domain: string;
          valid: boolean;
          issuer: string;
          subject: string;
          not_before: string;
          not_after: string;
          days_remaining: number;
          chain_valid: boolean;
          protocol: string;
          cipher_suite: string;
          san: string[];
          issues: string[];
        }>('/api/v1/certwatch/scan', { domains: [domain], scan_type: 'single_check' });
        let text = `Certificate Check: ${result.domain}\n- Valid: ${result.valid ? 'Yes' : 'No'}\n- Issuer: ${result.issuer}\n- Subject: ${result.subject}\n- Not Before: ${result.not_before}\n- Not After: ${result.not_after}\n- Days Remaining: ${result.days_remaining}\n- Chain Valid: ${result.chain_valid ? 'Yes' : 'No'}\n- Protocol: ${result.protocol}\n- Cipher Suite: ${result.cipher_suite}`;
        if (result.san?.length) {
          text += `\n- SANs: ${result.san.join(', ')}`;
        }
        if (result.issues?.length) {
          text += `\n\nIssues Found:\n${result.issues.map((i) => `  - ${i}`).join('\n')}`;
        }
        return textResult(text);
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
