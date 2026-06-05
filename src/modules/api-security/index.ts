/**
 * ApiSecurityModule — API security testing, discovery, and posture management.
 * Targets utem-apiwatch via the proxy at /api/v1/api-security/*.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class ApiSecurityModule implements CapabilityModule {
  readonly name = 'api-security';
  readonly description = 'API security testing, endpoint discovery, posture analysis, and toxic combination detection';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_create_api_target',
        title: 'Create API Target',
        description: 'Register a new API target for security testing. Provide the base URL and a human-readable name.',
        inputSchema: z.object({
          url: z.string().describe('Base URL of the API target'),
          name: z.string().describe('Human-readable name for this target'),
        }),
      },
      {
        name: 'utem_list_api_targets',
        title: 'List API Targets',
        description: 'List all registered API targets and their current status.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_discover_api_endpoints',
        title: 'Discover API Endpoints',
        description: 'Trigger endpoint discovery on an API target using crawling or spec import.',
        inputSchema: z.object({
          target_id: z.string().describe('Target ID to discover endpoints for'),
          method: z.enum(['crawl', 'js-crawl', 'cloudflare']).optional().describe('Discovery method'),
        }),
      },
      {
        name: 'utem_start_api_scan',
        title: 'Start API Scan',
        description: 'Start a security scan against an API target. Optionally specify which test categories to run.',
        inputSchema: z.object({
          target_id: z.string().describe('Target ID to scan'),
          tests: z.array(z.string()).optional().describe('Test categories to run (e.g. ["auth", "injection", "bola"])'),
        }),
      },
      {
        name: 'utem_get_api_findings',
        title: 'Get API Findings',
        description: 'Retrieve security findings from API scans. Filter by scan ID or severity.',
        inputSchema: z.object({
          scan_id: z.string().optional().describe('Filter by specific scan ID'),
          severity: z.string().optional().describe('Filter by severity (critical, high, medium, low)'),
        }),
      },
      {
        name: 'utem_get_toxic_combinations',
        title: 'Get Toxic Combinations',
        description: 'Get toxic API endpoint combinations — pairs of endpoints that together create exploitable attack chains.',
        inputSchema: z.object({
          target_id: z.string().optional().describe('Filter by target ID'),
        }),
      },
      {
        name: 'utem_import_har',
        title: 'Import HAR File',
        description: 'Import API traffic from a HAR (HTTP Archive) file to discover endpoints and parameters.',
        inputSchema: z.object({
          har_data: z.string().describe('HAR file content as JSON string'),
        }),
      },
      {
        name: 'utem_import_openapi',
        title: 'Import OpenAPI Spec',
        description: 'Import an OpenAPI/Swagger specification from a URL to register endpoints.',
        inputSchema: z.object({
          spec_url: z.string().describe('URL to the OpenAPI/Swagger specification'),
        }),
      },
      {
        name: 'utem_get_api_posture',
        title: 'Get API Posture',
        description: 'Get the overall security posture score and breakdown for an API target.',
        inputSchema: z.object({
          target_id: z.string().describe('Target ID to get posture for'),
        }),
      },
      {
        name: 'utem_list_api_changes',
        title: 'List API Changes',
        description: 'List recently detected API changes — new endpoints, removed endpoints, and parameter changes.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_trigger_cicd_scan',
        title: 'Trigger CI/CD Scan',
        description: 'Trigger an API security scan as part of a CI/CD pipeline.',
        inputSchema: z.object({
          target_id: z.string().describe('Target ID to scan'),
        }),
      },
      {
        name: 'utem_get_api_issues',
        title: 'Get API Issues',
        description: 'Get open API security issues and their remediation status.',
        inputSchema: z.object({
          status: z.string().optional().describe('Filter by status (open, in_progress, resolved)'),
        }),
      },
      {
        name: 'utem_create_custom_test',
        title: 'Create Custom Test',
        description: 'Create a custom API security test in the test library.',
        inputSchema: z.object({
          name: z.string().describe('Name for the custom test'),
          config: z.string().describe('Test configuration as JSON string'),
        }),
      },
      {
        name: 'utem_schedule_api_scan',
        title: 'Schedule API Scan',
        description: 'Schedule recurring API security scans using a cron expression.',
        inputSchema: z.object({
          target_id: z.string().describe('Target ID to schedule scans for'),
          cron: z.string().describe('Cron expression (e.g. "0 2 * * *" for daily at 2am)'),
        }),
      },
      {
        name: 'utem_analyze_jwt',
        title: 'Analyze JWT Token',
        description: 'Analyze a JWT token for security issues — weak algorithms, missing claims, expiry problems.',
        inputSchema: z.object({
          token: z.string().describe('JWT token string to analyze'),
        }),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_create_api_target': {
        const { url, name } = args as { url: string; name: string };
        // Backend (utem-apiwatch) expects field 'base_url', not 'url'
        const result = await this.client.post<{ id: string; name: string; base_url: string; status: string }>(
          '/api/v1/api-security/targets',
          { base_url: url, name },
        );
        return textResult(`API target created:\n- ID: ${result.id}\n- Name: ${result.name}\n- URL: ${result.base_url}\n- Status: ${result.status}`);
      }

      case 'utem_list_api_targets': {
        const result = await this.client.get<{ items: Array<{ id: string; name: string; url: string; status: string; endpoint_count: number }> }>(
          '/api/v1/api-security/targets',
        );
        if (!result.items?.length) return textResult('No API targets registered.');
        const table = formatTable(
          ['ID', 'Name', 'URL', 'Status', 'Endpoints'],
          result.items.map((t) => [t.id, t.name, t.url, t.status, t.endpoint_count]),
        );
        return textResult(`API Targets (${result.items.length}):\n\n${table}`);
      }

      case 'utem_discover_api_endpoints': {
        const { target_id, method } = args as { target_id: string; method?: string };
        const result = await this.client.post<{ job_id: string; status: string }>(
          `/api/v1/api-security/targets/${target_id}/discover`,
          method ? { method } : undefined,
        );
        if (result.job_id) {
          this.jobs.startJob(result.job_id, 'api-discovery');
        }
        return textResult(`Endpoint discovery started for target ${target_id}.\nJob ID: ${result.job_id ?? 'N/A'}\nStatus: ${result.status}`);
      }

      case 'utem_start_api_scan': {
        const { target_id, tests } = args as { target_id: string; tests?: string[] };
        const result = await this.client.post<{ scan_id: string; status: string }>(
          '/api/v1/api-security/scans',
          { target_id, ...(tests ? { tests } : {}) },
        );
        if (result.scan_id) {
          this.jobs.startJob(result.scan_id, 'api-scan');
        }
        return textResult(`API scan started:\n- Scan ID: ${result.scan_id}\n- Status: ${result.status}`);
      }

      case 'utem_get_api_findings': {
        const { scan_id, severity } = args as { scan_id?: string; severity?: string };
        const params: Record<string, unknown> = {};
        if (scan_id) params.scan_id = scan_id;
        if (severity) params.severity = severity;
        const result = await this.client.get<{ items: Array<{ id: string; title: string; severity: string; endpoint: string; status: string }> }>(
          '/api/v1/api-security/findings',
          params,
        );
        if (!result.items?.length) return textResult('No findings found.');
        const table = formatTable(
          ['ID', 'Title', 'Severity', 'Endpoint', 'Status'],
          result.items.map((f) => [f.id, f.title, f.severity, f.endpoint, f.status]),
        );
        return textResult(`API Security Findings (${result.items.length}):\n\n${table}`);
      }

      case 'utem_get_toxic_combinations': {
        const { target_id } = args as { target_id?: string };
        const params: Record<string, unknown> = {};
        if (target_id) params.target_id = target_id;
        const result = await this.client.get<{ items: Array<{ id: string; name: string; severity: string; endpoints: string[] }> }>(
          '/api/v1/api-security/endpoints/toxic',
          params,
        );
        if (!result.items?.length) return textResult('No toxic combinations detected.');
        const lines = result.items.map(
          (tc) => `- **${tc.name}** [${tc.severity}]: ${tc.endpoints.join(' + ')}`,
        );
        return textResult(`Toxic Combinations (${result.items.length}):\n\n${lines.join('\n')}`);
      }

      case 'utem_import_har': {
        const { har_data } = args as { har_data: string };
        const result = await this.client.post<{ endpoints_found: number; message: string }>(
          '/api/v1/api-security/traffic/import',
          { har_data },
        );
        return textResult(`HAR import complete:\n- Endpoints found: ${result.endpoints_found}\n- ${result.message}`);
      }

      case 'utem_import_openapi': {
        const { spec_url } = args as { spec_url: string };
        const result = await this.client.post<{ endpoints_found: number; message: string }>(
          '/api/v1/api-security/traffic/import-url',
          { spec_url },
        );
        return textResult(`OpenAPI import complete:\n- Endpoints found: ${result.endpoints_found}\n- ${result.message}`);
      }

      case 'utem_get_api_posture': {
        const { target_id } = args as { target_id: string };
        const result = await this.client.get<{ score: number; grade: string; categories: Record<string, number> }>(
          `/api/v1/api-security/targets/${target_id}/posture`,
        );
        const categories = Object.entries(result.categories || {})
          .map(([k, v]) => `  - ${k}: ${v}`)
          .join('\n');
        return textResult(`API Posture for ${target_id}:\n- Score: ${result.score}/100\n- Grade: ${result.grade}\n\nCategories:\n${categories}`);
      }

      case 'utem_list_api_changes': {
        const result = await this.client.get<{ items: Array<{ type: string; endpoint: string; detected_at: string; details: string }> }>(
          '/api/v1/api-security/changes',
        );
        if (!result.items?.length) return textResult('No recent API changes detected.');
        const table = formatTable(
          ['Type', 'Endpoint', 'Detected', 'Details'],
          result.items.map((c) => [c.type, c.endpoint, c.detected_at, c.details]),
        );
        return textResult(`API Changes (${result.items.length}):\n\n${table}`);
      }

      case 'utem_trigger_cicd_scan': {
        const { target_id } = args as { target_id: string };
        const result = await this.client.post<{ scan_id: string; status: string }>(
          '/api/v1/api-security/cicd/trigger',
          { target_id },
        );
        return textResult(`CI/CD scan triggered:\n- Scan ID: ${result.scan_id}\n- Status: ${result.status}`);
      }

      case 'utem_get_api_issues': {
        const { status } = args as { status?: string };
        const params: Record<string, unknown> = {};
        if (status) params.status = status;
        const result = await this.client.get<{ items: Array<{ id: string; title: string; severity: string; status: string; created_at: string }> }>(
          '/api/v1/api-security/issues',
          params,
        );
        if (!result.items?.length) return textResult('No API issues found.');
        const table = formatTable(
          ['ID', 'Title', 'Severity', 'Status', 'Created'],
          result.items.map((i) => [i.id, i.title, i.severity, i.status, i.created_at]),
        );
        return textResult(`API Issues (${result.items.length}):\n\n${table}`);
      }

      case 'utem_create_custom_test': {
        const { name, config } = args as { name: string; config: string };
        const result = await this.client.post<{ id: string; name: string }>(
          '/api/v1/api-security/tests-library/custom',
          { name, config: JSON.parse(config) },
        );
        return textResult(`Custom test created:\n- ID: ${result.id}\n- Name: ${result.name}`);
      }

      case 'utem_schedule_api_scan': {
        const { target_id, cron } = args as { target_id: string; cron: string };
        const result = await this.client.post<{ schedule_id: string; next_run: string }>(
          '/api/v1/api-security/schedules',
          { target_id, cron },
        );
        return textResult(`Scan scheduled:\n- Schedule ID: ${result.schedule_id}\n- Next run: ${result.next_run}`);
      }

      case 'utem_analyze_jwt': {
        const { token } = args as { token: string };
        const result = await this.client.post<{ algorithm: string; issues: string[]; expires_at: string; claims: Record<string, unknown> }>(
          '/api/v1/api-security/traffic/analyze-token',
          { token },
        );
        const issues = result.issues?.length
          ? result.issues.map((i) => `  - ${i}`).join('\n')
          : '  None detected';
        return textResult(
          `JWT Analysis:\n- Algorithm: ${result.algorithm}\n- Expires: ${result.expires_at}\n\nIssues:\n${issues}`,
        );
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
