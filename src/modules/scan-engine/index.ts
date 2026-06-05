/**
 * ScanEngineModule — wraps utem-platform-backend scan APIs.
 *
 * Tools: 15 (scan CRUD, CVE scanner, scan schedules)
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
import type {
  Scan,
  ScanResult,
  ScanModule,
  ScanSchedule,
  CVE,
} from '../../types/utem.js';
import type { PaginatedResponse } from '../../types/common.js';

// ---------------------------------------------------------------------------
// Input schemas
// ---------------------------------------------------------------------------

const StartScanInput = z.object({
  target: z.string().describe('Target host, IP, or domain to scan'),
  scan_type: z.string().optional().describe('Scan type (e.g. full, quick, passive)'),
  modules: z.array(z.string()).optional().describe('Specific scanner modules to run'),
});

const OrchestratedScanInput = z.object({
  target: z.string().describe('Domain, IP, or URL to scan'),
  scan_type: z.string().optional().default('full').describe('full, quick, or passive'),
  tools: z.array(z.string()).optional().describe('Specific tools to run (omit for all): nmap, nuclei, testssl, nikto, whatweb, subfinder, whois, dig, dnsenum'),
});

const ListScansInput = z.object({
  page: z.number().optional().default(1).describe('Page number'),
  page_size: z.number().optional().default(20).describe('Items per page'),
  status_filter: z.string().optional().describe('Filter by status (running, completed, failed)'),
});

const ScanIdInput = z.object({
  scan_id: z.string().describe('Scan ID'),
});

const GetScanResultsInput = z.object({
  scan_id: z.string().describe('Scan ID'),
  severity_filter: z.string().optional().describe('Filter findings by severity (critical, high, medium, low)'),
});

const GetScanLogsInput = z.object({
  scan_id: z.string().describe('Scan ID'),
  tail: z.number().optional().describe('Number of recent log lines to return'),
});

const StartCveScanInput = z.object({
  targets: z.array(z.string()).describe('List of targets to scan for CVEs'),
});

const SearchCvesInput = z.object({
  query: z.string().describe('Search query (CVE ID, keyword, product name)'),
  severity: z.string().optional().describe('Filter by severity (critical, high, medium, low)'),
  year: z.number().optional().describe('Filter by CVE year'),
});

const CveIdInput = z.object({
  cve_id: z.string().describe('CVE identifier (e.g. CVE-2024-1234)'),
});

const CreateScheduleInput = z.object({
  target: z.string().describe('Target host, IP, or domain'),
  cron: z.string().describe('Cron expression for schedule (e.g. "0 2 * * *")'),
  modules: z.array(z.string()).optional().describe('Scanner modules to run on schedule'),
});

// ---------------------------------------------------------------------------
// Tool definitions
// ---------------------------------------------------------------------------

const TOOLS: ToolDef[] = [
  {
    name: 'utem_start_scan',
    title: 'Start Scan',
    description:
      'Start a new security scan against a target. Returns the scan ID for tracking progress.',
    inputSchema: StartScanInput,
  },
  {
    name: 'utem_list_scans',
    title: 'List Scans',
    description:
      'List all scans with pagination and optional status filtering.',
    inputSchema: ListScansInput,
  },
  {
    name: 'utem_get_scan_status',
    title: 'Get Scan Status',
    description:
      'Get the current status and progress of a scan.',
    inputSchema: ScanIdInput,
  },
  {
    name: 'utem_get_scan_results',
    title: 'Get Scan Results',
    description:
      'Get the full results and findings of a completed scan, optionally filtered by severity.',
    inputSchema: GetScanResultsInput,
  },
  {
    name: 'utem_stop_scan',
    title: 'Stop Scan',
    description:
      'Stop a running scan. The scan will be marked as cancelled.',
    inputSchema: ScanIdInput,
  },
  {
    name: 'utem_delete_scan',
    title: 'Delete Scan',
    description:
      'Delete a scan and its results permanently.',
    inputSchema: ScanIdInput,
  },
  {
    name: 'utem_get_scan_logs',
    title: 'Get Scan Logs',
    description:
      'Get scanner output logs for a scan. Useful for debugging or monitoring progress.',
    inputSchema: GetScanLogsInput,
  },
  {
    name: 'utem_get_scan_live_activity',
    title: 'Get Scan Live Activity',
    description:
      'Get real-time activity feed for a running scan (discovered hosts, open ports, findings).',
    inputSchema: ScanIdInput,
  },
  {
    name: 'utem_list_scan_modules',
    title: 'List Scan Modules',
    description:
      'List all available scanner modules and their capabilities.',
    inputSchema: z.object({}),
  },
  {
    name: 'utem_start_cve_scan',
    title: 'Start CVE Scan',
    description:
      'Start a CVE vulnerability scan against one or more targets.',
    inputSchema: StartCveScanInput,
  },
  {
    name: 'utem_search_cves',
    title: 'Search CVEs',
    description:
      'Search the CVE database by keyword, severity, or year.',
    inputSchema: SearchCvesInput,
  },
  {
    name: 'utem_get_cve_details',
    title: 'Get CVE Details',
    description:
      'Get full details for a specific CVE including CVSS score, affected products, and references.',
    inputSchema: CveIdInput,
  },
  {
    name: 'utem_sync_cve_database',
    title: 'Sync CVE Database',
    description:
      'Trigger a sync of the local CVE database with upstream NVD/MITRE feeds.',
    inputSchema: z.object({}),
  },
  {
    name: 'utem_create_scan_schedule',
    title: 'Create Scan Schedule',
    description:
      'Create a recurring scan schedule with a cron expression.',
    inputSchema: CreateScheduleInput,
  },
  {
    name: 'utem_list_scan_schedules',
    title: 'List Scan Schedules',
    description:
      'List all configured scan schedules.',
    inputSchema: z.object({}),
  },
  {
    name: 'utem_orchestrated_scan',
    title: 'Orchestrated Multi-Tool Scan',
    description:
      'Run a coordinated multi-tool security scan (nmap + nuclei + testssl + nikto + whatweb + subfinder + header analysis) against a target. Returns unified findings sorted by severity.',
    inputSchema: OrchestratedScanInput,
  },
  {
    name: 'utem_list_scan_tools',
    title: 'List Available Scan Tools',
    description:
      'List all available security scan tools and check if they are reachable.',
    inputSchema: z.object({}),
  },
  {
    name: 'utem_analyze_headers',
    title: 'Analyze HTTP Security Headers',
    description:
      'Analyze HTTP security headers for a target URL. Checks CSP, HSTS, X-Frame-Options, cookie flags, server disclosure. Returns A+ to F grade.',
    inputSchema: z.object({
      url: z.string().describe('Target URL to analyze (e.g. https://example.com)'),
    }),
  },
  {
    name: 'utem_fingerprint_tech',
    title: 'Fingerprint Technologies',
    description:
      'Detect server software, frameworks, CMS, JS libraries, CDNs from HTTP headers and HTML. Flags end-of-life versions with CVE risk.',
    inputSchema: z.object({
      url: z.string().describe('Target URL to fingerprint'),
    }),
  },
  {
    name: 'utem_detect_waf',
    title: 'Detect Web Application Firewall',
    description:
      'Detect WAF presence and identify vendor (Cloudflare, AWS WAF, Imperva, ModSecurity, etc.) using benign test payloads. Reports any information leakage from WAF block pages.',
    inputSchema: z.object({
      url: z.string().describe('Target URL to test for WAF'),
    }),
  },
  {
    name: 'utem_analyze_cookies',
    title: 'Analyze Cookie Security',
    description:
      'Analyze cookie security for a target URL. Checks Secure, HttpOnly, SameSite flags. Identifies session cookies missing security attributes. Returns A to F grade.',
    inputSchema: z.object({
      url: z.string().describe('Target URL to analyze cookies for'),
    }),
  },
  {
    name: 'utem_check_form_security',
    title: 'Check Form Security',
    description:
      'Analyze HTML form security for a target URL. Checks for CSRF tokens, CAPTCHA presence, mixed content, and input validation. Returns A to F grade.',
    inputSchema: z.object({
      url: z.string().describe('Target URL to check forms on'),
    }),
  },
  {
    name: 'utem_check_ssl',
    title: 'Check SSL/TLS Configuration',
    description:
      'Check SSL/TLS certificate and configuration for a target URL. Validates certificate chain, expiry, protocol versions, and cipher strength.',
    inputSchema: z.object({
      url: z.string().describe('Target URL to check SSL/TLS for'),
    }),
  },
  {
    name: 'utem_full_assessment',
    title: 'Full External Assessment',
    description:
      'Run all external scanners (headers + fingerprint + WAF + SSL + cookies + forms) against a target. Returns combined graded results.',
    inputSchema: z.object({
      url: z.string().describe('Target URL for full assessment'),
    }),
  },
  {
    name: 'utem_register_target',
    title: 'Register External Target',
    description:
      'Register an external website/API for security assessment. No credentials needed — just provide the URL and name.',
    inputSchema: z.object({
      url: z.string().describe('Target URL (e.g. https://example.com)'),
      name: z.string().describe('Human-readable name for this target'),
      organization: z.string().optional().describe('Organization that owns this target'),
      industry: z.string().optional().describe('Industry (e.g. government, finance, healthcare)'),
    }),
  },
  {
    name: 'utem_generate_assessment_report',
    title: 'Generate Assessment Report',
    description:
      'Generate a comprehensive security assessment report for an external target. Runs all scanners and produces a structured report with findings, risk rating, and prioritized recommendations.',
    inputSchema: z.object({
      url: z.string().describe('Target URL to assess'),
      target_name: z.string().optional().describe('Name of the target'),
      organization: z.string().optional().describe('Organization name for the report'),
    }),
  },
];

// ---------------------------------------------------------------------------
// Module implementation
// ---------------------------------------------------------------------------

export class ScanEngineModule implements CapabilityModule {
  readonly name = 'scan-engine';
  readonly description =
    'Security scanning — start/stop/monitor scans, CVE lookups, scan scheduling';

  private client!: UtemApiClient;
  private jobManager!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobManager = jobManager;
  }

  getTools(): ToolDef[] {
    return TOOLS;
  }

  async handleToolCall(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    switch (toolName) {
      case 'utem_start_scan':
        return this.startScan(args as z.infer<typeof StartScanInput>);
      case 'utem_list_scans':
        return this.listScans(args as z.infer<typeof ListScansInput>);
      case 'utem_get_scan_status':
        return this.getScanStatus(args as z.infer<typeof ScanIdInput>);
      case 'utem_get_scan_results':
        return this.getScanResults(args as z.infer<typeof GetScanResultsInput>);
      case 'utem_stop_scan':
        return this.stopScan(args as z.infer<typeof ScanIdInput>);
      case 'utem_delete_scan':
        return this.deleteScan(args as z.infer<typeof ScanIdInput>);
      case 'utem_get_scan_logs':
        return this.getScanLogs(args as z.infer<typeof GetScanLogsInput>);
      case 'utem_get_scan_live_activity':
        return this.getScanLiveActivity(args as z.infer<typeof ScanIdInput>);
      case 'utem_list_scan_modules':
        return this.listScanModules();
      case 'utem_start_cve_scan':
        return this.startCveScan(args as z.infer<typeof StartCveScanInput>);
      case 'utem_search_cves':
        return this.searchCves(args as z.infer<typeof SearchCvesInput>);
      case 'utem_get_cve_details':
        return this.getCveDetails(args as z.infer<typeof CveIdInput>);
      case 'utem_sync_cve_database':
        return this.syncCveDatabase();
      case 'utem_create_scan_schedule':
        return this.createScanSchedule(args as z.infer<typeof CreateScheduleInput>);
      case 'utem_list_scan_schedules':
        return this.listScanSchedules();
      case 'utem_orchestrated_scan':
        return this.orchestratedScan(args as z.infer<typeof OrchestratedScanInput>);
      case 'utem_list_scan_tools':
        return this.listScanTools();
      case 'utem_analyze_headers':
        return this.analyzeHeaders(args as { url: string });
      case 'utem_fingerprint_tech':
        return this.fingerprintTech(args as { url: string });
      case 'utem_detect_waf':
        return this.detectWaf(args as { url: string });
      case 'utem_analyze_cookies':
        return this.analyzeCookies(args as { url: string });
      case 'utem_check_form_security':
        return this.checkFormSecurity(args as { url: string });
      case 'utem_check_ssl':
        return this.checkSsl(args as { url: string });
      case 'utem_full_assessment':
        return this.fullAssessment(args as { url: string });
      case 'utem_register_target':
        return this.registerTarget(args as { url: string; name: string; organization?: string; industry?: string });
      case 'utem_generate_assessment_report':
        return this.generateReport(args as { url: string; target_name?: string; organization?: string });
      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }

  // -------------------------------------------------------------------------
  // Scan CRUD
  // -------------------------------------------------------------------------

  private async startScan(
    input: z.infer<typeof StartScanInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const scan = await this.client.post<Scan>('/api/v1/scans/start', {
      scanname: `UTEM Scan: ${input.target}`,
      scantarget: input.target,
      usecase: input.scan_type === 'quick' ? 'investigate' : input.scan_type === 'passive' ? 'passive' : 'all',
      modules: input.modules || [],
    });

    this.jobManager.startJob(scan.id, 'scan');

    const lines = [
      `## Scan Started`,
      '',
      `| Field | Value |`,
      `| --- | --- |`,
      `| **Scan ID** | \`${scan.id}\` |`,
      `| **Target** | ${scan.target} |`,
      `| **Status** | ${scan.status} |`,
      scan.scan_type ? `| **Type** | ${scan.scan_type} |` : null,
      scan.modules?.length
        ? `| **Modules** | ${scan.modules.join(', ')} |`
        : null,
      '',
      `Use \`utem_get_scan_status\` to check progress.`,
    ];

    return textResult(lines.filter(Boolean).join('\n'));
  }

  private async listScans(
    input: z.infer<typeof ListScansInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const params: Record<string, unknown> = {
      page: input.page ?? 1,
      page_size: input.page_size ?? 20,
    };
    if (input.status_filter) params.status_filter = input.status_filter;

    const data = await this.client.get<PaginatedResponse<Scan>>(
      '/api/v1/scans',
      params,
    );

    if (!data.items.length) {
      return textResult('No scans found.');
    }

    const table = formatTable(
      ['ID', 'Target', 'Status', 'Type', 'Findings', 'Created'],
      data.items.map((s) => [
        s.id,
        s.target,
        s.status,
        s.scan_type ?? '-',
        s.findings_count ?? 0,
        s.created_at,
      ]),
    );

    return textResult(
      `## Scans (page ${data.page}/${Math.ceil(data.total / data.page_size)})\n\n${table}\n\nTotal: ${data.total}`,
    );
  }

  private async getScanStatus(
    input: z.infer<typeof ScanIdInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const scan = await this.client.get<Scan>(
      `/api/v1/scans/${input.scan_id}/status`,
    );

    const lines = [
      `## Scan Status`,
      '',
      `| Field | Value |`,
      `| --- | --- |`,
      `| **Scan ID** | \`${scan.id}\` |`,
      `| **Target** | ${scan.target} |`,
      `| **Status** | ${scan.status} |`,
      `| **Progress** | ${scan.progress ?? 0}% |`,
      scan.findings_count != null
        ? `| **Findings** | ${scan.findings_count} |`
        : null,
      scan.updated_at ? `| **Updated** | ${scan.updated_at} |` : null,
    ];

    return textResult(lines.filter(Boolean).join('\n'));
  }

  private async getScanResults(
    input: z.infer<typeof GetScanResultsInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const params: Record<string, unknown> = {};
    if (input.severity_filter) params.severity_filter = input.severity_filter;

    const result = await this.client.get<ScanResult>(
      `/api/v1/scans/${input.scan_id}`,
      params,
    );

    const summaryLines = Object.entries(result.summary || {}).map(
      ([k, v]) => `- **${k}**: ${v}`,
    );

    let findingsTable = 'No findings.';
    if (result.findings.length) {
      findingsTable = formatTable(
        ['ID', 'Type', 'Module', 'Severity'],
        result.findings.map((f) => [f.id, f.type, f.module, f.severity ?? '-']),
      );
    }

    return textResult(
      [
        `## Scan Results — \`${result.scan_id}\``,
        '',
        '### Summary',
        ...summaryLines,
        '',
        '### Findings',
        findingsTable,
      ].join('\n'),
    );
  }

  private async stopScan(
    input: z.infer<typeof ScanIdInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    await this.client.post(`/api/v1/scans/${input.scan_id}/stop`);
    return textResult(`Scan \`${input.scan_id}\` has been stopped.`);
  }

  private async deleteScan(
    input: z.infer<typeof ScanIdInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    await this.client.delete(`/api/v1/scans/${input.scan_id}`);
    return textResult(`Scan \`${input.scan_id}\` has been deleted.`);
  }

  private async getScanLogs(
    input: z.infer<typeof GetScanLogsInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const params: Record<string, unknown> = {};
    if (input.tail != null) params.tail = input.tail;

    const data = await this.client.get<{ logs: string[] }>(
      `/api/v1/scans/${input.scan_id}/logs`,
      params,
    );

    if (!data.logs?.length) {
      return textResult(`No logs available for scan \`${input.scan_id}\`.`);
    }

    return textResult(
      `## Scan Logs — \`${input.scan_id}\`\n\n\`\`\`\n${data.logs.join('\n')}\n\`\`\``,
    );
  }

  private async getScanLiveActivity(
    input: z.infer<typeof ScanIdInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.get<{
      activities: { timestamp: string; type: string; message: string }[];
    }>(`/api/v1/scans/${input.scan_id}/live-activity`);

    if (!data.activities?.length) {
      return textResult(`No live activity for scan \`${input.scan_id}\`.`);
    }

    const table = formatTable(
      ['Time', 'Type', 'Message'],
      data.activities.map((a) => [a.timestamp, a.type, a.message]),
    );

    return textResult(`## Live Activity — \`${input.scan_id}\`\n\n${table}`);
  }

  private async listScanModules(): Promise<
    import('../../types/mcp.js').CallToolResult
  > {
    const modules = await this.client.get<ScanModule[]>(
      '/api/v1/scans/modules',
    );

    if (!modules.length) {
      return textResult('No scanner modules available.');
    }

    const table = formatTable(
      ['Name', 'Category', 'Description'],
      modules.map((m) => [m.name, m.category, m.description]),
    );

    return textResult(`## Scanner Modules\n\n${table}`);
  }

  // -------------------------------------------------------------------------
  // CVE Scanner
  // -------------------------------------------------------------------------

  private async startCveScan(
    input: z.infer<typeof StartCveScanInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const result = await this.client.post<{ scan_id: string; status: string }>(
      '/api/v1/cve-scanner/scans',
      { targets: input.targets },
    );

    this.jobManager.startJob(result.scan_id, 'cve-scan');

    return textResult(
      [
        `## CVE Scan Started`,
        '',
        `| Field | Value |`,
        `| --- | --- |`,
        `| **Scan ID** | \`${result.scan_id}\` |`,
        `| **Status** | ${result.status} |`,
        `| **Targets** | ${input.targets.join(', ')} |`,
        '',
        `Use \`utem_get_scan_status\` to track progress.`,
      ].join('\n'),
    );
  }

  private async searchCves(
    input: z.infer<typeof SearchCvesInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    // Backend uses GET /cve-scanner/cves with query params (not POST /search)
    const params: Record<string, unknown> = {
      search: input.query,
      page: 1,
      page_size: 20,
    };
    if (input.severity) params.severity = input.severity;

    const data = await this.client.get<{ items: CVE[]; total: number }>(
      '/api/v1/cve-scanner/cves',
      params,
    );

    const cves = data.items || [];
    if (!cves.length) {
      return textResult(`No CVEs found for query: "${input.query}"`);
    }

    const table = formatTable(
      ['CVE ID', 'Severity', 'CVSS', 'Published', 'Description'],
      cves.map((c) => [
        c.cve_id,
        c.severity,
        c.cvss_score,
        c.published_date,
        (c.description || '').length > 80
          ? c.description.slice(0, 77) + '...'
          : c.description,
      ]),
    );

    return textResult(
      `## CVE Search Results — "${input.query}"\n\n${table}\n\nFound ${cves.length} of ${data.total} CVE(s).`,
    );
  }

  private async getCveDetails(
    input: z.infer<typeof CveIdInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const cve = await this.client.get<CVE>(
      `/api/v1/cve-scanner/cves/${input.cve_id}`,
    );

    const lines = [
      `## ${cve.cve_id}`,
      '',
      `| Field | Value |`,
      `| --- | --- |`,
      `| **Severity** | ${cve.severity} |`,
      `| **CVSS Score** | ${cve.cvss_score} |`,
      `| **Published** | ${cve.published_date} |`,
      '',
      `### Description`,
      cve.description,
    ];

    if (cve.affected_products?.length) {
      lines.push('', '### Affected Products');
      cve.affected_products.forEach((p) => lines.push(`- ${p}`));
    }

    return textResult(lines.join('\n'));
  }

  private async syncCveDatabase(): Promise<
    import('../../types/mcp.js').CallToolResult
  > {
    const result = await this.client.post<{
      status: string;
      message?: string;
    }>('/api/v1/cve-scanner/sync/trigger');

    return textResult(
      `## CVE Database Sync\n\n**Status**: ${result.status}\n${result.message ? `\n${result.message}` : ''}`,
    );
  }

  // -------------------------------------------------------------------------
  // Scan Schedules
  // -------------------------------------------------------------------------

  private async createScanSchedule(
    input: z.infer<typeof CreateScheduleInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const schedule = await this.client.post<ScanSchedule>(
      '/api/v1/scan-schedules',
      {
        target: input.target,
        cron: input.cron,
        modules: input.modules,
      },
    );

    return textResult(
      [
        `## Scan Schedule Created`,
        '',
        `| Field | Value |`,
        `| --- | --- |`,
        `| **Schedule ID** | \`${schedule.id}\` |`,
        `| **Target** | ${schedule.target} |`,
        `| **Cron** | \`${schedule.cron}\` |`,
        `| **Modules** | ${schedule.modules?.join(', ') || 'all'} |`,
        `| **Enabled** | ${schedule.enabled} |`,
      ].join('\n'),
    );
  }

  private async listScanSchedules(): Promise<
    import('../../types/mcp.js').CallToolResult
  > {
    const schedules = await this.client.get<ScanSchedule[]>(
      '/api/v1/scan-schedules',
    );

    if (!schedules.length) {
      return textResult('No scan schedules configured.');
    }

    const table = formatTable(
      ['ID', 'Target', 'Cron', 'Modules', 'Enabled'],
      schedules.map((s) => [
        s.id,
        s.target,
        s.cron,
        s.modules?.join(', ') || 'all',
        s.enabled ? 'Yes' : 'No',
      ]),
    );

    return textResult(`## Scan Schedules\n\n${table}`);
  }

  // -------------------------------------------------------------------------
  // Orchestrated Multi-Tool Scan
  // -------------------------------------------------------------------------

  private async orchestratedScan(
    input: z.infer<typeof OrchestratedScanInput>,
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const result = await this.client.post<Record<string, unknown>>(
      '/api/v1/orchestrator/scan',
      {
        target: input.target,
        scan_type: input.scan_type || 'full',
        tools: input.tools,
      },
    );

    // Format a human-readable summary
    const summary = result.summary as Record<string, number> | undefined;
    const findings = result.findings as Array<Record<string, string>> | undefined;
    const toolResults = result.tool_results as Array<Record<string, unknown>> | undefined;

    let text = `## Orchestrated Scan: ${input.target}\n\n`;
    text += `**Status:** ${result.status} | **Duration:** ${result.duration_ms}ms | **Type:** ${input.scan_type || 'full'}\n\n`;

    if (summary) {
      text += `### Summary\n`;
      text += `- Total findings: ${summary.total_findings}\n`;
      text += `- Critical: ${summary.critical} | High: ${summary.high} | Medium: ${summary.medium} | Low: ${summary.low} | Info: ${summary.info}\n`;
      text += `- Tools run: ${summary.tools_run} | Succeeded: ${summary.tools_succeeded} | Failed: ${summary.tools_failed}\n\n`;
    }

    if (toolResults?.length) {
      text += `### Tool Results\n`;
      for (const tr of toolResults) {
        const status = tr.status === 'success' ? '✅' : tr.status === 'error' ? '❌' : '⏭️';
        text += `${status} **${tr.tool}** (${tr.status}) — ${tr.duration_ms || 0}ms\n`;
      }
      text += '\n';
    }

    if (findings?.length) {
      text += `### Findings\n\n`;
      const findingTable = formatTable(
        ['Severity', 'Title', 'Source', 'Category'],
        findings.slice(0, 50).map((f) => [
          f.severity,
          f.title,
          f.source,
          f.category || '-',
        ]),
      );
      text += findingTable;
    }

    return textResult(text);
  }

  private async listScanTools(): Promise<
    import('../../types/mcp.js').CallToolResult
  > {
    const result = await this.client.get<Record<string, unknown>>(
      '/api/v1/orchestrator/tools',
    );

    const tools = result.tools as Array<Record<string, unknown>> | undefined;
    if (!tools?.length) {
      return textResult('No scan tools available.');
    }

    const table = formatTable(
      ['Tool', 'Description', 'Available', 'Source'],
      tools.map((t) => [
        String(t.name),
        String(t.description),
        t.available ? '✅' : '❌',
        String(t.source),
      ]),
    );

    return textResult(`## Available Scan Tools\n\n**Kali MCP:** ${result.kali_mcp_status}\n\n${table}`);
  }

  // -------------------------------------------------------------------------
  // External scanners (headers, fingerprint, WAF, full assessment)
  // -------------------------------------------------------------------------

  private async analyzeHeaders(
    input: { url: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      url: string;
      grade: string;
      score: number;
      present: Array<{ header: string; value: string }>;
      missing: string[];
      findings: Array<{ title: string; severity: string; detail: string; recommendation: string }>;
      status_code: number | null;
      error: string | null;
    }>('/api/v1/external-scan/headers', { url: input.url });

    if (data.error) {
      return textResult(`Header analysis failed for ${input.url}: ${data.error}`, true);
    }

    const presentList = data.present
      .map((h) => `  ✅ ${h.header}: ${h.value}`)
      .join('\n');
    const missingList = data.missing
      .map((h) => `  ❌ ${h}`)
      .join('\n');
    const findingsTable = data.findings.length
      ? formatTable(
          ['Severity', 'Finding', 'Recommendation'],
          data.findings.map((f) => [f.severity, f.title, f.recommendation]),
        )
      : 'No findings.';

    return textResult(
      `## HTTP Security Header Analysis — ${data.url}\n\n` +
      `**Grade: ${data.grade}** (Score: ${data.score}/100)\n` +
      `**HTTP Status:** ${data.status_code}\n\n` +
      `### Present Headers\n${presentList || '  None'}\n\n` +
      `### Missing Headers\n${missingList || '  None'}\n\n` +
      `### Findings\n\n${findingsTable}`,
    );
  }

  private async fingerprintTech(
    input: { url: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      url: string;
      technologies: Array<{ name: string; version: string; source: string; confidence: string; category: string }>;
      eol_warnings: Array<{ technology: string; version: string; severity: string; detail: string }>;
      total: number;
      error?: string;
    }>('/api/v1/external-scan/fingerprint', { url: input.url });

    if (data.error) {
      return textResult(`Fingerprint failed for ${input.url}: ${data.error}`, true);
    }

    const techTable = data.technologies.length
      ? formatTable(
          ['Technology', 'Version', 'Category', 'Confidence', 'Source'],
          data.technologies.map((t) => [t.name, t.version || '-', t.category, t.confidence, t.source]),
        )
      : 'No technologies detected.';

    const eolSection = data.eol_warnings.length
      ? '\n\n### EOL/Vulnerable Versions\n\n' + data.eol_warnings
          .map((w) => `  ⚠️ **${w.severity}** — ${w.detail}`)
          .join('\n')
      : '';

    return textResult(
      `## Technology Fingerprint — ${data.url}\n\n` +
      `**${data.total} technologies detected**\n\n${techTable}${eolSection}`,
    );
  }

  private async detectWaf(
    input: { url: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      url: string;
      detected: boolean;
      waf_name: string | null;
      confidence: string;
      evidence: string[];
      block_behavior: string | null;
      info_leakage: string[];
      all_detected?: string[];
      error?: string;
    }>('/api/v1/external-scan/waf', { url: input.url });

    if (data.error) {
      return textResult(`WAF detection failed for ${input.url}: ${data.error}`, true);
    }

    if (!data.detected) {
      return textResult(`## WAF Detection — ${data.url}\n\n**No WAF detected.** The target does not appear to be protected by a Web Application Firewall.`);
    }

    const evidenceList = data.evidence.map((e) => `  - ${e}`).join('\n');
    const leakList = data.info_leakage.length
      ? '\n\n### Information Leakage\n' + data.info_leakage.map((l) => `  ⚠️ ${l}`).join('\n')
      : '';

    return textResult(
      `## WAF Detection — ${data.url}\n\n` +
      `**WAF Detected: ${data.waf_name}** (Confidence: ${data.confidence})\n` +
      `**Block Behavior:** ${data.block_behavior}\n\n` +
      `### Evidence\n${evidenceList}${leakList}`,
    );
  }

  private async registerTarget(
    input: { url: string; name: string; organization?: string; industry?: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      id: string; url: string; name: string; organization: string; status: string; created_at: string;
    }>('/api/v1/external-scan/targets', {
      url: input.url,
      name: input.name,
      organization: input.organization || '',
      industry: input.industry || '',
    });
    return textResult(
      `External target registered:\n- ID: ${data.id}\n- Name: ${data.name}\n- URL: ${data.url}\n- Status: ${data.status}\n\nUse \`utem_generate_assessment_report\` to run a full assessment.`,
    );
  }

  private async generateReport(
    input: { url: string; target_name?: string; organization?: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      report_type: string;
      generated_at: string;
      target: { url: string; name: string; organization: string };
      executive_summary: {
        overall_risk: string;
        total_findings: number;
        severity_breakdown: Record<string, number>;
        header_grade: string;
        header_score: number;
        technologies_detected: number;
        eol_warnings: number;
        waf_detected: boolean;
        waf_name: string | null;
        ssl_grade?: string;
        cookie_grade?: string;
        form_grade?: string;
      };
      findings: Array<{ title: string; severity: string; detail: string; category: string; recommendation: string }>;
      recommendations: Array<{ priority: number; title: string; detail: string; effort: string; impact: string }>;
    }>('/api/v1/external-scan/report', {
      url: input.url,
      target_name: input.target_name || '',
      organization: input.organization || '',
    });

    const es = data.executive_summary;
    const findingsByCategory: Record<string, string[]> = {};
    for (const f of data.findings) {
      const cat = f.category || 'General';
      if (!findingsByCategory[cat]) findingsByCategory[cat] = [];
      findingsByCategory[cat].push(`  - [${f.severity}] ${f.title}`);
    }

    const findingsSection = Object.entries(findingsByCategory)
      .map(([cat, items]) => `**${cat}**\n${items.join('\n')}`)
      .join('\n\n');

    const recsSection = data.recommendations
      .map((r) => `${r.priority}. **${r.title}** (Effort: ${r.effort}, Impact: ${r.impact})\n   ${r.detail}`)
      .join('\n');

    return textResult(
      `# Security Assessment Report — ${data.target.name || data.target.url}\n\n` +
      `**Organization:** ${data.target.organization || 'N/A'}\n` +
      `**Generated:** ${data.generated_at}\n\n` +
      `## Executive Summary\n\n` +
      `| Metric | Value |\n|--------|-------|\n` +
      `| Overall Risk | **${es.overall_risk}** |\n` +
      `| Total Findings | ${es.total_findings} |\n` +
      `| Critical | ${es.severity_breakdown.CRITICAL || 0} |\n` +
      `| High | ${es.severity_breakdown.HIGH || 0} |\n` +
      `| Medium | ${es.severity_breakdown.MEDIUM || 0} |\n` +
      `| Header Grade | ${es.header_grade} (${es.header_score}/100) |\n` +
      `| Technologies | ${es.technologies_detected} |\n` +
      `| EOL Warnings | ${es.eol_warnings} |\n` +
      `| WAF | ${es.waf_detected ? es.waf_name : 'Not Detected'} |\n` +
      `| SSL Grade | ${es.ssl_grade || 'N/A'} |\n` +
      `| Cookie Grade | ${es.cookie_grade || 'N/A'} |\n` +
      `| Form Grade | ${es.form_grade || 'N/A'} |\n\n` +
      `## Findings\n\n${findingsSection}\n\n` +
      `## Recommendations\n\n${recsSection}`,
    );
  }

  private async fullAssessment(
    input: { url: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      url: string;
      timestamp: string;
      headers: { grade: string; score: number; findings: Array<{ title: string; severity: string }> };
      fingerprint: { technologies: Array<{ name: string; version: string; category: string }>; eol_warnings: Array<{ detail: string }> };
      waf: { detected: boolean; waf_name: string | null; confidence: string; info_leakage: string[] };
      ssl?: { grade: string; findings: Array<{ title: string; severity: string }> };
      cookies?: { grade: string; total_cookies: number; findings: Array<{ title: string; severity: string }> };
      forms?: { grade: string; total_forms: number; form_analyses: Array<{ findings: Array<{ severity: string; issue: string }> }> };
    }>('/api/v1/external-scan/full', { url: input.url });

    const headerFindings = (data.headers.findings || [])
      .map((f) => `  - [${f.severity}] ${f.title}`)
      .join('\n') || '  None';

    const techList = (data.fingerprint.technologies || [])
      .map((t) => `  - ${t.name}${t.version ? ' ' + t.version : ''} (${t.category})`)
      .join('\n') || '  None detected';

    const eolList = (data.fingerprint.eol_warnings || [])
      .map((w) => `  ⚠️ ${w.detail}`)
      .join('\n');

    const wafStatus = data.waf.detected
      ? `**${data.waf.waf_name}** (${data.waf.confidence} confidence)`
      : 'No WAF detected';

    const leaks = (data.waf.info_leakage || []).length
      ? '\n  Info leakage: ' + data.waf.info_leakage.join(', ')
      : '';

    // New scanner sections (ssl, cookies, forms)
    const sslSection = data.ssl
      ? `\n### SSL/TLS: Grade ${data.ssl.grade || 'N/A'}\n` +
        (data.ssl.findings || []).map((f: { severity: string; title: string }) => `  - [${f.severity}] ${f.title}`).join('\n')
      : '';

    const cookieSection = data.cookies
      ? `\n### Cookie Security: Grade ${data.cookies.grade || 'N/A'}\n` +
        `  Total cookies: ${data.cookies.total_cookies || 0}\n` +
        (data.cookies.findings || []).map((f: { severity: string; title: string }) => `  - [${f.severity}] ${f.title}`).join('\n')
      : '';

    const formSection = data.forms
      ? `\n### Form Security: Grade ${data.forms.grade || 'N/A'}\n` +
        `  Total forms: ${data.forms.total_forms || 0}\n` +
        (data.forms.form_analyses || []).flatMap((fa: { findings: Array<{ severity: string; issue: string }> }) =>
          (fa.findings || []).map((f) => `  - [${f.severity}] ${f.issue}`),
        ).join('\n')
      : '';

    return textResult(
      `## Full External Assessment — ${data.url}\n\n` +
      `**Timestamp:** ${data.timestamp}\n\n` +
      `### Security Headers: Grade ${data.headers.grade} (${data.headers.score}/100)\n${headerFindings}\n\n` +
      `### Technologies Detected\n${techList}\n` +
      (eolList ? `\n### EOL Warnings\n${eolList}\n` : '') +
      `\n### WAF: ${wafStatus}${leaks}` +
      sslSection + cookieSection + formSection,
    );
  }

  // -------------------------------------------------------------------------
  // New external scanners: cookies, forms, SSL
  // -------------------------------------------------------------------------

  private async analyzeCookies(
    input: { url: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      url: string;
      grade: string;
      total_cookies: number;
      cookies: Array<{
        name: string;
        is_session_cookie: boolean;
        flags_present: string[];
        flags_missing: string[];
        findings: Array<{ title: string; severity: string; detail: string }>;
      }>;
      findings: Array<{ title: string; severity: string; detail: string; recommendation: string }>;
      error?: string;
    }>('/api/v1/external-scan/cookies', { url: input.url });

    if (data.error) {
      return textResult(`Cookie analysis failed for ${input.url}: ${data.error}`, true);
    }

    const cookieList = (data.cookies || [])
      .map((c) => {
        const flags = c.flags_present.length ? c.flags_present.join(', ') : 'none';
        const missing = c.flags_missing.length ? c.flags_missing.join(', ') : 'none';
        const session = c.is_session_cookie ? ' [SESSION]' : '';
        return `  - **${c.name}**${session}: present=[${flags}] missing=[${missing}]`;
      })
      .join('\n') || '  No cookies found';

    const findingsTable = (data.findings || []).length
      ? formatTable(
          ['Severity', 'Finding', 'Recommendation'],
          data.findings.map((f) => [f.severity, f.title, f.recommendation]),
        )
      : 'No findings.';

    return textResult(
      `## Cookie Security Analysis — ${data.url}\n\n` +
      `**Grade: ${data.grade}** | Cookies found: ${data.total_cookies}\n\n` +
      `### Cookies\n${cookieList}\n\n` +
      `### Findings\n\n${findingsTable}`,
    );
  }

  private async checkFormSecurity(
    input: { url: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      url: string;
      grade: string;
      total_forms: number;
      form_analyses: Array<{
        form_index: number;
        action: string;
        method: string;
        has_csrf: boolean;
        has_captcha: boolean;
        findings: Array<{ issue: string; severity: string; description: string; recommendation: string }>;
      }>;
      page_findings: Array<{ issue: string; severity: string; description: string; recommendation: string }>;
      error?: string;
    }>('/api/v1/external-scan/forms', { url: input.url });

    if (data.error) {
      return textResult(`Form security check failed for ${input.url}: ${data.error}`, true);
    }

    const formSections = (data.form_analyses || []).map((fa) => {
      const findings = fa.findings.length
        ? fa.findings.map((f) => `    - [${f.severity}] ${f.issue}: ${f.description}`).join('\n')
        : '    No issues found';
      return `  **Form #${fa.form_index + 1}** → ${fa.method} ${fa.action}\n` +
        `    CSRF: ${fa.has_csrf ? '✅' : '❌'} | CAPTCHA: ${fa.has_captcha ? '✅' : '❌'}\n${findings}`;
    }).join('\n\n') || '  No forms found';

    const pageFindings = (data.page_findings || [])
      .map((f) => `  - [${f.severity}] ${f.issue}: ${f.description}`)
      .join('\n');

    return textResult(
      `## Form Security Analysis — ${data.url}\n\n` +
      `**Grade: ${data.grade}** | Forms found: ${data.total_forms}\n\n` +
      `### Forms\n${formSections}\n` +
      (pageFindings ? `\n### Page-Level Findings\n${pageFindings}` : ''),
    );
  }

  private async checkSsl(
    input: { url: string },
  ): Promise<import('../../types/mcp.js').CallToolResult> {
    const data = await this.client.post<{
      url: string;
      grade: string;
      score: number;
      certificate: {
        subject: string;
        issuer: string;
        not_before: string;
        not_after: string;
        serial: string;
        self_signed: boolean;
      } | null;
      protocol: string;
      chain_valid: boolean;
      findings: Array<{ title: string; severity: string; detail: string; recommendation: string }>;
      error?: string;
    }>('/api/v1/external-scan/ssl', { url: input.url });

    if (data.error) {
      return textResult(`SSL check failed for ${input.url}: ${data.error}`, true);
    }

    const cert = data.certificate;
    const certInfo = cert
      ? `### Certificate\n` +
        `  Subject: ${cert.subject}\n` +
        `  Issuer: ${cert.issuer}\n` +
        `  Valid: ${cert.not_before} → ${cert.not_after}\n` +
        `  Self-signed: ${cert.self_signed ? '⚠️ YES' : 'No'}\n` +
        `  Chain valid: ${data.chain_valid ? '✅' : '❌'}\n` +
        `  Protocol: ${data.protocol}`
      : '  No certificate data available';

    const findingsTable = (data.findings || []).length
      ? formatTable(
          ['Severity', 'Finding', 'Recommendation'],
          data.findings.map((f) => [f.severity, f.title, f.recommendation]),
        )
      : 'No findings.';

    return textResult(
      `## SSL/TLS Analysis — ${data.url}\n\n` +
      `**Grade: ${data.grade}** (Score: ${data.score}/100)\n\n` +
      `${certInfo}\n\n` +
      `### Findings\n\n${findingsTable}`,
    );
  }
}
