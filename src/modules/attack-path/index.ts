/**
 * AttackPathModule — MCP tools for the UTEM Attack Path Modeling (APM) service.
 *
 * All endpoints target utem-apm, proxied via utem-platform-backend at /api/v1/apm/*.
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
import type { CallToolResult } from '../../types/mcp.js';
import type {
  AttackPath,
  ChokePoint,
  MitreTechnique,
} from '../../types/utem.js';

// ── Zod Schemas ────────────────────────────────────────────────────────

const GenerateAttackPathsSchema = z.object({
  source_asset: z.string().optional().describe('Source asset ID or name'),
  target_asset: z.string().optional().describe('Target asset ID or name'),
  entry_points: z.array(z.string()).optional().describe('Entry point asset IDs'),
  critical_assets: z.array(z.string()).optional().describe('Critical asset IDs to protect'),
});

const ListAttackPathsSchema = z.object({
  page: z.number().optional().describe('Page number for pagination'),
});

const GetAttackPathSchema = z.object({
  path_id: z.string().describe('Attack path ID'),
});

const GetAttackGraphSchema = z.object({
  layout: z.string().optional().describe('Graph layout algorithm (e.g. "dagre", "force")'),
});

const RunMonteCarloSchema = z.object({
  iterations: z.number().optional().default(1000).describe('Number of Monte Carlo iterations (default: 1000)'),
});

const SimulateRemediationSchema = z.object({
  actions: z.array(z.string()).describe('List of remediation actions to simulate'),
});

const GetMitreTechniquesSchema = z.object({
  tactic_filter: z.string().optional().describe('Filter techniques by MITRE ATT&CK tactic'),
});

const ExecutePlaybookSchema = z.object({
  playbook_id: z.string().describe('Playbook ID to execute'),
});

const GetVisualizationSchema = z.object({
  type: z
    .enum(['force', '3d', 'heatmap', 'attack-flow'])
    .optional()
    .describe('Visualization type: "force", "3d", "heatmap", or "attack-flow"'),
});

const GenerateReportSchema = z.object({
  report_type: z.string().optional().describe('Type of report to generate'),
  format: z
    .enum(['pdf', 'json'])
    .optional()
    .describe('Report output format: "pdf" or "json"'),
});

const EmptySchema = z.object({});

// ── Module ─────────────────────────────────────────────────────────────

export class AttackPathModule implements CapabilityModule {
  readonly name = 'attack-path';
  readonly description =
    'Attack path modeling, risk analysis, MITRE ATT&CK mapping, remediation simulation, and executive reporting via the UTEM APM engine.';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_generate_attack_paths',
        title: 'Generate Attack Paths',
        description:
          'Generate attack paths between assets. Optionally scope to a specific source and/or target asset.',
        inputSchema: GenerateAttackPathsSchema,
      },
      {
        name: 'utem_list_attack_paths',
        title: 'List Attack Paths',
        description: 'List all discovered attack paths with pagination.',
        inputSchema: ListAttackPathsSchema,
      },
      {
        name: 'utem_get_attack_path',
        title: 'Get Attack Path Detail',
        description: 'Retrieve full details for a specific attack path by ID.',
        inputSchema: GetAttackPathSchema,
      },
      {
        name: 'utem_identify_choke_points',
        title: 'Identify Choke Points',
        description:
          'Identify network choke points — assets through which many attack paths converge.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_get_attack_graph',
        title: 'Get Attack Graph',
        description:
          'Retrieve the full attack graph with optional layout algorithm.',
        inputSchema: GetAttackGraphSchema,
      },
      {
        name: 'utem_run_monte_carlo',
        title: 'Run Monte Carlo Simulation',
        description:
          'Run a Monte Carlo simulation to estimate probabilistic risk across attack paths.',
        inputSchema: RunMonteCarloSchema,
      },
      {
        name: 'utem_simulate_remediation',
        title: 'Simulate Remediation Impact',
        description:
          'Simulate the impact of remediation actions on the attack graph and risk posture.',
        inputSchema: SimulateRemediationSchema,
      },
      {
        name: 'utem_prioritize_remediation',
        title: 'Prioritize Remediation',
        description:
          'Compute a prioritized list of remediation actions ranked by risk reduction.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_get_mitre_techniques',
        title: 'Get MITRE ATT&CK Techniques',
        description:
          'List MITRE ATT&CK techniques mapped to the environment. Optionally filter by tactic.',
        inputSchema: GetMitreTechniquesSchema,
      },
      {
        name: 'utem_sync_mitre_attack',
        title: 'Sync MITRE ATT&CK Data',
        description:
          'Sync the latest MITRE ATT&CK framework data into the platform.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_get_risk_metrics',
        title: 'Get Risk Metrics',
        description:
          'Retrieve aggregated risk metrics across all attack paths.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_run_comprehensive_analysis',
        title: 'Run Comprehensive Analysis',
        description:
          'Trigger a full comprehensive analysis combining attack paths, risk scoring, and MITRE mapping.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_execute_playbook',
        title: 'Execute Playbook',
        description: 'Execute a response playbook by ID.',
        inputSchema: ExecutePlaybookSchema,
      },
      {
        name: 'utem_list_playbooks',
        title: 'List Playbooks',
        description: 'List all available response playbooks.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_get_network_topology',
        title: 'Get Network Topology',
        description:
          'Retrieve the network topology graph showing asset connectivity.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_detect_segmentation_bypass',
        title: 'Detect Segmentation Bypass',
        description:
          'Detect paths that bypass network segmentation controls.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_run_correlation',
        title: 'Run Correlation Analysis',
        description:
          'Correlate findings across scanners, threat intel, and attack paths.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_get_visualization',
        title: 'Get Visualization Data',
        description:
          'Get visualization data for the attack graph. Supports force-graph, 3D, heatmap, and attack-flow views.',
        inputSchema: GetVisualizationSchema,
      },
      {
        name: 'utem_get_executive_dashboard',
        title: 'Get Executive Dashboard',
        description:
          'Retrieve the executive-level risk dashboard with summary metrics.',
        inputSchema: EmptySchema,
      },
      {
        name: 'utem_generate_report',
        title: 'Generate Report',
        description:
          'Generate an attack path analysis report in PDF or JSON format.',
        inputSchema: GenerateReportSchema,
      },
    ];
  }

  async handleToolCall(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_generate_attack_paths':
        return this.generateAttackPaths(args);
      case 'utem_list_attack_paths':
        return this.listAttackPaths(args);
      case 'utem_get_attack_path':
        return this.getAttackPath(args);
      case 'utem_identify_choke_points':
        return this.identifyChokePoints();
      case 'utem_get_attack_graph':
        return this.getAttackGraph(args);
      case 'utem_run_monte_carlo':
        return this.runMonteCarlo(args);
      case 'utem_simulate_remediation':
        return this.simulateRemediation(args);
      case 'utem_prioritize_remediation':
        return this.prioritizeRemediation();
      case 'utem_get_mitre_techniques':
        return this.getMitreTechniques(args);
      case 'utem_sync_mitre_attack':
        return this.syncMitreAttack();
      case 'utem_get_risk_metrics':
        return this.getRiskMetrics();
      case 'utem_run_comprehensive_analysis':
        return this.runComprehensiveAnalysis();
      case 'utem_execute_playbook':
        return this.executePlaybook(args);
      case 'utem_list_playbooks':
        return this.listPlaybooks();
      case 'utem_get_network_topology':
        return this.getNetworkTopology();
      case 'utem_detect_segmentation_bypass':
        return this.detectSegmentationBypass();
      case 'utem_run_correlation':
        return this.runCorrelation();
      case 'utem_get_visualization':
        return this.getVisualization(args);
      case 'utem_get_executive_dashboard':
        return this.getExecutiveDashboard();
      case 'utem_generate_report':
        return this.generateReport(args);
      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }

  // ── Tool Implementations ───────────────────────────────────────────

  private async generateAttackPaths(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const parsed = GenerateAttackPathsSchema.parse(args);
    const body: Record<string, unknown> = {};
    if (parsed.source_asset) body.source_asset = parsed.source_asset;
    if (parsed.target_asset) body.target_asset = parsed.target_asset;
    // Backend expects entry_points and critical_assets arrays
    body.entry_points = parsed.entry_points || (parsed.source_asset ? [parsed.source_asset] : ['internet']);
    body.critical_assets = parsed.critical_assets || (parsed.target_asset ? [parsed.target_asset] : []);

    const result = await this.client.post<{
      paths: AttackPath[];
      total: number;
    }>('/api/v1/apm/attack-paths/generate', body);

    if (!result.paths?.length) {
      return textResult('No attack paths generated. The attack graph may be empty — run asset discovery and vulnerability scans first.');
    }

    const table = formatTable(
      ['ID', 'Source', 'Target', 'Hops', 'Risk Score', 'Techniques'],
      result.paths.map((p) => [
        p.id,
        p.source,
        p.target,
        p.hops.length.toString(),
        p.risk_score.toString(),
        p.techniques.join(', '),
      ]),
    );

    return textResult(
      `## Attack Paths Generated\n\n**Total paths:** ${result.total}\n\n${table}`,
    );
  }

  private async listAttackPaths(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const parsed = ListAttackPathsSchema.parse(args);
    const params: Record<string, unknown> = {};
    if (parsed.page !== undefined) params.page = parsed.page;

    const result = await this.client.get<{
      items: AttackPath[];
      total: number;
      page: number;
      page_size: number;
    }>('/api/v1/apm/attack-paths', params);

    if (!result.items?.length) {
      return textResult('No attack paths found. Generate attack paths first using `utem_generate_attack_paths`.');
    }

    const table = formatTable(
      ['ID', 'Source', 'Target', 'Hops', 'Risk Score'],
      result.items.map((p) => [
        p.id,
        p.source,
        p.target,
        p.hops.length.toString(),
        p.risk_score.toString(),
      ]),
    );

    return textResult(
      `## Attack Paths (Page ${result.page}/${Math.ceil(result.total / result.page_size)})\n\n**Total:** ${result.total}\n\n${table}`,
    );
  }

  private async getAttackPath(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const { path_id } = GetAttackPathSchema.parse(args);
    const path = await this.client.get<AttackPath>(
      `/api/v1/apm/attack-paths/${path_id}`,
    );

    const hopsFormatted = path.hops
      .map((h, i) => `${i + 1}. ${h}`)
      .join('\n');

    return textResult(
      `## Attack Path: ${path.id}\n\n` +
        `- **Source:** ${path.source}\n` +
        `- **Target:** ${path.target}\n` +
        `- **Risk Score:** ${path.risk_score}\n` +
        `- **Techniques:** ${path.techniques.join(', ')}\n\n` +
        `### Hops\n${hopsFormatted}`,
    );
  }

  private async identifyChokePoints(): Promise<CallToolResult> {
    const result = await this.client.post<{
      choke_points: ChokePoint[];
    }>('/api/v1/apm/choke-points/identify');

    if (!result.choke_points?.length) {
      return textResult('No choke points identified. Generate attack paths first.');
    }

    const table = formatTable(
      ['ID', 'Asset', 'Centrality Score', 'Paths Through'],
      result.choke_points.map((cp) => [
        cp.id,
        cp.asset,
        cp.centrality_score.toFixed(3),
        cp.paths_through.toString(),
      ]),
    );

    return textResult(
      `## Choke Points\n\nAssets through which multiple attack paths converge:\n\n${table}`,
    );
  }

  private async getAttackGraph(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const parsed = GetAttackGraphSchema.parse(args);
    const params: Record<string, unknown> = {};
    if (parsed.layout) params.layout = parsed.layout;

    const result = await this.client.get<{
      nodes: { id: string; label: string; type: string }[];
      edges: { source: string; target: string; technique?: string }[];
    }>('/api/v1/apm/attack-paths', params);

    const nodeCount = result.nodes?.length ?? 0;
    const edgeCount = result.edges?.length ?? 0;

    if (!nodeCount) {
      return textResult('Attack graph is empty. Run discovery and generate attack paths first.');
    }

    const nodeTable = formatTable(
      ['ID', 'Label', 'Type'],
      (result.nodes || []).slice(0, 20).map((n) => [n.id, n.label, n.type]),
    );

    return textResult(
      `## Attack Graph\n\n` +
        `- **Nodes:** ${nodeCount}\n` +
        `- **Edges:** ${edgeCount}\n` +
        `${parsed.layout ? `- **Layout:** ${parsed.layout}\n` : ''}` +
        `\n### Nodes (top 20)\n${nodeTable}`,
    );
  }

  private async runMonteCarlo(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const parsed = RunMonteCarloSchema.parse(args);
    const result = await this.client.post<{
      iterations: number;
      mean_risk: number;
      p95_risk: number;
      p99_risk: number;
      std_deviation: number;
      high_risk_paths: number;
    }>('/api/v1/apm/analysis/monte-carlo', {
      iterations: parsed.iterations,
    });

    return textResult(
      `## Monte Carlo Simulation Results\n\n` +
        `- **Iterations:** ${result.iterations}\n` +
        `- **Mean Risk:** ${result.mean_risk?.toFixed(2)}\n` +
        `- **P95 Risk:** ${result.p95_risk?.toFixed(2)}\n` +
        `- **P99 Risk:** ${result.p99_risk?.toFixed(2)}\n` +
        `- **Std Deviation:** ${result.std_deviation?.toFixed(2)}\n` +
        `- **High-Risk Paths:** ${result.high_risk_paths}`,
    );
  }

  private async simulateRemediation(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const parsed = SimulateRemediationSchema.parse(args);
    const result = await this.client.post<{
      original_risk: number;
      residual_risk: number;
      risk_reduction: number;
      paths_eliminated: number;
      paths_remaining: number;
      actions_applied: string[];
    }>('/api/v1/apm/analysis/remediation-impact', {
      actions: parsed.actions,
    });

    const actionsFormatted = result.actions_applied
      .map((a) => `- ${a}`)
      .join('\n');

    return textResult(
      `## Remediation Impact Simulation\n\n` +
        `- **Original Risk:** ${result.original_risk}\n` +
        `- **Residual Risk:** ${result.residual_risk}\n` +
        `- **Risk Reduction:** ${result.risk_reduction}%\n` +
        `- **Paths Eliminated:** ${result.paths_eliminated}\n` +
        `- **Paths Remaining:** ${result.paths_remaining}\n\n` +
        `### Actions Applied\n${actionsFormatted}`,
    );
  }

  private async prioritizeRemediation(): Promise<CallToolResult> {
    const result = await this.client.post<{
      actions: {
        action: string;
        priority: number;
        risk_reduction: number;
        effort: string;
        affected_paths: number;
      }[];
    }>('/api/v1/apm/analysis/prioritize');

    if (!result.actions?.length) {
      return textResult('No remediation actions to prioritize. Generate attack paths first.');
    }

    const table = formatTable(
      ['Priority', 'Action', 'Risk Reduction', 'Effort', 'Affected Paths'],
      result.actions.map((a) => [
        a.priority.toString(),
        a.action,
        `${a.risk_reduction}%`,
        a.effort,
        a.affected_paths.toString(),
      ]),
    );

    return textResult(`## Prioritized Remediation Actions\n\n${table}`);
  }

  private async getMitreTechniques(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const parsed = GetMitreTechniquesSchema.parse(args);
    const params: Record<string, unknown> = {};
    if (parsed.tactic_filter) params.tactic_filter = parsed.tactic_filter;

    const result = await this.client.get<{
      techniques: Array<{ id?: string; technique_id?: string; name: string; tactic?: string; description?: string; score?: number }>;
      total?: number;
    }>('/api/v1/apm/threat-intel/mitre/techniques', params);

    const techniques = result.techniques || [];
    if (!techniques.length) {
      return textResult(
        parsed.tactic_filter
          ? `No MITRE techniques found for tactic "${parsed.tactic_filter}". Try syncing MITRE data first.`
          : 'No MITRE techniques found. Sync MITRE ATT&CK data first using `utem_sync_mitre_attack`.',
      );
    }

    const table = formatTable(
      ['Technique ID', 'Name', 'Tactic', 'Score'],
      techniques.slice(0, 50).map((t) => [
        t.id || t.technique_id || '-',
        t.name,
        t.tactic || '-',
        t.score?.toString() ?? '-',
      ]),
    );

    return textResult(
      `## MITRE ATT&CK Techniques\n\n` +
        `**Total:** ${result.total ?? techniques.length}` +
        `${parsed.tactic_filter ? ` (filtered by tactic: ${parsed.tactic_filter})` : ''}\n\n${table}`,
    );
  }

  private async syncMitreAttack(): Promise<CallToolResult> {
    const result = await this.client.post<{
      status: string;
      techniques_synced: number;
      tactics_synced: number;
    }>('/api/v1/apm/threat-intel/mitre/sync');

    return textResult(
      `## MITRE ATT&CK Sync\n\n` +
        `- **Status:** ${result.status}\n` +
        `- **Techniques Synced:** ${result.techniques_synced}\n` +
        `- **Tactics Synced:** ${result.tactics_synced}`,
    );
  }

  private async getRiskMetrics(): Promise<CallToolResult> {
    const result = await this.client.get<{
      overall_risk: number;
      total_paths: number;
      critical_paths: number;
      high_paths: number;
      medium_paths: number;
      low_paths: number;
      avg_path_length: number;
      top_techniques: { technique: string; count: number }[];
    }>('/api/v1/apm/analysis/risk-metrics');

    const techList = (result.top_techniques || [])
      .map((t) => `- ${t.technique}: ${t.count} occurrences`)
      .join('\n');

    return textResult(
      `## Risk Metrics\n\n` +
        `- **Overall Risk Score:** ${result.overall_risk}\n` +
        `- **Total Attack Paths:** ${result.total_paths}\n` +
        `- **Critical:** ${result.critical_paths} | **High:** ${result.high_paths} | **Medium:** ${result.medium_paths} | **Low:** ${result.low_paths}\n` +
        `- **Avg Path Length:** ${result.avg_path_length} hops\n\n` +
        `### Top Techniques\n${techList || 'None'}`,
    );
  }

  private async runComprehensiveAnalysis(): Promise<CallToolResult> {
    const result = await this.client.post<{
      status: string;
      attack_paths: number;
      choke_points: number;
      mitre_mappings: number;
      risk_score: number;
      recommendations: string[];
    }>('/api/v1/apm/analysis/comprehensive');

    const recsFormatted = (result.recommendations || [])
      .map((r, i) => `${i + 1}. ${r}`)
      .join('\n');

    return textResult(
      `## Comprehensive Analysis\n\n` +
        `- **Status:** ${result.status}\n` +
        `- **Attack Paths Found:** ${result.attack_paths}\n` +
        `- **Choke Points:** ${result.choke_points}\n` +
        `- **MITRE Mappings:** ${result.mitre_mappings}\n` +
        `- **Overall Risk Score:** ${result.risk_score}\n\n` +
        `### Recommendations\n${recsFormatted || 'None'}`,
    );
  }

  private async executePlaybook(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const { playbook_id } = ExecutePlaybookSchema.parse(args);
    const result = await this.client.post<{
      execution_id: string;
      playbook_id: string;
      status: string;
      steps_completed: number;
      steps_total: number;
    }>(`/api/v1/apm/playbooks/${playbook_id}/execute`);

    return textResult(
      `## Playbook Execution\n\n` +
        `- **Execution ID:** ${result.execution_id}\n` +
        `- **Playbook:** ${result.playbook_id}\n` +
        `- **Status:** ${result.status}\n` +
        `- **Progress:** ${result.steps_completed}/${result.steps_total} steps`,
    );
  }

  private async listPlaybooks(): Promise<CallToolResult> {
    const result = await this.client.get<{
      items: {
        id: string;
        name: string;
        description: string;
        steps: number;
        last_run?: string;
      }[];
    }>('/api/v1/apm/playbooks');

    if (!result.items?.length) {
      return textResult('No playbooks available.');
    }

    const table = formatTable(
      ['ID', 'Name', 'Description', 'Steps', 'Last Run'],
      result.items.map((p) => [
        p.id,
        p.name,
        p.description,
        p.steps.toString(),
        p.last_run ?? 'Never',
      ]),
    );

    return textResult(`## Response Playbooks\n\n${table}`);
  }

  private async getNetworkTopology(): Promise<CallToolResult> {
    const result = await this.client.get<{
      nodes: { id: string; label: string; type: string; zone?: string }[];
      edges: { source: string; target: string; protocol?: string }[];
      zones: string[];
    }>('/api/v1/apm/assets/topology/graph');

    const nodeCount = result.nodes?.length ?? 0;
    const edgeCount = result.edges?.length ?? 0;

    if (!nodeCount) {
      return textResult('Network topology is empty. Run asset discovery first.');
    }

    const zoneList = (result.zones || []).map((z) => `- ${z}`).join('\n');

    const nodeTable = formatTable(
      ['ID', 'Label', 'Type', 'Zone'],
      (result.nodes || []).slice(0, 20).map((n) => [
        n.id,
        n.label,
        n.type,
        n.zone ?? '-',
      ]),
    );

    return textResult(
      `## Network Topology\n\n` +
        `- **Nodes:** ${nodeCount}\n` +
        `- **Connections:** ${edgeCount}\n\n` +
        `### Zones\n${zoneList || 'None'}\n\n` +
        `### Nodes (top 20)\n${nodeTable}`,
    );
  }

  private async detectSegmentationBypass(): Promise<CallToolResult> {
    const result = await this.client.post<{
      bypasses: {
        id: string;
        source_zone: string;
        target_zone: string;
        path: string[];
        severity: string;
      }[];
      total: number;
    }>('/api/v1/apm/segmentation/detect-bypass');

    if (!result.bypasses?.length) {
      return textResult('No segmentation bypasses detected. Network segmentation appears intact.');
    }

    const table = formatTable(
      ['ID', 'Source Zone', 'Target Zone', 'Hops', 'Severity'],
      result.bypasses.map((b) => [
        b.id,
        b.source_zone,
        b.target_zone,
        b.path.length.toString(),
        b.severity,
      ]),
    );

    return textResult(
      `## Segmentation Bypass Detection\n\n**Bypasses found:** ${result.total}\n\n${table}`,
    );
  }

  private async runCorrelation(): Promise<CallToolResult> {
    const result = await this.client.post<{
      correlations: {
        id: string;
        type: string;
        sources: string[];
        confidence: number;
        description: string;
      }[];
      total: number;
    }>('/api/v1/apm/correlation/run');

    if (!result.correlations?.length) {
      return textResult('No correlations found. Ensure multiple data sources have been scanned.');
    }

    const table = formatTable(
      ['ID', 'Type', 'Sources', 'Confidence', 'Description'],
      result.correlations.map((c) => [
        c.id,
        c.type,
        c.sources.join(', '),
        `${(c.confidence * 100).toFixed(0)}%`,
        c.description,
      ]),
    );

    return textResult(
      `## Correlation Analysis\n\n**Correlations found:** ${result.total}\n\n${table}`,
    );
  }

  private async getVisualization(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const parsed = GetVisualizationSchema.parse(args);
    const params: Record<string, unknown> = {};
    if (parsed.type) params.type = parsed.type;

    const result = await this.client.get<{
      type: string;
      nodes: unknown[];
      edges: unknown[];
      metadata?: Record<string, unknown>;
    }>('/api/v1/apm/visualization/force-graph', params);

    const nodeCount = result.nodes?.length ?? 0;
    const edgeCount = result.edges?.length ?? 0;

    return textResult(
      `## Attack Path Visualization\n\n` +
        `- **Type:** ${result.type}\n` +
        `- **Nodes:** ${nodeCount}\n` +
        `- **Edges:** ${edgeCount}\n\n` +
        `> Visualization data is available for rendering in a compatible graph viewer.`,
    );
  }

  private async getExecutiveDashboard(): Promise<CallToolResult> {
    const result = await this.client.get<Record<string, unknown>>('/api/v1/apm/dashboards/executive');

    // APM returns flexible structure — extract what's available
    const rp = (result.risk_posture || {}) as Record<string, unknown>;
    const sb = (result.severity_breakdown || {}) as Record<string, unknown>;
    const topRisks = (result.top_risks || []) as Array<{ title: string; score: number }>;
    const topRisksList = topRisks.map((r) => `- **${r.title}** — score: ${r.score}`).join('\n');

    return textResult(
      `## Executive Dashboard\n\n` +
        `### Risk Posture\n` +
        `- **Total Assets:** ${rp.total_assets ?? 'N/A'}\n` +
        `- **Total Vulnerabilities:** ${rp.total_vulnerabilities ?? 'N/A'}\n` +
        `- **Critical Assets:** ${rp.critical_assets ?? 'N/A'}\n` +
        `- **Average Criticality:** ${rp.average_criticality ?? 'N/A'}\n\n` +
        `### Severity Breakdown\n` +
        `- Critical: ${sb.critical ?? 0} | High: ${sb.high ?? 0} | Medium: ${sb.medium ?? 0} | Low: ${sb.low ?? 0}\n\n` +
        `### Attack Paths: ${result.total_paths ?? 'N/A'}\n` +
        `### MITRE Coverage: ${result.mitre_coverage ?? 'N/A'}%\n\n` +
        `### Top Risks\n${topRisksList || 'None identified'}`,
    );
  }

  private async generateReport(
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const parsed = GenerateReportSchema.parse(args);
    const body: Record<string, unknown> = {};
    if (parsed.report_type) body.report_type = parsed.report_type;
    if (parsed.format) body.format = parsed.format;

    const result = await this.client.post<{
      report_id: string;
      status: string;
      format: string;
      download_url?: string;
    }>('/api/v1/apm/reports', body);

    return textResult(
      `## Report Generated\n\n` +
        `- **Report ID:** ${result.report_id}\n` +
        `- **Status:** ${result.status}\n` +
        `- **Format:** ${result.format}\n` +
        `${result.download_url ? `- **Download:** ${result.download_url}\n` : ''}`,
    );
  }
}
