/**
 * TrueTestModule — breach simulation playbooks, runs, and results.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class TrueTestModule implements CapabilityModule {
  readonly name = 'truetest';
  readonly description = 'Breach simulation playbooks, execution, and result analysis';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_list_truetest_playbooks',
        title: 'List TrueTest Playbooks',
        description: 'List available breach simulation playbooks with their categories, severity, and technique coverage.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_run_truetest',
        title: 'Run Breach Simulation',
        description: 'Start a breach simulation run using a specific playbook against a target.',
        inputSchema: z.object({
          playbook_id: z.string().describe('ID of the playbook to execute'),
          target: z.string().describe('Target host, IP, or asset identifier'),
          options: z.record(z.unknown()).optional().describe('Additional run options (e.g. { "stealth": true, "timeout": 300 })'),
        }),
      },
      {
        name: 'utem_get_truetest_results',
        title: 'Get Simulation Results',
        description: 'Get the detailed results of a breach simulation run including techniques tested, outcomes, and evidence.',
        inputSchema: z.object({
          run_id: z.string().describe('ID of the simulation run'),
        }),
      },
      {
        name: 'utem_get_truetest_stats',
        title: 'Get TrueTest Statistics',
        description: 'Get overall TrueTest statistics — total runs, success rates, coverage, and trending attack paths.',
        inputSchema: z.object({}),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_list_truetest_playbooks': {
        const result = await this.client.get<{
          items: Array<{
            id: string;
            name: string;
            category: string;
            severity: string;
            techniques_count: number;
            description: string;
          }>;
          total: number;
        }>('/api/v1/truetest/playbooks');
        if (!result.items?.length) return textResult('No breach simulation playbooks available.');
        const table = formatTable(
          ['ID', 'Name', 'Category', 'Severity', 'Techniques', 'Description'],
          result.items.map((p) => [p.id, p.name, p.category, p.severity, p.techniques_count, p.description]),
        );
        return textResult(`TrueTest Playbooks (${result.total} total):\n\n${table}`);
      }

      case 'utem_run_truetest': {
        const { playbook_id, target, options } = args as {
          playbook_id: string;
          target: string;
          options?: Record<string, unknown>;
        };
        const result = await this.client.post<{
          run_id: string;
          playbook_id: string;
          target: string;
          status: string;
          started_at: string;
        }>('/api/v1/truetest/runs', { playbook_id, target, options: options ?? {} });
        if (result.run_id) {
          this.jobs.startJob(result.run_id, 'truetest-simulation');
        }
        return textResult(
          `Breach simulation started:\n- Run ID: ${result.run_id}\n- Playbook: ${result.playbook_id}\n- Target: ${result.target}\n- Status: ${result.status}\n- Started: ${result.started_at}`,
        );
      }

      case 'utem_get_truetest_results': {
        const { run_id } = args as { run_id: string };
        const result = await this.client.get<{
          run_id: string;
          playbook_id: string;
          target: string;
          status: string;
          started_at: string;
          completed_at: string;
          techniques: Array<{
            technique_id: string;
            name: string;
            outcome: string;
            blocked_by: string;
            evidence: string;
          }>;
          summary: { total: number; succeeded: number; blocked: number; error: number };
        }>(`/api/v1/truetest/runs/${run_id}`);
        let text = `Simulation Run: ${result.run_id}\n- Playbook: ${result.playbook_id}\n- Target: ${result.target}\n- Status: ${result.status}\n- Started: ${result.started_at}\n- Completed: ${result.completed_at ?? 'In progress'}`;
        if (result.summary) {
          text += `\n\nSummary: ${result.summary.total} techniques — ${result.summary.succeeded} succeeded, ${result.summary.blocked} blocked, ${result.summary.error} errors`;
        }
        if (result.techniques?.length) {
          const table = formatTable(
            ['Technique ID', 'Name', 'Outcome', 'Blocked By', 'Evidence'],
            result.techniques.map((t) => [t.technique_id, t.name, t.outcome, t.blocked_by ?? '-', t.evidence ?? '-']),
          );
          text += `\n\nTechnique Results:\n\n${table}`;
        }
        return textResult(text);
      }

      case 'utem_get_truetest_stats': {
        const result = await this.client.get<{
          total_runs: number;
          total_playbooks: number;
          success_rate: number;
          block_rate: number;
          techniques_tested: number;
          recent_runs: Array<{ run_id: string; playbook: string; target: string; status: string; date: string }>;
        }>('/api/v1/truetest/stats');
        let text = `TrueTest Statistics:\n- Total Runs: ${result.total_runs}\n- Playbooks: ${result.total_playbooks}\n- Attack Success Rate: ${result.success_rate}%\n- Block Rate: ${result.block_rate}%\n- Techniques Tested: ${result.techniques_tested}`;
        if (result.recent_runs?.length) {
          const table = formatTable(
            ['Run ID', 'Playbook', 'Target', 'Status', 'Date'],
            result.recent_runs.map((r) => [r.run_id, r.playbook, r.target, r.status, r.date]),
          );
          text += `\n\nRecent Runs:\n\n${table}`;
        }
        return textResult(text);
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
