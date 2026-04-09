/**
 * HackersPointModule — Kill chain execution, attack techniques, red team operations, and C2 testing.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class HackersPointModule implements CapabilityModule {
  readonly name = 'hackerspoint';
  readonly description = 'Kill chain execution, attack techniques, red team operations, and C2 testing';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_hp_list_techniques',
        title: 'List Attack Techniques',
        description: 'List available attack techniques from the MITRE ATT&CK framework with kill chain phase mapping.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_hp_execute_technique',
        title: 'Execute Attack Technique',
        description: 'Execute a specific attack technique against a target. Requires appropriate authorization.',
        inputSchema: z.object({
          technique_id: z.string().describe('MITRE ATT&CK technique ID (e.g. T1059, T1071)'),
          target: z.string().describe('Target host, IP, or URL to execute against'),
          options: z.string().optional().describe('Additional options as JSON string (e.g. port, credentials, payload)'),
        }),
      },
      {
        name: 'utem_hp_kill_chain',
        title: 'Run Kill Chain Simulation',
        description: 'Run a full kill chain simulation across multiple phases against a target.',
        inputSchema: z.object({
          target: z.string().describe('Target host, IP, or URL'),
          phases: z.string().optional().describe('Comma-separated kill chain phases (e.g. recon,weaponize,deliver,exploit,install,c2,actions). Defaults to all.'),
        }),
      },
      {
        name: 'utem_hp_results',
        title: 'Get Execution Results',
        description: 'Get results of a previously executed attack technique or kill chain simulation.',
        inputSchema: z.object({
          execution_id: z.string().describe('Execution ID returned from execute or kill-chain commands'),
        }),
      },
      {
        name: 'utem_hp_c2_status',
        title: 'Get C2 Testing Status',
        description: 'Get the status of the C2 (Command & Control) testing framework including active sessions and implants.',
        inputSchema: z.object({}),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_hp_list_techniques': {
        const result = await this.client.get<{
          items: Array<{
            id: string;
            technique_id: string;
            name: string;
            tactic: string;
            platform: string;
            severity: string;
          }>;
          total: number;
        }>('/api/v1/hackerspoint/techniques');
        if (!result.items?.length) return textResult('No attack techniques available. Sync MITRE ATT&CK data first.');
        const table = formatTable(
          ['ID', 'Technique', 'Name', 'Tactic', 'Platform', 'Severity'],
          result.items.map((t) => [t.id, t.technique_id, t.name, t.tactic, t.platform ?? '-', t.severity ?? '-']),
        );
        return textResult(`Attack Techniques (${result.total} total):\n\n${table}`);
      }

      case 'utem_hp_execute_technique': {
        const { technique_id, target, options } = args as {
          technique_id: string;
          target: string;
          options?: string;
        };
        const body: Record<string, unknown> = { technique_id, target };
        if (options) body.options = JSON.parse(options);
        const result = await this.client.post<{
          execution_id: string;
          status: string;
          technique_id: string;
          target: string;
          started_at: string;
        }>('/api/v1/hackerspoint/execute', body);
        if (result.execution_id) {
          this.jobs.startJob(result.execution_id, 'hackerspoint-execute');
        }
        return textResult(
          `Attack technique execution started:\n- Execution ID: ${result.execution_id}\n- Technique: ${result.technique_id}\n- Target: ${result.target}\n- Status: ${result.status}\n- Started: ${result.started_at ?? 'now'}`,
        );
      }

      case 'utem_hp_kill_chain': {
        const { target, phases } = args as { target: string; phases?: string };
        const body: Record<string, unknown> = { target };
        if (phases) body.phases = phases.split(',').map((p) => p.trim());
        const result = await this.client.post<{
          execution_id: string;
          status: string;
          target: string;
          phases: string[];
          started_at: string;
        }>('/api/v1/hackerspoint/kill-chain', body);
        if (result.execution_id) {
          this.jobs.startJob(result.execution_id, 'hackerspoint-killchain');
        }
        const phaseList = result.phases?.join(', ') ?? 'all';
        return textResult(
          `Kill chain simulation started:\n- Execution ID: ${result.execution_id}\n- Target: ${result.target}\n- Phases: ${phaseList}\n- Status: ${result.status}\n- Started: ${result.started_at ?? 'now'}`,
        );
      }

      case 'utem_hp_results': {
        const { execution_id } = args as { execution_id: string };
        const result = await this.client.get<{
          execution_id: string;
          status: string;
          technique_id: string;
          target: string;
          started_at: string;
          completed_at: string;
          results: Array<{
            phase: string;
            tool: string;
            outcome: string;
            output: string;
          }>;
        }>('/api/v1/hackerspoint/results', { execution_id });
        if (!result.results?.length) {
          return textResult(
            `Execution ${result.execution_id}:\n- Status: ${result.status}\n- Target: ${result.target}\n- No results yet (execution may still be running).`,
          );
        }
        const table = formatTable(
          ['Phase', 'Tool', 'Outcome', 'Output'],
          result.results.map((r) => [r.phase, r.tool, r.outcome, r.output?.substring(0, 80) ?? '-']),
        );
        return textResult(
          `Execution Results (${result.execution_id}):\n- Status: ${result.status}\n- Target: ${result.target}\n- Started: ${result.started_at}\n- Completed: ${result.completed_at ?? 'in progress'}\n\n${table}`,
        );
      }

      case 'utem_hp_c2_status': {
        const result = await this.client.get<{
          framework: string;
          status: string;
          active_sessions: number;
          active_implants: number;
          listeners: Array<{ id: string; type: string; port: number; status: string }>;
        }>('/api/v1/c2-testing/status');
        let output =
          `C2 Testing Framework:\n\n` +
          `- Framework: ${result.framework ?? 'HackersPoint C2'}\n` +
          `- Status: ${result.status}\n` +
          `- Active Sessions: ${result.active_sessions}\n` +
          `- Active Implants: ${result.active_implants}`;
        if (result.listeners?.length) {
          const table = formatTable(
            ['ID', 'Type', 'Port', 'Status'],
            result.listeners.map((l) => [l.id, l.type, l.port, l.status]),
          );
          output += `\n\nListeners:\n\n${table}`;
        }
        return textResult(output);
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
