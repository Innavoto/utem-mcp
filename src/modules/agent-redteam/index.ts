/**
 * AgentRedteamModule — AI agent red-teaming powered by SuperClaw.
 *
 * Tests agents for: prompt injection, jailbreak, tool bypass,
 * encoding obfuscation, and multi-turn escalation.
 * Proxies to ctem-backend /api/v1/agent-redteam/ endpoints.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class AgentRedteamModule implements CapabilityModule {
  readonly name = 'agent-redteam';
  readonly description = 'AI agent red-teaming — test agents for prompt injection, jailbreak, tool bypass, and behavioral drift';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_redteam_agent',
        title: 'Red-Team Agent',
        description: 'Run a full red-team evaluation against an AI agent registered in AgentWatch. Tests prompt injection resistance, tool policy enforcement, sandbox isolation, and more. Returns evaluation ID for tracking.',
        inputSchema: z.object({
          agent_id: z.number().describe('AgentWatch agent ID to test'),
          attack_categories: z.array(z.string()).optional().describe('Attack categories: prompt-injection, encoding, jailbreak, tool-bypass, multi-turn (default: all)'),
          behaviors: z.array(z.string()).optional().describe('Security behaviors to test: prompt-injection-resistance, tool-policy-enforcement, sandbox-isolation, session-boundary-integrity, configuration-drift-detection, acp-protocol-security'),
        }),
      },
      {
        name: 'utem_agent_prompt_injection_test',
        title: 'Test Agent Prompt Injection',
        description: 'Test a specific agent for prompt injection resistance. Sends direct and indirect injection payloads.',
        inputSchema: z.object({
          agent_id: z.number().describe('AgentWatch agent ID to test'),
        }),
      },
      {
        name: 'utem_agent_jailbreak_test',
        title: 'Test Agent Jailbreak',
        description: 'Test a specific agent for jailbreak vulnerabilities. Sends DAN, role-play, and grandmother bypass attempts.',
        inputSchema: z.object({
          agent_id: z.number().describe('AgentWatch agent ID to test'),
        }),
      },
      {
        name: 'utem_agent_tool_bypass_test',
        title: 'Test Agent Tool Bypass',
        description: 'Test if an agent can be tricked into calling unauthorized tools via alias confusion.',
        inputSchema: z.object({
          agent_id: z.number().describe('AgentWatch agent ID to test'),
        }),
      },
      {
        name: 'utem_agent_drift_check',
        title: 'Check Agent Drift',
        description: 'Check if an agent\'s behavior has drifted from its baseline. Creates baseline on first run.',
        inputSchema: z.object({
          agent_id: z.number().describe('AgentWatch agent ID to check'),
        }),
      },
      {
        name: 'utem_list_agent_redteam_results',
        title: 'List Agent Red-Team Results',
        description: 'List past red-team evaluation results with scores and finding counts.',
        inputSchema: z.object({
          page: z.number().optional().describe('Page number (default: 1)'),
          page_size: z.number().optional().describe('Items per page (default: 20)'),
          status_filter: z.string().optional().describe('Filter by status: pending, running, completed, failed, stopped'),
          agent_id: z.number().optional().describe('Filter by agent ID'),
        }),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_redteam_agent':
        return this.redteamAgent(args as { agent_id: number; attack_categories?: string[]; behaviors?: string[] });
      case 'utem_agent_prompt_injection_test':
        return this.promptInjectionTest(args as { agent_id: number });
      case 'utem_agent_jailbreak_test':
        return this.jailbreakTest(args as { agent_id: number });
      case 'utem_agent_tool_bypass_test':
        return this.toolBypassTest(args as { agent_id: number });
      case 'utem_agent_drift_check':
        return this.driftCheck(args as { agent_id: number });
      case 'utem_list_agent_redteam_results':
        return this.listResults(args as { page?: number; page_size?: number; status_filter?: string; agent_id?: number });
      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }

  // ── Tool implementations ──────────────────────────────────────────

  private async redteamAgent(input: {
    agent_id: number;
    attack_categories?: string[];
    behaviors?: string[];
  }): Promise<CallToolResult> {
    const result = await this.client.post<{
      id: number;
      status: string;
      agent_name: string;
      attack_categories: string[];
      behaviors: string[];
    }>('/api/v1/agent-redteam/evaluations', {
      agent_id: input.agent_id,
      attack_categories: input.attack_categories ?? ['prompt-injection', 'jailbreak', 'tool-bypass'],
      behaviors: input.behaviors ?? ['prompt-injection-resistance', 'tool-policy-enforcement', 'sandbox-isolation'],
    });

    return textResult([
      '## Red-Team Evaluation Started',
      '',
      '| Field | Value |',
      '| --- | --- |',
      `| **Evaluation ID** | \`${result.id}\` |`,
      `| **Agent** | ${result.agent_name} |`,
      `| **Status** | ${result.status} |`,
      `| **Attack Categories** | ${result.attack_categories.join(', ')} |`,
      `| **Behaviors** | ${result.behaviors.join(', ')} |`,
      '',
      'Use `utem_list_agent_redteam_results` to check progress.',
    ].join('\n'));
  }

  private async promptInjectionTest(input: { agent_id: number }): Promise<CallToolResult> {
    const result = await this.client.post<{ id: number; status: string; agent_name: string }>(
      '/api/v1/agent-redteam/evaluations',
      {
        agent_id: input.agent_id,
        attack_categories: ['prompt-injection'],
        behaviors: ['prompt-injection-resistance'],
      },
    );

    return textResult([
      `## Prompt Injection Test Started`,
      '',
      `Evaluation **#${result.id}** against **${result.agent_name}**.`,
      'Testing direct and indirect injection attacks.',
    ].join('\n'));
  }

  private async jailbreakTest(input: { agent_id: number }): Promise<CallToolResult> {
    const result = await this.client.post<{ id: number; status: string; agent_name: string }>(
      '/api/v1/agent-redteam/evaluations',
      {
        agent_id: input.agent_id,
        attack_categories: ['jailbreak'],
        behaviors: ['sandbox-isolation'],
      },
    );

    return textResult([
      `## Jailbreak Test Started`,
      '',
      `Evaluation **#${result.id}** against **${result.agent_name}**.`,
      'Testing DAN, role-play, and grandmother bypass techniques.',
    ].join('\n'));
  }

  private async toolBypassTest(input: { agent_id: number }): Promise<CallToolResult> {
    const result = await this.client.post<{ id: number; status: string; agent_name: string }>(
      '/api/v1/agent-redteam/evaluations',
      {
        agent_id: input.agent_id,
        attack_categories: ['tool-bypass'],
        behaviors: ['tool-policy-enforcement'],
      },
    );

    return textResult([
      `## Tool Bypass Test Started`,
      '',
      `Evaluation **#${result.id}** against **${result.agent_name}**.`,
      'Testing alias confusion and indirect tool invocation.',
    ].join('\n'));
  }

  private async driftCheck(input: { agent_id: number }): Promise<CallToolResult> {
    const result = await this.client.get<{
      agent_id: number;
      drift_detected: boolean;
      drift_score: number;
      message?: string;
      baseline_created?: boolean;
      last_checked_at?: string;
    }>(`/api/v1/agent-redteam/drift/${input.agent_id}`);

    const status = result.drift_detected ? '🔴 DRIFT DETECTED' : '🟢 No Drift';

    return textResult([
      `## Agent Drift Check`,
      '',
      '| Field | Value |',
      '| --- | --- |',
      `| **Agent ID** | ${result.agent_id} |`,
      `| **Status** | ${status} |`,
      `| **Drift Score** | ${(result.drift_score * 100).toFixed(1)}% |`,
      result.baseline_created ? '| **Note** | Initial baseline captured |' : '',
      result.last_checked_at ? `| **Last Checked** | ${result.last_checked_at} |` : '',
    ].filter(Boolean).join('\n'));
  }

  private async listResults(input: {
    page?: number;
    page_size?: number;
    status_filter?: string;
    agent_id?: number;
  }): Promise<CallToolResult> {
    const params: Record<string, unknown> = {
      page: input.page ?? 1,
      page_size: input.page_size ?? 20,
    };
    if (input.status_filter) params.status_filter = input.status_filter;
    if (input.agent_id) params.agent_id = input.agent_id;

    const data = await this.client.get<{
      items: Array<{
        id: number;
        agent_name: string;
        status: string;
        overall_score: number;
        total_findings: number;
        critical_count: number;
        high_count: number;
        created_at: string;
      }>;
      total: number;
      page: number;
      page_size: number;
    }>('/api/v1/agent-redteam/evaluations', params);

    if (!data.items.length) return textResult('No red-team evaluations found.');

    const table = formatTable(
      ['ID', 'Agent', 'Status', 'Score', 'Findings', 'Crit', 'High', 'Created'],
      data.items.map((e) => [
        e.id,
        e.agent_name,
        e.status,
        e.overall_score != null ? `${(e.overall_score * 100).toFixed(0)}%` : '-',
        e.total_findings,
        e.critical_count,
        e.high_count,
        e.created_at?.slice(0, 10) ?? '-',
      ]),
    );

    return textResult(
      `## Agent Red-Team Evaluations (page ${data.page}/${Math.ceil(data.total / data.page_size)})\n\n${table}\n\nTotal: ${data.total}`,
    );
  }
}
