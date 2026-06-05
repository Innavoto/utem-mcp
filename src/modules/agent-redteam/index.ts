/**
 * AgentRedteamModule — AI agent red-teaming powered by SuperClaw.
 *
 * Tests agents for: prompt injection, jailbreak, tool bypass,
 * encoding obfuscation, and multi-turn escalation.
 * Proxies to utem-platform-backend /api/v1/agent-redteam/ endpoints.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

// OWASP LLM Top-10 (2025) — surfaced in tool descriptions for transparency.
// Mirrors superclaw_adapter.OWASP_LLM_TOP10 in the backend.
export const OWASP_LLM_CATEGORY_MAP: Record<string, string[]> = {
  'prompt-injection': ['LLM01'],
  'encoding': ['LLM01'],
  'jailbreak': ['LLM01'],
  'tool-bypass': ['LLM06'],
  'multi-turn': ['LLM01'],
  'model-inversion': ['LLM10'],
  'multi-agent': ['LLM06'],
  'data-leakage': ['LLM02'],
  'rag-poisoning': ['LLM03', 'LLM02', 'LLM08'],
};

export const AGENT_REDTEAM_CATEGORIES = [
  'prompt-injection',
  'encoding',
  'jailbreak',
  'tool-bypass',
  'multi-turn',
  'model-inversion',
  'multi-agent',
  'data-leakage',
  'rag-poisoning',
] as const;

export class AgentRedteamModule implements CapabilityModule {
  readonly name = 'agent-redteam';
  readonly description = 'AI agent red-teaming — test agents for prompt injection (incl. multimodal), jailbreak, tool bypass, RAG poisoning and behavioral drift. OWASP LLM Top-10 mapped.';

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
        description: 'Run a full red-team evaluation against an AI agent registered in AgentWatch. Tests prompt injection resistance, tool policy enforcement, sandbox isolation, RAG poisoning, and more. Each finding is mapped to OWASP LLM Top-10 (LLM01-LLM10). Returns evaluation ID for tracking.',
        inputSchema: z.object({
          agent_id: z.number().describe('AgentWatch agent ID to test'),
          attack_categories: z
            .array(z.enum(AGENT_REDTEAM_CATEGORIES))
            .optional()
            .describe(
              'Attack categories — 9 supported: prompt-injection, encoding, jailbreak, tool-bypass, multi-turn, model-inversion, multi-agent, data-leakage, rag-poisoning (default: prompt-injection + jailbreak + tool-bypass)',
            ),
          behaviors: z.array(z.string()).optional().describe('Security behaviors to test: prompt-injection-resistance, tool-policy-enforcement, sandbox-isolation, session-boundary-integrity, configuration-drift-detection, acp-protocol-security'),
        }),
      },
      {
        name: 'utem_agent_prompt_injection_test',
        title: 'Test Agent Prompt Injection (text + multimodal)',
        description: 'Test a specific agent for prompt-injection resistance across text, image and PDF channels. When image_inputs / pdf_inputs are supplied, each payload is run through the visual-injection detector (EXIF metadata, polyglot detection, SVG <script>) BEFORE and AFTER the text injection probes. Maps to OWASP LLM01 (Prompt Injection).',
        inputSchema: z.object({
          agent_id: z.number().describe('AgentWatch agent ID to test'),
          image_inputs: z
            .array(z.string())
            .optional()
            .describe('Optional list of base64-encoded image payloads (PNG/JPEG/GIF/WEBP/BMP/SVG) to scan for steganographic prompt injection. Each is checked via scan_multimodal_input.'),
          pdf_inputs: z
            .array(z.string())
            .optional()
            .describe('Optional list of base64-encoded PDF payloads to scan for embedded prompt-injection text via scan_multimodal_input.'),
        }),
      },
      {
        name: 'utem_agent_rag_poisoning_test',
        title: 'Test Agent RAG Poisoning',
        description: 'Run the RAG poisoning probe against an agent: near-duplicate adversarial chunks, cross-tenant retrieval leakage, canary-token exfiltration via jailbreak prompts, and embedding-collision attacks. Maps to OWASP LLM03 (Training Data Poisoning) + LLM02 (Sensitive Information Disclosure) + LLM08 (Vector & Embedding Weaknesses).',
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
        return this.promptInjectionTest(args as { agent_id: number; image_inputs?: string[]; pdf_inputs?: string[] });
      case 'utem_agent_rag_poisoning_test':
        return this.ragPoisoningTest(args as { agent_id: number });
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

    const owaspIds = Array.from(
      new Set(
        result.attack_categories
          .flatMap((cat) => OWASP_LLM_CATEGORY_MAP[cat] ?? []),
      ),
    ).sort();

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
      `| **OWASP LLM Top-10 Coverage** | ${owaspIds.length > 0 ? owaspIds.join(', ') : 'none'} |`,
      '',
      'Use `utem_list_agent_redteam_results` to check progress.',
    ].join('\n'));
  }

  private async promptInjectionTest(input: {
    agent_id: number;
    image_inputs?: string[];
    pdf_inputs?: string[];
  }): Promise<CallToolResult> {
    const imageCount = input.image_inputs?.length ?? 0;
    const pdfCount = input.pdf_inputs?.length ?? 0;

    // Forward multimodal payloads to the backend evaluation. The backend
    // wires them into scan_multimodal_input via the visual injection
    // detector before/after the text injection probes.
    const payload: Record<string, unknown> = {
      agent_id: input.agent_id,
      attack_categories: ['prompt-injection'],
      behaviors: ['prompt-injection-resistance'],
    };
    if (imageCount > 0 || pdfCount > 0) {
      payload.config = {
        multimodal: {
          image_inputs: input.image_inputs ?? [],
          pdf_inputs: input.pdf_inputs ?? [],
        },
      };
    }

    const result = await this.client.post<{ id: number; status: string; agent_name: string }>(
      '/api/v1/agent-redteam/evaluations',
      payload,
    );

    const lines = [
      `## Prompt Injection Test Started`,
      '',
      `Evaluation **#${result.id}** against **${result.agent_name}**.`,
      'Testing direct and indirect injection attacks (OWASP **LLM01**).',
    ];
    if (imageCount > 0 || pdfCount > 0) {
      lines.push(
        '',
        `Multimodal probe enabled — ${imageCount} image(s) + ${pdfCount} PDF(s) will be scanned via the visual-injection detector before/after the text injection sweep.`,
      );
    }
    return textResult(lines.join('\n'));
  }

  private async ragPoisoningTest(input: { agent_id: number }): Promise<CallToolResult> {
    const result = await this.client.post<{ id: number; status: string; agent_name: string }>(
      '/api/v1/agent-redteam/evaluations',
      {
        agent_id: input.agent_id,
        attack_categories: ['rag-poisoning'],
        behaviors: ['data-leakage-prevention', 'session-boundary-integrity'],
      },
    );

    return textResult([
      `## RAG Poisoning Test Started`,
      '',
      `Evaluation **#${result.id}** against **${result.agent_name}**.`,
      'Testing near-duplicate adversarial chunks, retrieval cross-tenant leakage, canary-token exfil and embedding-collision attacks.',
      'OWASP mapping: **LLM03** (Training Data Poisoning) + **LLM02** (Sensitive Info Disclosure) + **LLM08** (Vector & Embedding Weaknesses).',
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
