/**
 * CapabilityModule — interface all modules must implement.
 */

import type { z } from 'zod';
import type { CallToolResult } from '../types/mcp.js';
import type { UtemApiClient } from '../core/api-client.js';
import type { JobManager } from '../core/job-manager.js';

export interface ToolDef {
  name: string;
  title: string;
  description: string;
  inputSchema: z.ZodType;
}

export interface CapabilityModule {
  readonly name: string;
  readonly description: string;

  initialize(client: UtemApiClient, jobManager: JobManager): void;
  getTools(): ToolDef[];
  handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult>;
}

/** Helper to build a text-only tool result. */
export function textResult(text: string, isError = false): CallToolResult {
  return {
    content: [{ type: 'text', text }],
    isError,
  };
}

/** Helper to format paginated data as a markdown table. */
export function formatTable(
  headers: string[],
  rows: (string | number | undefined)[][],
): string {
  const headerLine = `| ${headers.join(' | ')} |`;
  const separator = `| ${headers.map(() => '---').join(' | ')} |`;
  const dataLines = rows.map(
    (row) => `| ${row.map((cell) => cell ?? '-').join(' | ')} |`,
  );
  return [headerLine, separator, ...dataLines].join('\n');
}
