/**
 * MCP-specific types for the UTEM MCP Server.
 */

import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

export type { CallToolResult };

export interface ToolCallContext {
  toolName: string;
  args: Record<string, unknown>;
}
