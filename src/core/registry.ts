/**
 * ModuleRegistry — manages capability modules and routes tool calls.
 */

import type { CallToolResult } from '../types/mcp.js';
import type { CapabilityModule, ToolDef } from '../modules/base.js';
import type { UtemApiClient } from './api-client.js';
import type { JobManager } from './job-manager.js';
import { logger } from './logger.js';

export class ModuleRegistry {
  private modules = new Map<string, CapabilityModule>();
  private toolToModule = new Map<string, string>();

  register(module: CapabilityModule, client: UtemApiClient, jobManager: JobManager): void {
    module.initialize(client, jobManager);
    this.modules.set(module.name, module);

    for (const tool of module.getTools()) {
      this.toolToModule.set(tool.name, module.name);
    }

    logger.info('Module registered', {
      module: module.name,
      tools: module.getTools().length,
    });
  }

  unregister(name: string): void {
    const module = this.modules.get(name);
    if (!module) return;

    for (const tool of module.getTools()) {
      this.toolToModule.delete(tool.name);
    }
    this.modules.delete(name);
    logger.info('Module unregistered', { module: name });
  }

  getAllTools(): ToolDef[] {
    const tools: ToolDef[] = [];
    for (const module of this.modules.values()) {
      tools.push(...module.getTools());
    }
    return tools;
  }

  async handleToolCall(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<CallToolResult> {
    const moduleName = this.toolToModule.get(toolName);
    if (!moduleName) {
      return {
        content: [{ type: 'text', text: `Unknown tool: ${toolName}` }],
        isError: true,
      };
    }

    const module = this.modules.get(moduleName)!;
    logger.debug('Routing tool call', { tool: toolName, module: moduleName });

    return module.handleToolCall(toolName, args);
  }

  getModule(name: string): CapabilityModule | undefined {
    return this.modules.get(name);
  }

  get moduleCount(): number {
    return this.modules.size;
  }

  get toolCount(): number {
    return this.toolToModule.size;
  }
}
