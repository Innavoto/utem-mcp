/**
 * UTEM MCP Server — wires core + modules + transport.
 */

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { ServerConfig } from './types/common.js';
import type { CallToolResult } from './types/mcp.js';
import { UtemApiClient } from './core/api-client.js';
import { JobManager } from './core/job-manager.js';
import { ModuleRegistry } from './core/registry.js';
import { formatErrorForMcp } from './core/errors.js';
import { logger } from './core/logger.js';

// Module imports
import { ScanEngineModule } from './modules/scan-engine/index.js';
import { ExposureManagerModule } from './modules/exposure-manager/index.js';
import { AttackPathModule } from './modules/attack-path/index.js';
import { ApiSecurityModule } from './modules/api-security/index.js';
import { CloudAssetsModule } from './modules/cloud-assets/index.js';
import { ComplianceModule } from './modules/compliance/index.js';
import { ThreatIntelModule } from './modules/threat-intel/index.js';
import { PlatformOpsModule } from './modules/platform-ops/index.js';
import { AgentRedteamModule } from './modules/agent-redteam/index.js';
import { TrueTestModule } from './modules/truetest/index.js';
import { CertWatchModule } from './modules/certwatch/index.js';
import { DataFlowModule } from './modules/dataflow/index.js';
import { SspmModule } from './modules/sspm/index.js';
import { HackersPointModule } from './modules/hackerspoint/index.js';
import { StrideModule } from './modules/stride/index.js';

const ALL_MODULE_FACTORIES: Record<string, () => import('./modules/base.js').CapabilityModule> = {
  'scan-engine': () => new ScanEngineModule(),
  'exposure-manager': () => new ExposureManagerModule(),
  'attack-path': () => new AttackPathModule(),
  'api-security': () => new ApiSecurityModule(),
  'cloud-assets': () => new CloudAssetsModule(),
  'compliance': () => new ComplianceModule(),
  'threat-intel': () => new ThreatIntelModule(),
  'platform-ops': () => new PlatformOpsModule(),
  'agent-redteam': () => new AgentRedteamModule(),
  'truetest': () => new TrueTestModule(),
  'certwatch': () => new CertWatchModule(),
  'dataflow': () => new DataFlowModule(),
  'sspm': () => new SspmModule(),
  'hackerspoint': () => new HackersPointModule(),
  'stride': () => new StrideModule(),
};

export function createServer(config: ServerConfig): McpServer {
  const apiClient = new UtemApiClient(config);
  const jobManager = new JobManager(apiClient);
  const registry = new ModuleRegistry();

  // Register enabled modules
  for (const moduleName of config.enabledModules) {
    const factory = ALL_MODULE_FACTORIES[moduleName];
    if (factory) {
      registry.register(factory(), apiClient, jobManager);
    } else {
      logger.warn('Unknown module, skipping', { module: moduleName });
    }
  }

  logger.info('Modules loaded', {
    modules: registry.moduleCount,
    tools: registry.toolCount,
  });

  // Create MCP server
  const server = new McpServer({
    name: 'utem-mcp',
    version: '1.0.0',
  });

  // Register all tools from all modules
  for (const tool of registry.getAllTools()) {
    server.registerTool(
      tool.name,
      {
        title: tool.title,
        description: tool.description,
        inputSchema: tool.inputSchema as z.ZodObject<z.ZodRawShape>,
      },
      async (args: Record<string, unknown>): Promise<CallToolResult> => {
        try {
          return await registry.handleToolCall(tool.name, args);
        } catch (error) {
          logger.error('Tool call failed', {
            tool: tool.name,
            error: error instanceof Error ? error.message : String(error),
          });
          return {
            content: [{ type: 'text', text: formatErrorForMcp(error) }],
            isError: true,
          };
        }
      },
    );
  }

  return server;
}
