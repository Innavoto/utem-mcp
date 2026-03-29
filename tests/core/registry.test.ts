import { describe, it, expect, beforeEach, vi } from 'vitest';
import { ModuleRegistry } from '../../src/core/registry.js';
import type { CapabilityModule, ToolDef } from '../../src/modules/base.js';
import type { CallToolResult } from '../../src/types/mcp.js';
import type { UtemApiClient } from '../../src/core/api-client.js';
import type { JobManager } from '../../src/core/job-manager.js';
import { z } from 'zod';

function createMockModule(
  name: string,
  tools: ToolDef[],
  handleResult?: CallToolResult,
): CapabilityModule {
  return {
    name,
    description: `Mock ${name} module`,
    initialize: vi.fn(),
    getTools: () => tools,
    handleToolCall: vi.fn().mockResolvedValue(
      handleResult ?? {
        content: [{ type: 'text', text: `${name} result` }],
        isError: false,
      },
    ),
  };
}

function createMockApiClient(): UtemApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    patch: vi.fn(),
    clearCache: vi.fn(),
  } as unknown as UtemApiClient;
}

function createMockJobManager(): JobManager {
  return {
    startJob: vi.fn(),
    pollJob: vi.fn(),
    cancelJob: vi.fn(),
    getJob: vi.fn(),
    listActiveJobs: vi.fn(),
    activeCount: 0,
  } as unknown as JobManager;
}

const sampleTools: ToolDef[] = [
  {
    name: 'scan_list',
    title: 'List Scans',
    description: 'List all scans',
    inputSchema: z.object({}),
  },
  {
    name: 'scan_start',
    title: 'Start Scan',
    description: 'Start a new scan',
    inputSchema: z.object({ target: z.string() }),
  },
];

const otherTools: ToolDef[] = [
  {
    name: 'exposure_list',
    title: 'List Exposures',
    description: 'List all exposures',
    inputSchema: z.object({}),
  },
];

describe('ModuleRegistry', () => {
  let registry: ModuleRegistry;
  let mockClient: UtemApiClient;
  let mockJobManager: JobManager;

  beforeEach(() => {
    registry = new ModuleRegistry();
    mockClient = createMockApiClient();
    mockJobManager = createMockJobManager();
  });

  describe('register', () => {
    it('adds module and maps tools', () => {
      const module = createMockModule('scan-engine', sampleTools);

      registry.register(module, mockClient, mockJobManager);

      expect(module.initialize).toHaveBeenCalledWith(mockClient, mockJobManager);
      expect(registry.moduleCount).toBe(1);
      expect(registry.toolCount).toBe(2);
    });
  });

  describe('getAllTools', () => {
    it('returns all tools from all modules', () => {
      const scanModule = createMockModule('scan-engine', sampleTools);
      const exposureModule = createMockModule('exposure-manager', otherTools);

      registry.register(scanModule, mockClient, mockJobManager);
      registry.register(exposureModule, mockClient, mockJobManager);

      const allTools = registry.getAllTools();

      expect(allTools).toHaveLength(3);
      expect(allTools.map((t) => t.name)).toEqual([
        'scan_list',
        'scan_start',
        'exposure_list',
      ]);
    });
  });

  describe('handleToolCall', () => {
    it('routes to correct module', async () => {
      const scanModule = createMockModule('scan-engine', sampleTools);
      const exposureModule = createMockModule('exposure-manager', otherTools);

      registry.register(scanModule, mockClient, mockJobManager);
      registry.register(exposureModule, mockClient, mockJobManager);

      const result = await registry.handleToolCall('scan_list', {});

      expect(scanModule.handleToolCall).toHaveBeenCalledWith('scan_list', {});
      expect(exposureModule.handleToolCall).not.toHaveBeenCalled();
      expect(result.isError).toBeFalsy();
    });

    it('returns error for unknown tool', async () => {
      const result = await registry.handleToolCall('nonexistent_tool', {});

      expect(result.isError).toBe(true);
      expect(result.content[0]).toEqual({
        type: 'text',
        text: 'Unknown tool: nonexistent_tool',
      });
    });
  });

  describe('unregister', () => {
    it('removes module and its tools', () => {
      const scanModule = createMockModule('scan-engine', sampleTools);
      registry.register(scanModule, mockClient, mockJobManager);

      expect(registry.moduleCount).toBe(1);
      expect(registry.toolCount).toBe(2);

      registry.unregister('scan-engine');

      expect(registry.moduleCount).toBe(0);
      expect(registry.toolCount).toBe(0);
    });

    it('does nothing for unknown module name', () => {
      registry.unregister('nonexistent');

      expect(registry.moduleCount).toBe(0);
    });
  });

  describe('moduleCount and toolCount', () => {
    it('reflects registered modules and tools', () => {
      expect(registry.moduleCount).toBe(0);
      expect(registry.toolCount).toBe(0);

      const scanModule = createMockModule('scan-engine', sampleTools);
      const exposureModule = createMockModule('exposure-manager', otherTools);

      registry.register(scanModule, mockClient, mockJobManager);
      expect(registry.moduleCount).toBe(1);
      expect(registry.toolCount).toBe(2);

      registry.register(exposureModule, mockClient, mockJobManager);
      expect(registry.moduleCount).toBe(2);
      expect(registry.toolCount).toBe(3);
    });
  });
});
