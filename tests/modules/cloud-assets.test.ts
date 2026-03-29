/**
 * Unit tests for CloudAssetsModule.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { CloudAssetsModule } from '../../src/modules/cloud-assets/index.js';
import type { UtemApiClient } from '../../src/core/api-client.js';
import type { JobManager } from '../../src/core/job-manager.js';

// ---------------------------------------------------------------------------
// Mock factories
// ---------------------------------------------------------------------------

function createMockClient(): UtemApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
  } as unknown as UtemApiClient;
}

function createMockJobManager(): JobManager {
  return {
    startJob: vi.fn(),
    pollJob: vi.fn(),
    cancelJob: vi.fn(),
  } as unknown as JobManager;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('CloudAssetsModule', () => {
  let mod: CloudAssetsModule;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    mod = new CloudAssetsModule();
    client = createMockClient();
    jobManager = createMockJobManager();
    mod.initialize(client, jobManager);
  });

  // -----------------------------------------------------------------------
  // getTools
  // -----------------------------------------------------------------------

  describe('getTools()', () => {
    it('returns exactly 10 tools', () => {
      const tools = mod.getTools();
      expect(tools).toHaveLength(10);
    });

    it('all tool names start with "utem_"', () => {
      const tools = mod.getTools();
      for (const tool of tools) {
        expect(tool.name).toMatch(/^utem_/);
      }
    });

    it('every tool has name, title, description, and inputSchema', () => {
      const tools = mod.getTools();
      for (const tool of tools) {
        expect(tool.name).toBeTruthy();
        expect(tool.title).toBeTruthy();
        expect(tool.description).toBeTruthy();
        expect(tool.inputSchema).toBeDefined();
      }
    });

    it('contains expected tool names', () => {
      const names = mod.getTools().map((t) => t.name);
      expect(names).toContain('utem_discover_cloud_assets');
      expect(names).toContain('utem_list_cloud_assets');
      expect(names).toContain('utem_get_asset_stats');
      expect(names).toContain('utem_test_cloud_credentials');
      expect(names).toContain('utem_discover_vmware');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_discover_cloud_assets
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_discover_cloud_assets")', () => {
    it('calls client.post with /api/v1/cloud-scanner/start', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        scan_id: 'scan-1',
        status: 'running',
        provider: 'aws',
      });

      const result = await mod.handleToolCall('utem_discover_cloud_assets', {
        provider: 'aws',
        regions: ['us-east-1'],
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/cloud-scanner/start', {
        provider: 'aws',
        regions: ['us-east-1'],
      });
      expect(jobManager.startJob).toHaveBeenCalledWith('scan-1', 'cloud-discovery');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Cloud discovery started');
      expect(result.content[0].text).toContain('aws');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_cloud_assets
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_cloud_assets")', () => {
    it('calls client.get with /api/v1/cloud-scanner/discovery/assets', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'a-1', name: 'web-server', provider: 'aws', type: 'vm', region: 'us-east-1', risk_level: 'high' },
        ],
        total: 1,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_cloud_assets', { provider: 'aws' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/cloud-scanner/discovery/assets', {
        provider: 'aws',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Cloud Assets');
      expect(result.content[0].text).toContain('web-server');
    });

    it('returns empty message when no assets found', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_cloud_assets', {});

      expect(result.content[0].text).toContain('No cloud assets found');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_asset_stats
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_asset_stats")', () => {
    it('calls client.get with /api/v1/cloud-scanner/discovery/stats', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        total_assets: 150,
        by_provider: { aws: 80, gcp: 50, azure: 20 },
        by_type: { vm: 60, bucket: 40, database: 30, network: 20 },
        by_risk: { critical: 5, high: 20, medium: 50, low: 75 },
      });

      const result = await mod.handleToolCall('utem_get_asset_stats', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/cloud-scanner/discovery/stats', {});
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Asset Statistics');
      expect(result.content[0].text).toContain('150');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_test_cloud_credentials
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_test_cloud_credentials")', () => {
    it('calls client.post with /api/v1/cloud-scanner-settings/test-connection', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        success: true,
        message: 'Connection successful',
        details: 'IAM role assumed',
      });

      const result = await mod.handleToolCall('utem_test_cloud_credentials', {
        provider: 'aws',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/cloud-scanner-settings/test-connection', {
        provider: 'aws',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Credential Test');
      expect(result.content[0].text).toContain('Connection successful');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_discover_vmware
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_discover_vmware")', () => {
    it('calls client.post with /api/v1/vmware-scanner/start', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        scan_id: 'vmw-1',
        status: 'running',
      });

      const result = await mod.handleToolCall('utem_discover_vmware', {
        vcenter_url: 'https://vcenter.example.com',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/vmware-scanner/start', {
        vcenter_url: 'https://vcenter.example.com',
      });
      expect(jobManager.startJob).toHaveBeenCalledWith('vmw-1', 'vmware-discovery');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('VMware discovery started');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — unknown tool
  // -----------------------------------------------------------------------

  describe('handleToolCall() with unknown tool', () => {
    it('returns an error result for unrecognized tool name', async () => {
      const result = await mod.handleToolCall('utem_nonexistent_tool', {});

      expect(result.isError).toBe(true);
      expect(result.content[0].text).toContain('Unknown tool');
    });
  });
});
