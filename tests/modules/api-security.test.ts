/**
 * Unit tests for ApiSecurityModule.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ApiSecurityModule } from '../../src/modules/api-security/index.js';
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
  } as unknown as JobManager;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('ApiSecurityModule', () => {
  let mod: ApiSecurityModule;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    mod = new ApiSecurityModule();
    client = createMockClient();
    jobManager = createMockJobManager();
    mod.initialize(client, jobManager);
  });

  // -----------------------------------------------------------------------
  // getTools
  // -----------------------------------------------------------------------

  describe('getTools()', () => {
    it('returns exactly 15 tools', () => {
      const tools = mod.getTools();
      expect(tools).toHaveLength(15);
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
      expect(names).toContain('utem_create_api_target');
      expect(names).toContain('utem_list_api_targets');
      expect(names).toContain('utem_discover_api_endpoints');
      expect(names).toContain('utem_start_api_scan');
      expect(names).toContain('utem_get_api_findings');
      expect(names).toContain('utem_get_toxic_combinations');
      expect(names).toContain('utem_analyze_jwt');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_create_api_target
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_create_api_target")', () => {
    it('calls client.post with base_url and name', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'tgt-1',
        name: 'My API',
        base_url: 'https://api.example.com',
        status: 'active',
      });

      const result = await mod.handleToolCall('utem_create_api_target', {
        url: 'https://api.example.com',
        name: 'My API',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/api-security/targets', {
        base_url: 'https://api.example.com',
        name: 'My API',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('tgt-1');
      expect(result.content[0].text).toContain('My API');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_api_targets
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_api_targets")', () => {
    it('calls client.get with /api/v1/api-security/targets', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'tgt-1', name: 'My API', url: 'https://api.example.com', status: 'active', endpoint_count: 25 },
        ],
      });

      const result = await mod.handleToolCall('utem_list_api_targets', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/api-security/targets');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('API Targets');
      expect(result.content[0].text).toContain('My API');
    });

    it('returns empty message when no targets registered', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
      });

      const result = await mod.handleToolCall('utem_list_api_targets', {});

      expect(result.content[0].text).toContain('No API targets registered');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_discover_api_endpoints
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_discover_api_endpoints")', () => {
    it('calls client.post with target_id in path', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        job_id: 'job-1',
        status: 'running',
      });

      const result = await mod.handleToolCall('utem_discover_api_endpoints', {
        target_id: 'tgt-1',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/api-security/targets/tgt-1/discover', undefined);
      expect(jobManager.startJob).toHaveBeenCalledWith('job-1', 'api-discovery');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('tgt-1');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_start_api_scan
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_start_api_scan")', () => {
    it('calls client.post and jobManager.startJob', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        scan_id: 'scan-1',
        status: 'running',
      });

      const result = await mod.handleToolCall('utem_start_api_scan', {
        target_id: 'tgt-1',
        tests: ['auth', 'injection'],
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/api-security/scans', {
        target_id: 'tgt-1',
        tests: ['auth', 'injection'],
      });
      expect(jobManager.startJob).toHaveBeenCalledWith('scan-1', 'api-scan');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('scan-1');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_api_findings
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_api_findings")', () => {
    it('calls client.get with /api/v1/api-security/findings', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'f-1', title: 'BOLA Vulnerability', severity: 'critical', endpoint: '/api/users/:id', status: 'open' },
        ],
      });

      const result = await mod.handleToolCall('utem_get_api_findings', {
        severity: 'critical',
      });

      expect(client.get).toHaveBeenCalledWith('/api/v1/api-security/findings', {
        severity: 'critical',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('BOLA Vulnerability');
    });

    it('returns empty message when no findings found', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
      });

      const result = await mod.handleToolCall('utem_get_api_findings', {});

      expect(result.content[0].text).toContain('No findings found');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_toxic_combinations
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_toxic_combinations")', () => {
    it('calls client.get with /api/v1/api-security/endpoints/toxic', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'tc-1', name: 'BOLA + Mass Assignment', severity: 'critical', endpoints: ['/users/:id', '/users/:id/profile'] },
        ],
      });

      const result = await mod.handleToolCall('utem_get_toxic_combinations', {
        target_id: 'tgt-1',
      });

      expect(client.get).toHaveBeenCalledWith('/api/v1/api-security/endpoints/toxic', {
        target_id: 'tgt-1',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Toxic Combinations');
      expect(result.content[0].text).toContain('BOLA + Mass Assignment');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_analyze_jwt
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_analyze_jwt")', () => {
    it('calls client.post with token', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        algorithm: 'RS256',
        issues: ['Token expires in > 24 hours'],
        expires_at: '2026-12-31T23:59:59Z',
        claims: { sub: 'user-1' },
      });

      const result = await mod.handleToolCall('utem_analyze_jwt', {
        token: 'eyJhbGciOiJSUzI1NiJ9.test.sig',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/api-security/traffic/analyze-token', {
        token: 'eyJhbGciOiJSUzI1NiJ9.test.sig',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('JWT Analysis');
      expect(result.content[0].text).toContain('RS256');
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
