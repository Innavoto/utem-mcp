/**
 * Unit tests for ThreatIntelModule.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ThreatIntelModule } from '../../src/modules/threat-intel/index.js';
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

describe('ThreatIntelModule', () => {
  let mod: ThreatIntelModule;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    mod = new ThreatIntelModule();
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
      expect(names).toContain('utem_list_risks');
      expect(names).toContain('utem_create_risk');
      expect(names).toContain('utem_get_risk_heatmap');
      expect(names).toContain('utem_hunt_threats');
      expect(names).toContain('utem_list_hunt_sessions');
      expect(names).toContain('utem_manage_threat_feeds');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_risks
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_risks")', () => {
    it('calls client.get with /api/v1/crm/risks', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'r-1', title: 'Unpatched servers', severity: 'high', likelihood: 'high', impact: 'major', status: 'open' },
        ],
        total: 1,
      });

      const result = await mod.handleToolCall('utem_list_risks', { severity: 'high' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/crm/risks', { severity: 'high' });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Risks');
      expect(result.content[0].text).toContain('Unpatched servers');
    });

    it('returns empty message when no risks found', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
      });

      const result = await mod.handleToolCall('utem_list_risks', {});

      expect(result.content[0].text).toContain('No risks found');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_create_risk
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_create_risk")', () => {
    it('calls client.post with /api/v1/crm/risks with title, severity, likelihood, impact', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'r-2',
        title: 'Exposed S3 bucket',
        severity: 'critical',
      });

      const result = await mod.handleToolCall('utem_create_risk', {
        title: 'Exposed S3 bucket',
        severity: 'critical',
        likelihood: 'high',
        impact: 'catastrophic',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/crm/risks', {
        title: 'Exposed S3 bucket',
        severity: 'critical',
        likelihood: 'high',
        impact: 'catastrophic',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Risk created');
      expect(result.content[0].text).toContain('r-2');
      expect(result.content[0].text).toContain('Exposed S3 bucket');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_risk_heatmap
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_risk_heatmap")', () => {
    it('calls client.get with /api/v1/crm/heatmap', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        matrix: [
          { likelihood: 'high', impact: 'major', count: 3, risks: ['r-1', 'r-2', 'r-3'] },
        ],
        total_risks: 10,
      });

      const result = await mod.handleToolCall('utem_get_risk_heatmap', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/crm/heatmap');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Risk Heatmap');
      expect(result.content[0].text).toContain('10');
    });

    it('returns empty message when no risk data available', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        matrix: [],
        total_risks: 0,
      });

      const result = await mod.handleToolCall('utem_get_risk_heatmap', {});

      expect(result.content[0].text).toContain('No risk data available');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_hunt_threats
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_hunt_threats")', () => {
    it('calls client.post with /api/v1/hunt-ai/sessions and jobManager.startJob', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        session_id: 'hunt-1',
        name: 'Threat Hunt: Find lateral movement indicators',
        status: 'active',
        allowed_targets: ['network'],
        mode: 'auto',
        workflow: 'full_auto',
      });

      const result = await mod.handleToolCall('utem_hunt_threats', {
        query: 'Find lateral movement indicators',
        scope: 'network',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/hunt-ai/sessions', {
        name: 'Threat Hunt: Find lateral movement indicators',
        allowed_targets: ['network'],
        mode: 'automated',
        workflow: 'full_auto',
      });
      expect(jobManager.startJob).toHaveBeenCalledWith('hunt-1', 'threat-hunt');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Threat hunt session created');
      expect(result.content[0].text).toContain('hunt-1');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_hunt_sessions
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_hunt_sessions")', () => {
    it('calls client.get with /api/v1/hunt-ai/sessions', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { session_id: 'hunt-1', name: 'lateral movement hunt', status: 'completed', mode: 'auto', created_at: '2026-03-20' },
        ],
        total: 1,
      });

      const result = await mod.handleToolCall('utem_list_hunt_sessions', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/hunt-ai/sessions');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Hunt Sessions');
      expect(result.content[0].text).toContain('lateral movement');
    });

    it('returns empty message when no sessions found', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
      });

      const result = await mod.handleToolCall('utem_list_hunt_sessions', {});

      expect(result.content[0].text).toContain('No hunt sessions found');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_manage_threat_feeds
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_manage_threat_feeds")', () => {
    it('calls client.post with feed_id and action in path', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        feed_id: 'feed-1',
        status: 'enabled',
        message: 'Feed enabled successfully',
      });

      const result = await mod.handleToolCall('utem_manage_threat_feeds', {
        feed_id: 'feed-1',
        action: 'enable',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/apm/correlation/feeds/feed-1/enable');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('feed-1');
      expect(result.content[0].text).toContain('enable');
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
