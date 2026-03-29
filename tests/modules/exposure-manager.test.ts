/**
 * Unit tests for ExposureManagerModule.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ExposureManagerModule } from '../../src/modules/exposure-manager/index.js';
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

describe('ExposureManagerModule', () => {
  let mod: ExposureManagerModule;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    mod = new ExposureManagerModule();
    client = createMockClient();
    jobManager = createMockJobManager();
    mod.initialize(client, jobManager);
  });

  // -----------------------------------------------------------------------
  // getTools
  // -----------------------------------------------------------------------

  describe('getTools()', () => {
    it('returns exactly 12 tools', () => {
      const tools = mod.getTools();
      expect(tools).toHaveLength(12);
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
      expect(names).toContain('utem_list_vulnerabilities');
      expect(names).toContain('utem_get_risk_score');
      expect(names).toContain('utem_mark_false_positive');
      expect(names).toContain('utem_get_exposure_summary');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_vulnerabilities
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_vulnerabilities")', () => {
    it('calls client.get with /api/v1/exposures/vulnerability and params', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          {
            id: 'v1',
            title: 'SQL Injection',
            severity: 'critical',
            cvss_score: 9.8,
            status: 'open',
            asset: 'web-server-1',
            discovered_at: '2026-03-01',
          },
        ],
        total: 1,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_vulnerabilities', {
        severity: 'critical',
        page: 1,
        page_size: 20,
      });

      expect(client.get).toHaveBeenCalledWith('/api/v1/exposures/vulnerability', {
        page: 1,
        page_size: 20,
        severity: 'critical',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Vulnerability Exposures');
      expect(result.content[0].text).toContain('SQL Injection');
    });

    it('returns "No vulnerability exposures found" when empty', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_vulnerabilities', {});

      expect(result.content[0].text).toBe('No vulnerability exposures found.');
    });

    it('includes status filter in API call when provided', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
        page: 1,
        page_size: 20,
      });

      await mod.handleToolCall('utem_list_vulnerabilities', {
        status: 'resolved',
        page: 2,
        page_size: 10,
      });

      expect(client.get).toHaveBeenCalledWith('/api/v1/exposures/vulnerability', {
        page: 2,
        page_size: 10,
        status: 'resolved',
      });
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_vulnerability
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_vulnerability")', () => {
    it('calls client.get with correct exposure path', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'v1',
        title: 'XSS in Login',
        severity: 'high',
        cvss_score: 7.5,
        status: 'open',
        cve_id: 'CVE-2026-1234',
        asset: 'app-server',
        discovered_at: '2026-03-10',
      });

      const result = await mod.handleToolCall('utem_get_vulnerability', { exposure_id: 'v1' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/exposures/vulnerability/v1');
      expect(result.content[0].text).toContain('XSS in Login');
      expect(result.content[0].text).toContain('CVE-2026-1234');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_risk_score
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_risk_score")', () => {
    it('calls client.get on /api/v1/cri/risk-score and returns formatted score', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        score: 72,
        trend: 'improving',
        factors: {
          vulnerability: 65,
          identity: 80,
          compliance: 71,
        },
      });

      const result = await mod.handleToolCall('utem_get_risk_score', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/cri/risk-score');
      expect(result.isError).toBeFalsy();

      const text = result.content[0].text as string;
      expect(text).toContain('Cyber Risk Index');
      expect(text).toContain('72');
      expect(text).toContain('improving');
      expect(text).toContain('vulnerability');
      expect(text).toContain('65');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_mark_false_positive
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_mark_false_positive")', () => {
    it('calls client.post on /api/v1/false-positives with finding_id and reason', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'fp-1',
        finding_id: 'f-123',
        reason: 'Test environment only',
        status: 'approved',
        created_at: '2026-03-20',
      });

      const result = await mod.handleToolCall('utem_mark_false_positive', {
        finding_id: 'f-123',
        reason: 'Test environment only',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/false-positives', {
        finding_id: 'f-123',
        reason: 'Test environment only',
      });
      expect(result.isError).toBeFalsy();

      const text = result.content[0].text as string;
      expect(text).toContain('False Positive Created');
      expect(text).toContain('f-123');
      expect(text).toContain('Test environment only');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_identity_exposures
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_identity_exposures")', () => {
    it('calls client.get with /api/v1/exposures/identity', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'ie-1', email: 'user@test.com', username: 'admin', source: 'darkweb', exposure_type: 'credential', discovered_at: '2026-03-01' },
        ],
        total: 1,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_identity_exposures', { page: 1, page_size: 20 });

      expect(client.get).toHaveBeenCalledWith('/api/v1/exposures/identity', { page: 1, page_size: 20 });
      expect(result.content[0].text).toContain('Identity Exposures');
      expect(result.content[0].text).toContain('user@test.com');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_exposure_trends
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_exposure_trends")', () => {
    it('calls client.get with period param', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue([
        { date: '2026-03-01', critical: 5, high: 10, medium: 20, low: 30, total: 65 },
      ]);

      const result = await mod.handleToolCall('utem_get_exposure_trends', { period: '30d' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/exposures/trends', { period: '30d' });
      expect(result.content[0].text).toContain('Exposure Trends');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_create_filter_rule
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_create_filter_rule")', () => {
    it('calls client.post on /api/v1/filtered-results', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'fr-1',
        criteria: 'severity == low',
        action: 'suppress',
        created_at: '2026-03-20',
      });

      const result = await mod.handleToolCall('utem_create_filter_rule', {
        criteria: 'severity == low',
        action: 'suppress',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/filtered-results', {
        criteria: 'severity == low',
        action: 'suppress',
      });
      expect(result.content[0].text).toContain('Filter Rule Created');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_exposure_summary
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_exposure_summary")', () => {
    it('calls client.get on /api/v1/cri/threats and formats summary', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        total_threats: 150,
        critical: 10,
        high: 30,
        medium: 60,
        low: 50,
        categories: { vulnerability: 80, identity: 40, information: 30 },
      });

      const result = await mod.handleToolCall('utem_get_exposure_summary', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/cri/threats');
      expect(result.isError).toBeFalsy();

      const text = result.content[0].text as string;
      expect(text).toContain('Exposure Summary');
      expect(text).toContain('150');
      expect(text).toContain('Critical');
      expect(text).toContain('vulnerability');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — unknown tool
  // -----------------------------------------------------------------------

  describe('handleToolCall() with unknown tool', () => {
    it('returns an error result for unrecognized tool name', async () => {
      const result = await mod.handleToolCall('utem_does_not_exist', {});

      expect(result.isError).toBe(true);
      expect(result.content[0].text).toContain('Unknown tool');
    });
  });
});
