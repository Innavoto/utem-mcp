/**
 * Unit tests for ComplianceModule.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ComplianceModule } from '../../src/modules/compliance/index.js';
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

describe('ComplianceModule', () => {
  let mod: ComplianceModule;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    mod = new ComplianceModule();
    client = createMockClient();
    jobManager = createMockJobManager();
    mod.initialize(client, jobManager);
  });

  // -----------------------------------------------------------------------
  // getTools
  // -----------------------------------------------------------------------

  describe('getTools()', () => {
    it('returns exactly 8 tools', () => {
      const tools = mod.getTools();
      expect(tools).toHaveLength(8);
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
      expect(names).toContain('utem_get_compliance_scores');
      expect(names).toContain('utem_get_compliance_gaps');
      expect(names).toContain('utem_run_compliance_assessment');
      expect(names).toContain('utem_configure_siem');
      expect(names).toContain('utem_test_siem_connection');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_compliance_scores
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_compliance_scores")', () => {
    it('calls client.get with /api/v1/compliance/scores', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        scores: [
          { framework: 'SOC2', score: 85, grade: 'B+', controls_passing: 42, controls_total: 50 },
          { framework: 'ISO27001', score: 72, grade: 'B', controls_passing: 90, controls_total: 125 },
        ],
      });

      const result = await mod.handleToolCall('utem_get_compliance_scores', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/compliance/scores', {});
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Compliance Scores');
      expect(result.content[0].text).toContain('SOC2');
      expect(result.content[0].text).toContain('ISO27001');
    });

    it('passes framework filter when provided', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        scores: [
          { framework: 'PCI-DSS', score: 90, grade: 'A', controls_passing: 45, controls_total: 50 },
        ],
      });

      await mod.handleToolCall('utem_get_compliance_scores', { framework: 'PCI-DSS' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/compliance/scores', { framework: 'PCI-DSS' });
    });

    it('returns empty message when no scores available', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        scores: [],
      });

      const result = await mod.handleToolCall('utem_get_compliance_scores', {});

      expect(result.content[0].text).toContain('No compliance scores available');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_compliance_gaps
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_compliance_gaps")', () => {
    it('calls client.get with /api/v1/compliance/gaps and framework filter', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        gaps: [
          { control_id: 'CC6.1', control_name: 'Encryption at Rest', framework: 'SOC2', severity: 'high', remediation: 'Enable encryption' },
        ],
      });

      const result = await mod.handleToolCall('utem_get_compliance_gaps', { framework: 'SOC2' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/compliance/gaps', { framework: 'SOC2' });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Compliance Gaps');
      expect(result.content[0].text).toContain('CC6.1');
    });

    it('returns empty message when no gaps found', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        gaps: [],
      });

      const result = await mod.handleToolCall('utem_get_compliance_gaps', {});

      expect(result.content[0].text).toContain('No compliance gaps found');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_run_compliance_assessment
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_run_compliance_assessment")', () => {
    it('calls client.post with /api/v1/compliance/assess and framework', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        assessment_id: 'assess-1',
        status: 'running',
        framework: 'SOC2',
      });

      const result = await mod.handleToolCall('utem_run_compliance_assessment', {
        framework: 'SOC2',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/compliance/assess', {
        framework: 'SOC2',
      });
      expect(jobManager.startJob).toHaveBeenCalledWith('assess-1', 'compliance-assessment');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Compliance assessment started');
      expect(result.content[0].text).toContain('SOC2');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_configure_siem
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_configure_siem")', () => {
    it('calls client.post with /api/v1/siem and parsed config', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'siem-1',
        type: 'splunk',
        status: 'connected',
      });

      const result = await mod.handleToolCall('utem_configure_siem', {
        type: 'splunk',
        config: '{"endpoint":"https://splunk.example.com","token":"abc"}',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/siem', {
        type: 'splunk',
        config: { endpoint: 'https://splunk.example.com', token: 'abc' },
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('SIEM configured');
      expect(result.content[0].text).toContain('splunk');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_test_siem_connection
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_test_siem_connection")', () => {
    it('calls client.post with /api/v1/siem/test', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        success: true,
        message: 'Connection successful',
        latency_ms: 45,
      });

      const result = await mod.handleToolCall('utem_test_siem_connection', {});

      expect(client.post).toHaveBeenCalledWith('/api/v1/siem/test');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('SIEM Connection Test');
      expect(result.content[0].text).toContain('Connection successful');
      expect(result.content[0].text).toContain('45');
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
