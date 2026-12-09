/**
 * Unit tests for AttackPathModule.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { AttackPathModule } from '../../src/modules/attack-path/index.js';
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

describe('AttackPathModule', () => {
  let mod: AttackPathModule;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    mod = new AttackPathModule();
    client = createMockClient();
    jobManager = createMockJobManager();
    mod.initialize(client, jobManager);
  });

  // -----------------------------------------------------------------------
  // getTools
  // -----------------------------------------------------------------------

  describe('getTools()', () => {
    it('returns exactly 20 tools', () => {
      const tools = mod.getTools();
      expect(tools).toHaveLength(20);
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
      expect(names).toContain('utem_generate_attack_paths');
      expect(names).toContain('utem_list_attack_paths');
      expect(names).toContain('utem_identify_choke_points');
      expect(names).toContain('utem_get_mitre_techniques');
      expect(names).toContain('utem_run_comprehensive_analysis');
      expect(names).toContain('utem_execute_playbook');
      expect(names).toContain('utem_generate_report');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_generate_attack_paths
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_generate_attack_paths")', () => {
    it('calls client.post with /api/v1/apm/attack-paths/generate', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        paths: [
          { id: 'ap-1', source: 'web-server', target: 'db-server', hops: ['web-server', 'app-server', 'db-server'], risk_score: 85, techniques: ['T1190', 'T1078'] },
        ],
        total: 1,
      });

      const result = await mod.handleToolCall('utem_generate_attack_paths', {
        source_asset: 'web-server',
        target_asset: 'db-server',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/apm/attack-paths/generate', {
        source_asset: 'web-server',
        target_asset: 'db-server',
        entry_points: ['web-server'],
        critical_assets: ['db-server'],
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Attack Paths Generated');
    });

    it('returns empty message when no paths generated', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        paths: [],
        total: 0,
      });

      const result = await mod.handleToolCall('utem_generate_attack_paths', {});

      expect(result.content[0].text).toContain('No attack paths generated');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_attack_paths
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_attack_paths")', () => {
    it('calls client.get with /api/v1/apm/attack-paths', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'ap-1', source: 'web', target: 'db', hops: ['web', 'db'], risk_score: 70 },
        ],
        total: 1,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_attack_paths', { page: 1 });

      expect(client.get).toHaveBeenCalledWith('/api/v1/apm/attack-paths', { page: 1 });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Attack Paths');
    });

    it('returns empty message when no paths found', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_attack_paths', {});

      expect(result.content[0].text).toContain('No attack paths found');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_identify_choke_points
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_identify_choke_points")', () => {
    it('calls client.post with /api/v1/apm/choke-points/identify', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        choke_points: [
          { id: 'cp-1', asset: 'firewall-1', centrality_score: 0.95, paths_through: 12 },
        ],
      });

      const result = await mod.handleToolCall('utem_identify_choke_points', {});

      expect(client.post).toHaveBeenCalledWith('/api/v1/apm/choke-points/identify');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Choke Points');
      expect(result.content[0].text).toContain('firewall-1');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_mitre_techniques
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_mitre_techniques")', () => {
    it('calls client.get with /api/v1/apm/threat-intel/mitre/techniques', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        techniques: [
          { technique_id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'initial-access', score: 8 },
        ],
        total: 1,
      });

      const result = await mod.handleToolCall('utem_get_mitre_techniques', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/apm/threat-intel/mitre/techniques', {});
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('MITRE ATT&CK Techniques');
      expect(result.content[0].text).toContain('T1190');
    });

    it('passes tactic_filter param when provided', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        techniques: [],
        total: 0,
      });

      const result = await mod.handleToolCall('utem_get_mitre_techniques', { tactic_filter: 'lateral-movement' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/apm/threat-intel/mitre/techniques', { tactic_filter: 'lateral-movement' });
      expect(result.content[0].text).toContain('lateral-movement');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_run_comprehensive_analysis
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_run_comprehensive_analysis")', () => {
    it('calls client.post with /api/v1/apm/analysis/comprehensive', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        status: 'complete',
        attack_paths: 15,
        choke_points: 3,
        mitre_mappings: 25,
        risk_score: 72,
        recommendations: ['Patch CVE-2026-1234', 'Enable MFA'],
      });

      const result = await mod.handleToolCall('utem_run_comprehensive_analysis', {});

      expect(client.post).toHaveBeenCalledWith('/api/v1/apm/analysis/comprehensive');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Comprehensive Analysis');
      expect(result.content[0].text).toContain('15');
      expect(result.content[0].text).toContain('72');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_execute_playbook
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_execute_playbook")', () => {
    it('calls client.post with playbook_id in path', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        execution_id: 'exec-1',
        playbook_id: 'pb-123',
        status: 'running',
        steps_completed: 0,
        steps_total: 5,
      });

      const result = await mod.handleToolCall('utem_execute_playbook', { playbook_id: 'pb-123' });

      expect(client.post).toHaveBeenCalledWith('/api/v1/apm/playbooks/pb-123/execute');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Playbook Execution');
      expect(result.content[0].text).toContain('pb-123');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_generate_report
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_generate_report")', () => {
    it('calls client.post with /api/v1/apm/reports', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        report_id: 'rpt-1',
        status: 'generated',
        format: 'pdf',
        download_url: 'https://example.com/report.pdf',
      });

      const result = await mod.handleToolCall('utem_generate_report', {
        report_type: 'executive',
        format: 'pdf',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/apm/reports', {
        report_type: 'executive',
        format: 'pdf',
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Report Generated');
      expect(result.content[0].text).toContain('rpt-1');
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
