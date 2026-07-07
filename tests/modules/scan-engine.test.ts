/**
 * Unit tests for ScanEngineModule.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ScanEngineModule } from '../../src/modules/scan-engine/index.js';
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
    startJob: vi.fn().mockReturnValue({ id: 'j1', type: 'scan', status: 'running', progress: 0, createdAt: new Date(), updatedAt: new Date() }),
    pollJob: vi.fn(),
  } as unknown as JobManager;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('ScanEngineModule', () => {
  let mod: ScanEngineModule;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    mod = new ScanEngineModule();
    client = createMockClient();
    jobManager = createMockJobManager();
    mod.initialize(client, jobManager);
  });

  // -----------------------------------------------------------------------
  // getTools
  // -----------------------------------------------------------------------

  describe('getTools()', () => {
    it('returns exactly 26 tools', () => {
      const tools = mod.getTools();
      expect(tools).toHaveLength(26);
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
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_scans
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_scans")', () => {
    it('calls client.get with /api/v1/scans and pagination params', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 's1', target: '10.0.0.1', status: 'completed', scan_type: 'full', findings_count: 3, created_at: '2026-03-01' },
        ],
        total: 1,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_scans', { page: 1, page_size: 20 });

      expect(client.get).toHaveBeenCalledWith('/api/v1/scans', {
        page: 1,
        page_size: 20,
      });
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('Scans');
    });

    it('passes status_filter param when provided', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
        page: 1,
        page_size: 20,
      });

      await mod.handleToolCall('utem_list_scans', { page: 1, page_size: 20, status_filter: 'running' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/scans', {
        page: 1,
        page_size: 20,
        status_filter: 'running',
      });
    });

    it('returns "No scans found" when items array is empty', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_scans', {});

      expect(result.content[0].text).toBe('No scans found.');
    });

    it('response contains markdown table with scan data', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 's1', target: 'example.com', status: 'completed', scan_type: 'full', findings_count: 5, created_at: '2026-03-01' },
        ],
        total: 1,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_scans', {});
      const text = result.content[0].text as string;

      expect(text).toContain('| ID |');
      expect(text).toContain('example.com');
      expect(text).toContain('Total: 1');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_start_scan
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_start_scan")', () => {
    it('calls client.post with /api/v1/scans/start and jobManager.startJob', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'scan-123',
        target: '10.0.0.1',
        status: 'running',
        scan_type: 'full',
        modules: ['nmap'],
      });

      const result = await mod.handleToolCall('utem_start_scan', {
        target: '10.0.0.1',
        scan_type: 'full',
        modules: ['nmap'],
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/scans/start', {
        scanname: 'UTEM Scan: 10.0.0.1',
        scantarget: '10.0.0.1',
        usecase: 'all',
        modules: ['nmap'],
      });
      expect(jobManager.startJob).toHaveBeenCalledWith('scan-123', 'scan');
      expect(result.isError).toBeFalsy();
    });

    it('response contains scan ID and status in markdown', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'scan-456',
        target: 'example.com',
        status: 'running',
        scan_type: 'quick',
      });

      const result = await mod.handleToolCall('utem_start_scan', { target: 'example.com', scan_type: 'quick' });
      const text = result.content[0].text as string;

      expect(text).toContain('Scan Started');
      expect(text).toContain('scan-456');
      expect(text).toContain('example.com');
      expect(text).toContain('running');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_scan_status
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_scan_status")', () => {
    it('calls client.get with correct path', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 's1',
        target: '10.0.0.1',
        status: 'running',
        progress: 45,
      });

      const result = await mod.handleToolCall('utem_get_scan_status', { scan_id: 's1' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/scans/s1/status');
      expect(result.content[0].text).toContain('45%');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_stop_scan
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_stop_scan")', () => {
    it('calls client.post to stop the scan', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({});

      const result = await mod.handleToolCall('utem_stop_scan', { scan_id: 's1' });

      expect(client.post).toHaveBeenCalledWith('/api/v1/scans/s1/stop');
      expect(result.content[0].text).toContain('stopped');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_delete_scan
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_delete_scan")', () => {
    it('calls client.delete with correct path', async () => {
      (client.delete as ReturnType<typeof vi.fn>).mockResolvedValue({});

      const result = await mod.handleToolCall('utem_delete_scan', { scan_id: 's1' });

      expect(client.delete).toHaveBeenCalledWith('/api/v1/scans/s1');
      expect(result.content[0].text).toContain('deleted');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_scan_results
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_scan_results")', () => {
    it('calls client.get with scan ID and optional severity filter', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        scan_id: 's1',
        findings: [
          { id: 'f1', type: 'vuln', module: 'nmap', severity: 'high' },
        ],
        summary: { critical: 0, high: 1 },
      });

      const result = await mod.handleToolCall('utem_get_scan_results', {
        scan_id: 's1',
        severity_filter: 'high',
      });

      expect(client.get).toHaveBeenCalledWith('/api/v1/scans/s1', { severity_filter: 'high' });
      expect(result.content[0].text).toContain('Scan Results');
      expect(result.content[0].text).toContain('Findings');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_start_cve_scan
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_start_cve_scan")', () => {
    it('calls client.post and jobManager.startJob for CVE scan', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        scan_id: 'cve-1',
        status: 'running',
      });

      const result = await mod.handleToolCall('utem_start_cve_scan', {
        targets: ['10.0.0.1', '10.0.0.2'],
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/cve-scanner/scans', {
        targets: ['10.0.0.1', '10.0.0.2'],
      });
      expect(jobManager.startJob).toHaveBeenCalledWith('cve-1', 'cve-scan');
      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('CVE Scan Started');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_scan_modules
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_scan_modules")', () => {
    it('calls client.get with /api/v1/scans/modules', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue([
        { name: 'nmap', category: 'network', description: 'Port scanner' },
      ]);

      const result = await mod.handleToolCall('utem_list_scan_modules', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/scans/modules');
      expect(result.content[0].text).toContain('Scanner Modules');
      expect(result.content[0].text).toContain('nmap');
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

  // -----------------------------------------------------------------------
  // Response formatting — markdown output
  // -----------------------------------------------------------------------

  describe('response formatting', () => {
    it('list scans response produces markdown table headers', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 's1', target: 'host.com', status: 'done', scan_type: 'full', findings_count: 2, created_at: '2026-01-01' },
        ],
        total: 1,
        page: 1,
        page_size: 20,
      });

      const result = await mod.handleToolCall('utem_list_scans', {});
      const text = result.content[0].text as string;

      // Verify markdown table structure
      expect(text).toContain('| ID | Target | Status | Type | Findings | Created |');
      expect(text).toContain('| --- | --- | --- | --- | --- | --- |');
    });

    it('start scan response contains markdown heading and table', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        id: 'scan-md',
        target: 'test.com',
        status: 'running',
      });

      const result = await mod.handleToolCall('utem_start_scan', { target: 'test.com' });
      const text = result.content[0].text as string;

      expect(text).toContain('## Scan Started');
      expect(text).toContain('| Field | Value |');
    });

    it('scan logs response wraps logs in code block', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        logs: ['line 1', 'line 2', 'line 3'],
      });

      const result = await mod.handleToolCall('utem_get_scan_logs', { scan_id: 's1' });
      const text = result.content[0].text as string;

      expect(text).toContain('```');
      expect(text).toContain('line 1');
      expect(text).toContain('line 3');
    });
  });
});
