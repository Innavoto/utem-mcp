/**
 * Integration tests — full workflow across all 8 modules via ModuleRegistry.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ModuleRegistry } from '../../src/core/registry.js';
import type { UtemApiClient } from '../../src/core/api-client.js';
import type { JobManager } from '../../src/core/job-manager.js';

// Module imports — all 8
import { ScanEngineModule } from '../../src/modules/scan-engine/index.js';
import { ExposureManagerModule } from '../../src/modules/exposure-manager/index.js';
import { AttackPathModule } from '../../src/modules/attack-path/index.js';
import { ApiSecurityModule } from '../../src/modules/api-security/index.js';
import { CloudAssetsModule } from '../../src/modules/cloud-assets/index.js';
import { ComplianceModule } from '../../src/modules/compliance/index.js';
import { ThreatIntelModule } from '../../src/modules/threat-intel/index.js';
import { PlatformOpsModule } from '../../src/modules/platform-ops/index.js';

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
    startJob: vi.fn().mockReturnValue({
      id: 'j1',
      type: 'scan',
      status: 'running',
      progress: 0,
      createdAt: new Date(),
      updatedAt: new Date(),
    }),
    pollJob: vi.fn(),
  } as unknown as JobManager;
}

// ---------------------------------------------------------------------------
// 1. ModuleRegistry with all 8 real modules
// ---------------------------------------------------------------------------

describe('ModuleRegistry — all 8 modules', () => {
  let registry: ModuleRegistry;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    registry = new ModuleRegistry();
    client = createMockClient();
    jobManager = createMockJobManager();

    const modules = [
      new ScanEngineModule(),
      new ExposureManagerModule(),
      new AttackPathModule(),
      new ApiSecurityModule(),
      new CloudAssetsModule(),
      new ComplianceModule(),
      new ThreatIntelModule(),
      new PlatformOpsModule(),
    ];

    for (const mod of modules) {
      registry.register(mod, client, jobManager);
    }
  });

  it('registers all 8 modules', () => {
    expect(registry.moduleCount).toBe(8);
  });

  it('exposes exactly 111 tools in total', () => {
    expect(registry.toolCount).toBe(111);
  });

  it('all tool names are unique (no duplicates)', () => {
    const tools = registry.getAllTools();
    const names = tools.map((t) => t.name);
    const uniqueNames = new Set(names);
    expect(uniqueNames.size).toBe(names.length);
  });

  it('every tool name starts with "utem_"', () => {
    const tools = registry.getAllTools();
    for (const tool of tools) {
      expect(tool.name).toMatch(/^utem_/);
    }
  });

  it('every tool has name, title, description, and inputSchema', () => {
    const tools = registry.getAllTools();
    for (const tool of tools) {
      expect(tool.name).toBeTruthy();
      expect(tool.title).toBeTruthy();
      expect(tool.description).toBeTruthy();
      expect(tool.inputSchema).toBeDefined();
    }
  });
});

// ---------------------------------------------------------------------------
// 2. Cross-module workflow: Full Threat Assessment
// ---------------------------------------------------------------------------

describe('Cross-module workflow — Full Threat Assessment', () => {
  let registry: ModuleRegistry;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    registry = new ModuleRegistry();
    client = createMockClient();
    jobManager = createMockJobManager();

    const modules = [
      new ScanEngineModule(),
      new ExposureManagerModule(),
      new AttackPathModule(),
      new ApiSecurityModule(),
      new CloudAssetsModule(),
      new ComplianceModule(),
      new ThreatIntelModule(),
      new PlatformOpsModule(),
    ];

    for (const mod of modules) {
      registry.register(mod, client, jobManager);
    }
  });

  it('step 1: discover cloud assets', async () => {
    (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
      scan_id: 'disc-001',
      status: 'running',
      provider: 'aws',
    });

    const result = await registry.handleToolCall('utem_discover_cloud_assets', {
      provider: 'aws',
    });

    expect(result.isError).toBeFalsy();
    expect(result.content[0].text).toBeTruthy();
    expect(client.post).toHaveBeenCalledWith(
      '/api/v1/cloud-scanner/start',
      expect.objectContaining({ provider: 'aws' }),
    );
  });

  it('step 2: list cloud assets', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      items: [
        { id: 'a1', name: 'web-server', provider: 'aws', type: 'vm', risk_level: 'high' },
        { id: 'a2', name: 'db-primary', provider: 'aws', type: 'database', risk_level: 'critical' },
      ],
      total: 2,
      page: 1,
      page_size: 20,
    });

    const result = await registry.handleToolCall('utem_list_cloud_assets', {
      provider: 'aws',
    });

    expect(result.isError).toBeFalsy();
    expect(result.content[0].text).toBeTruthy();
    expect(client.get).toHaveBeenCalledWith(
      '/api/v1/cloud-scanner/discovery/assets',
      expect.objectContaining({ provider: 'aws' }),
    );
  });

  it('step 3: start vulnerability scan', async () => {
    (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
      id: 'scan-001',
      target: '10.0.0.1',
      status: 'running',
      scan_type: 'full',
      modules: ['nmap', 'nuclei'],
    });

    const result = await registry.handleToolCall('utem_start_scan', {
      target: '10.0.0.1',
      scan_type: 'full',
      modules: ['nmap', 'nuclei'],
    });

    expect(result.isError).toBeFalsy();
    expect(result.content[0].text).toContain('Scan Started');
    expect(client.post).toHaveBeenCalledWith('/api/v1/scans/start', {
      scanname: 'UTEM Scan: 10.0.0.1',
      scantarget: '10.0.0.1',
      usecase: 'all',
      modules: ['nmap', 'nuclei'],
    });
    expect(jobManager.startJob).toHaveBeenCalledWith('scan-001', 'scan');
  });

  it('step 4: list vulnerabilities', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      items: [
        { id: 'v1', cve_id: 'CVE-2026-1234', severity: 'critical', asset: 'web-server', status: 'open' },
        { id: 'v2', cve_id: 'CVE-2026-5678', severity: 'high', asset: 'db-primary', status: 'open' },
      ],
      total: 2,
      page: 1,
      page_size: 20,
    });

    const result = await registry.handleToolCall('utem_list_vulnerabilities', {
      page: 1,
      page_size: 20,
    });

    expect(result.isError).toBeFalsy();
    expect(result.content[0].text).toBeTruthy();
    expect(client.get).toHaveBeenCalledWith(
      '/api/v1/exposures/vulnerability',
      expect.objectContaining({ page: 1, page_size: 20 }),
    );
  });

  it('step 5: generate attack paths', async () => {
    (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
      job_id: 'ap-001',
      status: 'running',
      paths_found: 0,
    });

    const result = await registry.handleToolCall('utem_generate_attack_paths', {});

    expect(result.isError).toBeFalsy();
    expect(result.content[0].text).toBeTruthy();
    expect(client.post).toHaveBeenCalledWith(
      '/api/v1/apm/attack-paths/generate',
      expect.any(Object),
    );
  });

  it('step 6: get compliance scores', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      frameworks: [
        { name: 'CIS', score: 72, total_controls: 100, passing: 72 },
        { name: 'NIST', score: 68, total_controls: 80, passing: 54 },
      ],
      overall_score: 70,
    });

    const result = await registry.handleToolCall('utem_get_compliance_scores', {});

    expect(result.isError).toBeFalsy();
    expect(result.content[0].text).toBeTruthy();
    expect(client.get).toHaveBeenCalledWith(
      '/api/v1/compliance/frameworks',
      expect.objectContaining({}),
    );
  });

  it('step 7: get dashboard overview', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      total_assets: 150,
      critical_vulns: 5,
      active_scans: 2,
      compliance_score: 70,
      risk_trend: 'decreasing',
    });

    const result = await registry.handleToolCall('utem_get_dashboard', {});

    expect(result.isError).toBeFalsy();
    expect(result.content[0].text).toBeTruthy();
    expect(client.get).toHaveBeenCalledWith('/api/v1/dashboard/overview');
  });

  it('full workflow: all 7 steps succeed sequentially', async () => {
    // Set up all mock responses
    const postFn = client.post as ReturnType<typeof vi.fn>;
    const getFn = client.get as ReturnType<typeof vi.fn>;

    // Step 1 — discover
    postFn.mockResolvedValueOnce({ scan_id: 'disc-001', status: 'running', provider: 'aws' });

    // Step 2 — list assets
    getFn.mockResolvedValueOnce({
      items: [{ id: 'a1', name: 'web-server', provider: 'aws', type: 'vm', risk_level: 'high' }],
      total: 1, page: 1, page_size: 20,
    });

    // Step 3 — start scan
    postFn.mockResolvedValueOnce({ id: 'scan-001', target: '10.0.0.1', status: 'running', scan_type: 'full' });

    // Step 4 — list vulns
    getFn.mockResolvedValueOnce({
      items: [{ id: 'v1', cve_id: 'CVE-2026-1234', severity: 'critical', asset: 'web-server', status: 'open' }],
      total: 1, page: 1, page_size: 20,
    });

    // Step 5 — attack paths
    postFn.mockResolvedValueOnce({ job_id: 'ap-001', status: 'running', paths_found: 0 });

    // Step 6 — compliance
    getFn.mockResolvedValueOnce({
      frameworks: [{ name: 'CIS', score: 72, total_controls: 100, passing: 72 }],
      overall_score: 72,
    });

    // Step 7 — dashboard
    getFn.mockResolvedValueOnce({
      total_assets: 150, critical_vulns: 5, active_scans: 2, compliance_score: 72, risk_trend: 'decreasing',
    });

    const steps = [
      { tool: 'utem_discover_cloud_assets', args: { provider: 'aws' } },
      { tool: 'utem_list_cloud_assets', args: { provider: 'aws' } },
      { tool: 'utem_start_scan', args: { target: '10.0.0.1', scan_type: 'full' } },
      { tool: 'utem_list_vulnerabilities', args: { page: 1, page_size: 20 } },
      { tool: 'utem_generate_attack_paths', args: {} },
      { tool: 'utem_get_compliance_scores', args: {} },
      { tool: 'utem_get_dashboard', args: {} },
    ];

    for (const step of steps) {
      const result = await registry.handleToolCall(step.tool, step.args);
      expect(result.isError).toBeFalsy();
      expect(result.content).toHaveLength(1);
      expect(result.content[0].type).toBe('text');
      expect((result.content[0].text as string).length).toBeGreaterThan(0);
    }

    // Verify the mock client was called the expected number of times
    expect(postFn).toHaveBeenCalledTimes(3); // discover, start_scan, attack_paths
    expect(getFn).toHaveBeenCalledTimes(4);  // list_assets, list_vulns, compliance, dashboard
  });
});

// ---------------------------------------------------------------------------
// 3. Error propagation
// ---------------------------------------------------------------------------

describe('Error propagation across modules', () => {
  let registry: ModuleRegistry;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    registry = new ModuleRegistry();
    client = createMockClient();
    jobManager = createMockJobManager();

    // Register all modules so tools are available
    const modules = [
      new ScanEngineModule(),
      new ExposureManagerModule(),
      new AttackPathModule(),
      new ApiSecurityModule(),
      new CloudAssetsModule(),
      new ComplianceModule(),
      new ThreatIntelModule(),
      new PlatformOpsModule(),
    ];

    for (const mod of modules) {
      registry.register(mod, client, jobManager);
    }
  });

  it('API error from client.get propagates as thrown error', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockRejectedValue(
      new Error('Connection refused: ECONNREFUSED 10.0.0.1:8000'),
    );

    // Modules do not catch errors — they bubble up to the caller
    await expect(
      registry.handleToolCall('utem_list_scans', { page: 1, page_size: 20 }),
    ).rejects.toThrow('Connection refused');
  });

  it('API error from client.post propagates as thrown error', async () => {
    (client.post as ReturnType<typeof vi.fn>).mockRejectedValue(
      new Error('500 Internal Server Error'),
    );

    await expect(
      registry.handleToolCall('utem_start_scan', { target: '10.0.0.1', scan_type: 'full' }),
    ).rejects.toThrow('500 Internal Server Error');
  });

  it('timeout error from client.get propagates correctly', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockRejectedValue(
      new Error('Request timeout after 30000ms'),
    );

    await expect(
      registry.handleToolCall('utem_get_dashboard', {}),
    ).rejects.toThrow('timeout');
  });

  it('error from cloud-assets module propagates', async () => {
    (client.post as ReturnType<typeof vi.fn>).mockRejectedValue(
      new Error('Invalid AWS credentials'),
    );

    await expect(
      registry.handleToolCall('utem_discover_cloud_assets', { provider: 'aws' }),
    ).rejects.toThrow('Invalid AWS credentials');
  });

  it('error from compliance module propagates', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockRejectedValue(
      new Error('Compliance service unavailable'),
    );

    await expect(
      registry.handleToolCall('utem_get_compliance_scores', {}),
    ).rejects.toThrow('Compliance service unavailable');
  });
});

// ---------------------------------------------------------------------------
// 4. Module isolation
// ---------------------------------------------------------------------------

describe('Module isolation — partial registration', () => {
  let registry: ModuleRegistry;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    registry = new ModuleRegistry();
    client = createMockClient();
    jobManager = createMockJobManager();

    // Register ONLY scan-engine and exposure-manager
    registry.register(new ScanEngineModule(), client, jobManager);
    registry.register(new ExposureManagerModule(), client, jobManager);
  });

  it('registers only 2 modules', () => {
    expect(registry.moduleCount).toBe(2);
  });

  it('exposes only tools from scan-engine (26) and exposure-manager (12)', () => {
    expect(registry.toolCount).toBe(38);
  });

  it('scan-engine tools are callable', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      items: [],
      total: 0,
      page: 1,
      page_size: 20,
    });

    const result = await registry.handleToolCall('utem_list_scans', {});
    expect(result.isError).toBeFalsy();
  });

  it('exposure-manager tools are callable', async () => {
    (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
      items: [],
      total: 0,
      page: 1,
      page_size: 20,
    });

    const result = await registry.handleToolCall('utem_list_vulnerabilities', {
      page: 1,
      page_size: 20,
    });
    expect(result.isError).toBeFalsy();
  });

  it('attack-path tools return "Unknown tool" error', async () => {
    const result = await registry.handleToolCall('utem_generate_attack_paths', {});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('Unknown tool');
  });

  it('cloud-assets tools return "Unknown tool" error', async () => {
    const result = await registry.handleToolCall('utem_discover_cloud_assets', {
      provider: 'aws',
    });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('Unknown tool');
  });

  it('compliance tools return "Unknown tool" error', async () => {
    const result = await registry.handleToolCall('utem_get_compliance_scores', {});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('Unknown tool');
  });

  it('platform-ops tools return "Unknown tool" error', async () => {
    const result = await registry.handleToolCall('utem_get_dashboard', {});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('Unknown tool');
  });

  it('api-security tools return "Unknown tool" error', async () => {
    const result = await registry.handleToolCall('utem_create_api_target', {});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('Unknown tool');
  });

  it('threat-intel tools return "Unknown tool" error', async () => {
    const result = await registry.handleToolCall('utem_list_risks', {});
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain('Unknown tool');
  });
});
