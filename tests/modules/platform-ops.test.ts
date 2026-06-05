/**
 * Unit tests for PlatformOpsModule.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { PlatformOpsModule } from '../../src/modules/platform-ops/index.js';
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

describe('PlatformOpsModule', () => {
  let mod: PlatformOpsModule;
  let client: ReturnType<typeof createMockClient>;
  let jobManager: ReturnType<typeof createMockJobManager>;

  beforeEach(() => {
    mod = new PlatformOpsModule();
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
      expect(names).toContain('utem_get_dashboard');
      expect(names).toContain('utem_get_platform_health');
      expect(names).toContain('utem_list_notifications');
      expect(names).toContain('utem_get_billing_usage');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_dashboard
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_dashboard")', () => {
    it('calls client.get with /api/v1/dashboard/overview', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        risk_score: 72,
        total_assets: 500,
        open_findings: 120,
        critical_findings: 15,
        compliance_score: 85,
        recent_scans: 10,
        active_threats: 8,
      });

      const result = await mod.handleToolCall('utem_get_dashboard', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/dashboard/overview');
      expect(result.isError).toBeFalsy();

      const text = result.content[0].text as string;
      expect(text).toContain('Dashboard Overview');
      expect(text).toContain('72');
      expect(text).toContain('500');
      expect(text).toContain('120');
      expect(text).toContain('15');
      expect(text).toContain('85');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_platform_health
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_platform_health")', () => {
    it('calls client.get for summary and services, returns health status', async () => {
      (client.get as ReturnType<typeof vi.fn>)
        .mockResolvedValueOnce({
          overall_status: 'operational',
          services_up: 2,
          services_down: 0,
          services_degraded: 0,
          pipelines: [],
          integrations: [],
        })
        .mockResolvedValueOnce({
          items: [
            { name: 'utem-platform-backend', port: 8000, status: 'up', category: 'Core Platform', last_heartbeat: null },
            { name: 'utem-apm', port: 8003, status: 'up', category: 'Core Platform', last_heartbeat: null },
          ],
          total: 2,
        });

      const result = await mod.handleToolCall('utem_get_platform_health', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/platform-health');
      expect(client.get).toHaveBeenCalledWith('/api/v1/platform-health/services');
      expect(result.isError).toBeFalsy();

      const text = result.content[0].text as string;
      expect(text).toContain('Platform Health');
      expect(text).toContain('OPERATIONAL');
      expect(text).toContain('utem-platform-backend');
      expect(text).toContain('utem-apm');
    });

    it('handles empty services array gracefully', async () => {
      (client.get as ReturnType<typeof vi.fn>)
        .mockResolvedValueOnce({
          overall_status: 'degraded',
          services_up: 0,
          services_down: 0,
          services_degraded: 0,
          pipelines: [],
          integrations: [],
        })
        .mockResolvedValueOnce({
          items: [],
          total: 0,
        });

      const result = await mod.handleToolCall('utem_get_platform_health', {});

      expect(result.isError).toBeFalsy();
      expect(result.content[0].text).toContain('DEGRADED');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_notifications
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_notifications")', () => {
    it('calls client.get with /api/v1/notifications', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'n1', title: 'Scan complete', type: 'info', read: false, created_at: '2026-03-20' },
        ],
        total: 1,
        unread: 1,
      });

      const result = await mod.handleToolCall('utem_list_notifications', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/notifications', {});
      expect(result.content[0].text).toContain('Notifications');
      expect(result.content[0].text).toContain('Scan complete');
    });

    it('passes unread_only filter when provided', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
        unread: 0,
      });

      await mod.handleToolCall('utem_list_notifications', { unread_only: true });

      expect(client.get).toHaveBeenCalledWith('/api/v1/notifications', { unread_only: true });
    });

    it('returns "No notifications" when items is empty', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
        unread: 0,
      });

      const result = await mod.handleToolCall('utem_list_notifications', {});

      expect(result.content[0].text).toBe('No notifications.');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_executive_kpis
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_executive_kpis")', () => {
    it('calls client.get with /api/v1/executive/kpis', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        mttd_hours: 2.5,
        mttr_hours: 12,
        risk_reduction_pct: 15,
        compliance_score: 88,
        assets_monitored: 450,
        vulnerabilities_remediated: 120,
        sla_compliance_pct: 95,
      });

      const result = await mod.handleToolCall('utem_get_executive_kpis', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/executive/kpis');
      expect(result.isError).toBeFalsy();

      const text = result.content[0].text as string;
      expect(text).toContain('Executive KPIs');
      expect(text).toContain('MTTD');
      expect(text).toContain('2.5');
      expect(text).toContain('MTTR');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_list_alerts
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_list_alerts")', () => {
    it('calls client.get with /api/v1/alerts and optional severity', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'a1', title: 'Critical vuln detected', severity: 'critical', source: 'scanner', status: 'active', created_at: '2026-03-20' },
        ],
        total: 1,
      });

      const result = await mod.handleToolCall('utem_list_alerts', { severity: 'critical' });

      expect(client.get).toHaveBeenCalledWith('/api/v1/alerts', { severity: 'critical' });
      expect(result.content[0].text).toContain('Alerts');
      expect(result.content[0].text).toContain('Critical vuln detected');
    });

    it('returns "No active alerts" when empty', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [],
        total: 0,
      });

      const result = await mod.handleToolCall('utem_list_alerts', {});

      expect(result.content[0].text).toBe('No active alerts.');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_configure_integration
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_configure_integration")', () => {
    it('calls client.post with parsed config JSON', async () => {
      (client.post as ReturnType<typeof vi.fn>).mockResolvedValue({
        type: 'jira',
        status: 'connected',
        message: 'Integration configured successfully',
      });

      const result = await mod.handleToolCall('utem_configure_integration', {
        type: 'jira',
        config: '{"url":"https://jira.example.com","token":"abc"}',
      });

      expect(client.post).toHaveBeenCalledWith('/api/v1/integrations/jira', {
        config: { url: 'https://jira.example.com', token: 'abc' },
      });
      expect(result.content[0].text).toContain('Integration configured');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_audit_trail
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_audit_trail")', () => {
    it('calls client.get with /api/v1/audit/trail and filters', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        items: [
          { id: 'at1', action: 'scan.start', user: 'admin@test.com', resource: 'scan-1', timestamp: '2026-03-20T10:00:00Z', details: 'Started scan' },
        ],
        total: 1,
      });

      const result = await mod.handleToolCall('utem_get_audit_trail', {
        action: 'scan.start',
        user: 'admin@test.com',
      });

      expect(client.get).toHaveBeenCalledWith('/api/v1/audit/trail', {
        action: 'scan.start',
        user: 'admin@test.com',
      });
      expect(result.content[0].text).toContain('Audit Trail');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — utem_get_billing_usage
  // -----------------------------------------------------------------------

  describe('handleToolCall("utem_get_billing_usage")', () => {
    it('calls client.get with /api/v1/billing/usage', async () => {
      (client.get as ReturnType<typeof vi.fn>).mockResolvedValue({
        period: 'March 2026',
        scans_used: 45,
        scans_limit: 100,
        assets_monitored: 250,
        assets_limit: 500,
        api_calls: 12000,
        storage_gb: 5.2,
      });

      const result = await mod.handleToolCall('utem_get_billing_usage', {});

      expect(client.get).toHaveBeenCalledWith('/api/v1/billing/usage');
      expect(result.isError).toBeFalsy();

      const text = result.content[0].text as string;
      expect(text).toContain('Billing Usage');
      expect(text).toContain('March 2026');
      expect(text).toContain('45');
      expect(text).toContain('100');
    });
  });

  // -----------------------------------------------------------------------
  // handleToolCall — unknown tool
  // -----------------------------------------------------------------------

  describe('handleToolCall() with unknown tool', () => {
    it('returns an error result for unrecognized tool name', async () => {
      const result = await mod.handleToolCall('utem_unknown_op', {});

      expect(result.isError).toBe(true);
      expect(result.content[0].text).toContain('Unknown tool');
    });
  });
});
