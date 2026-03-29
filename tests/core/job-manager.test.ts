import { describe, it, expect, beforeEach, vi } from 'vitest';
import { JobManager } from '../../src/core/job-manager.js';
import type { UtemApiClient } from '../../src/core/api-client.js';

function createMockApiClient(overrides: Partial<UtemApiClient> = {}): UtemApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    patch: vi.fn(),
    clearCache: vi.fn(),
    ...overrides,
  } as unknown as UtemApiClient;
}

describe('JobManager', () => {
  let jobManager: JobManager;
  let mockClient: UtemApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    jobManager = new JobManager(mockClient);
  });

  describe('startJob', () => {
    it('creates a job with running status', () => {
      const job = jobManager.startJob('job-1', 'vulnerability-scan');

      expect(job.id).toBe('job-1');
      expect(job.type).toBe('vulnerability-scan');
      expect(job.status).toBe('running');
      expect(job.progress).toBe(0);
      expect(job.createdAt).toBeInstanceOf(Date);
      expect(job.updatedAt).toBeInstanceOf(Date);
    });

    it('adds job to active jobs list', () => {
      jobManager.startJob('job-1', 'scan');

      expect(jobManager.activeCount).toBe(1);
      expect(jobManager.getJob('job-1')).toBeDefined();
    });
  });

  describe('pollJob', () => {
    it('updates job status from API response', async () => {
      jobManager.startJob('job-1', 'scan');

      vi.mocked(mockClient.get).mockResolvedValue({
        status: 'running',
        progress: 50,
        findings_count: 10,
      });

      const job = await jobManager.pollJob('job-1', '/api/v1/scans/job-1/status');

      expect(mockClient.get).toHaveBeenCalledWith('/api/v1/scans/job-1/status');
      expect(job.status).toBe('running');
      expect(job.progress).toBe(50);
    });

    it('removes completed jobs from active list', async () => {
      jobManager.startJob('job-1', 'scan');

      vi.mocked(mockClient.get).mockResolvedValue({
        status: 'completed',
        progress: 100,
        findings_count: 25,
      });

      const job = await jobManager.pollJob('job-1', '/api/v1/scans/job-1/status');

      expect(job.status).toBe('completed');
      expect(jobManager.activeCount).toBe(0);
      expect(jobManager.getJob('job-1')).toBeUndefined();
    });

    it('returns failed job when job ID not found', async () => {
      const job = await jobManager.pollJob('unknown-id', '/api/v1/scans/unknown-id/status');

      expect(job.status).toBe('failed');
      expect(job.error).toBe('Job not found');
    });

    it('handles API errors by marking job as failed', async () => {
      jobManager.startJob('job-1', 'scan');

      vi.mocked(mockClient.get).mockRejectedValue(new Error('Network error'));

      const job = await jobManager.pollJob('job-1', '/api/v1/scans/job-1/status');

      expect(job.status).toBe('failed');
      expect(job.error).toBe('Network error');
      expect(jobManager.activeCount).toBe(0);
    });
  });

  describe('cancelJob', () => {
    it('sets cancelled status and removes from active', () => {
      jobManager.startJob('job-1', 'scan');

      const result = jobManager.cancelJob('job-1');

      expect(result).toBe(true);
      expect(jobManager.activeCount).toBe(0);
      expect(jobManager.getJob('job-1')).toBeUndefined();
    });

    it('returns false for unknown job ID', () => {
      const result = jobManager.cancelJob('nonexistent');

      expect(result).toBe(false);
    });
  });

  describe('listActiveJobs', () => {
    it('returns all active jobs', () => {
      jobManager.startJob('job-1', 'scan');
      jobManager.startJob('job-2', 'discovery');
      jobManager.startJob('job-3', 'compliance');

      const active = jobManager.listActiveJobs();

      expect(active).toHaveLength(3);
      expect(active.map((j) => j.id)).toEqual(['job-1', 'job-2', 'job-3']);
    });

    it('does not include completed jobs', async () => {
      jobManager.startJob('job-1', 'scan');
      jobManager.startJob('job-2', 'scan');

      vi.mocked(mockClient.get).mockResolvedValue({
        status: 'completed',
        progress: 100,
      });

      await jobManager.pollJob('job-1', '/api/v1/scans/job-1/status');

      const active = jobManager.listActiveJobs();

      expect(active).toHaveLength(1);
      expect(active[0].id).toBe('job-2');
    });
  });
});
