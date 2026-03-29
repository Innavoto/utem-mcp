/**
 * JobManager — tracks long-running operations with polling and SSE streaming.
 */

import type { Job, JobStatus } from '../types/common.js';
import type { UtemApiClient } from './api-client.js';
import { logger } from './logger.js';

export interface JobEvent {
  type: string;
  data: Record<string, unknown>;
  progress?: number;
}

export class JobManager {
  private activeJobs = new Map<string, Job>();

  constructor(private apiClient: UtemApiClient) {}

  startJob(id: string, type: string): Job {
    const job: Job = {
      id,
      type,
      status: 'running' as JobStatus,
      progress: 0,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    this.activeJobs.set(id, job);
    logger.info('Job started', { jobId: id, type });
    return job;
  }

  async pollJob(jobId: string, statusPath: string): Promise<Job> {
    const job = this.activeJobs.get(jobId);
    if (!job) {
      return {
        id: jobId,
        type: 'unknown',
        status: 'failed' as JobStatus,
        progress: 0,
        createdAt: new Date(),
        updatedAt: new Date(),
        error: 'Job not found',
      };
    }

    try {
      const status = await this.apiClient.get<{
        status: string;
        progress?: number;
        findings_count?: number;
      }>(statusPath);

      job.status = status.status as JobStatus;
      job.progress = status.progress ?? job.progress;
      job.updatedAt = new Date();
      job.result = status;

      if (status.status === 'completed' || status.status === 'failed') {
        this.activeJobs.delete(jobId);
        logger.info('Job finished', { jobId, status: status.status });
      }

      return job;
    } catch (error) {
      job.status = 'failed' as JobStatus;
      job.error = error instanceof Error ? error.message : String(error);
      job.updatedAt = new Date();
      this.activeJobs.delete(jobId);
      return job;
    }
  }

  cancelJob(jobId: string): boolean {
    const job = this.activeJobs.get(jobId);
    if (!job) return false;
    job.status = 'cancelled' as JobStatus;
    job.updatedAt = new Date();
    this.activeJobs.delete(jobId);
    logger.info('Job cancelled', { jobId });
    return true;
  }

  getJob(jobId: string): Job | undefined {
    return this.activeJobs.get(jobId);
  }

  listActiveJobs(): Job[] {
    return Array.from(this.activeJobs.values());
  }

  get activeCount(): number {
    return this.activeJobs.size;
  }
}
