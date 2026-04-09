/**
 * DataFlowModule — data pipeline status, ingestion, querying, and connector management.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class DataFlowModule implements CapabilityModule {
  readonly name = 'dataflow';
  readonly description = 'Data pipeline status, ingestion, querying, and connector management';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_dataflow_status',
        title: 'Get Pipeline Status',
        description: 'Get the current status of the data pipeline including throughput, queue depth, and processing lag.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_dataflow_ingest',
        title: 'Ingest Data',
        description: 'Ingest data into the pipeline from a specified source and data type.',
        inputSchema: z.object({
          source: z.string().describe('Data source identifier (e.g. scanner, external-feed, manual)'),
          data_type: z.string().describe('Type of data being ingested (e.g. vulnerability, asset, threat-intel, certificate)'),
          payload: z.record(z.unknown()).describe('Data payload to ingest'),
        }),
      },
      {
        name: 'utem_dataflow_query',
        title: 'Query Aggregated Data',
        description: 'Query aggregated data from the pipeline across different data sources (BigQuery, Bigtable, Neo4j).',
        inputSchema: z.object({
          query: z.string().describe('Query string or filter expression'),
          data_source: z.string().optional().describe('Target data source (bigquery, bigtable, neo4j, all)'),
        }),
      },
      {
        name: 'utem_dataflow_connectors',
        title: 'List Data Connectors',
        description: 'List all data connectors and their current status, throughput, and error counts.',
        inputSchema: z.object({}),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_dataflow_status': {
        const result = await this.client.get<{
          status: string;
          uptime_seconds: number;
          throughput_per_sec: number;
          queue_depth: number;
          processing_lag_ms: number;
          total_ingested: number;
          total_errors: number;
          connectors_active: number;
          connectors_total: number;
          last_ingest: string;
        }>('/api/v1/dashboard/overview');
        // Map dashboard overview fields to pipeline status view
        const r = result as Record<string, unknown>;
        return textResult(
          `Data Pipeline Status:\n` +
          `- Risk Score: ${r.risk_score ?? 'N/A'}\n` +
          `- Total Assets: ${r.total_assets ?? 'N/A'}\n` +
          `- Total Findings: ${r.open_findings ?? 'N/A'}\n` +
          `- Recent Scans: ${r.recent_scans ?? 'N/A'}\n` +
          `- Compliance Score: ${r.compliance_score ?? 'N/A'}%\n` +
          `- Active Threats: ${r.active_threats ?? 'N/A'}`,
        );
      }

      case 'utem_dataflow_ingest': {
        const { source, data_type, payload } = args as {
          source: string;
          data_type: string;
          payload: Record<string, unknown>;
        };
        const result = await this.client.post<{
          ingest_id: string;
          status: string;
          source: string;
          data_type: string;
          records_accepted: number;
          records_rejected: number;
        }>('/api/v1/data-ingestion/webhook', { source, data_type, payload });
        return textResult(
          `Data ingested:\n- Ingest ID: ${result.ingest_id}\n- Source: ${result.source}\n- Data Type: ${result.data_type}\n- Status: ${result.status}\n- Records Accepted: ${result.records_accepted}\n- Records Rejected: ${result.records_rejected}`,
        );
      }

      case 'utem_dataflow_query': {
        const { query, data_source } = args as { query: string; data_source?: string };
        const result = await this.client.post<{
          query_id: string;
          data_source: string;
          rows_returned: number;
          execution_time_ms: number;
          results: Array<Record<string, unknown>>;
        }>('/api/v1/analysis/query', { query, data_source: data_source ?? 'all' });
        let text = `Query Results:\n- Query ID: ${result.query_id}\n- Data Source: ${result.data_source}\n- Rows: ${result.rows_returned}\n- Execution Time: ${result.execution_time_ms}ms`;
        if (result.results?.length) {
          const keys = Object.keys(result.results[0]);
          const table = formatTable(
            keys,
            result.results.map((row) => keys.map((k) => {
              const val = row[k];
              return typeof val === 'object' ? JSON.stringify(val) : String(val ?? '-');
            })),
          );
          text += `\n\n${table}`;
        }
        return textResult(text);
      }

      case 'utem_dataflow_connectors': {
        const result = await this.client.get<{
          items: Array<{
            id: string;
            name: string;
            type: string;
            status: string;
            throughput_per_sec: number;
            errors_24h: number;
            last_activity: string;
          }>;
          total: number;
        }>('/api/v1/dashboard/modules');
        if (!result.items?.length) return textResult('No data connectors configured.');
        const table = formatTable(
          ['ID', 'Name', 'Type', 'Status', 'Throughput/s', 'Errors (24h)', 'Last Activity'],
          result.items.map((c) => [c.id, c.name, c.type, c.status, c.throughput_per_sec, c.errors_24h, c.last_activity]),
        );
        return textResult(`Data Connectors (${result.total} total):\n\n${table}`);
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
