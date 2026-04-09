/**
 * StrideModule — STRIDE threat modelling: models, analysis, threats, and data flow diagrams.
 */

import { z } from 'zod';
import type { CapabilityModule, ToolDef } from '../base.js';
import { textResult, formatTable } from '../base.js';
import type { UtemApiClient } from '../../core/api-client.js';
import type { JobManager } from '../../core/job-manager.js';
import type { CallToolResult } from '../../types/mcp.js';

export class StrideModule implements CapabilityModule {
  readonly name = 'stride';
  readonly description = 'STRIDE threat modelling — create models, run analysis, view threats, and data flow diagrams';

  private client!: UtemApiClient;
  private jobs!: JobManager;

  initialize(client: UtemApiClient, jobManager: JobManager): void {
    this.client = client;
    this.jobs = jobManager;
  }

  getTools(): ToolDef[] {
    return [
      {
        name: 'utem_stride_models',
        title: 'List Threat Models',
        description: 'List all STRIDE threat models with their status and threat counts.',
        inputSchema: z.object({}),
      },
      {
        name: 'utem_stride_create',
        title: 'Create Threat Model',
        description: 'Create a new STRIDE threat model for a system or application.',
        inputSchema: z.object({
          name: z.string().describe('Name of the threat model'),
          description: z.string().describe('Description of the system being modelled'),
          system_description: z.string().describe('Detailed technical description of the system architecture and components'),
        }),
      },
      {
        name: 'utem_stride_analyze',
        title: 'Run STRIDE Analysis',
        description: 'Run STRIDE analysis (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) on an existing threat model.',
        inputSchema: z.object({
          model_id: z.string().describe('ID of the threat model to analyze'),
        }),
      },
      {
        name: 'utem_stride_threats',
        title: 'Get Identified Threats',
        description: 'Get the list of identified threats for a specific threat model after analysis.',
        inputSchema: z.object({
          model_id: z.string().describe('ID of the threat model'),
        }),
      },
      {
        name: 'utem_stride_dfd',
        title: 'Get Data Flow Diagram',
        description: 'Get the data flow diagram (DFD) for a threat model including processes, data stores, data flows, and trust boundaries.',
        inputSchema: z.object({
          model_id: z.string().describe('ID of the threat model'),
        }),
      },
    ];
  }

  async handleToolCall(toolName: string, args: Record<string, unknown>): Promise<CallToolResult> {
    switch (toolName) {
      case 'utem_stride_models': {
        const result = await this.client.get<{
          items: Array<{
            id: string;
            name: string;
            description: string;
            status: string;
            threat_count: number;
            created_at: string;
          }>;
          total: number;
        }>('/api/v1/stride/threat-models');
        if (!result.items?.length) return textResult('No threat models found. Create one with utem_stride_create.');
        const table = formatTable(
          ['ID', 'Name', 'Status', 'Threats', 'Created'],
          result.items.map((m) => [m.id, m.name, m.status, m.threat_count ?? 0, m.created_at ?? '-']),
        );
        return textResult(`Threat Models (${result.total} total):\n\n${table}`);
      }

      case 'utem_stride_create': {
        const { name, description, system_description } = args as {
          name: string;
          description: string;
          system_description: string;
        };
        const result = await this.client.post<{
          id: string;
          name: string;
          status: string;
          created_at: string;
        }>('/api/v1/stride/threat-models', { name, description, system_description });
        return textResult(
          `Threat model created:\n- ID: ${result.id}\n- Name: ${result.name}\n- Status: ${result.status}\n- Created: ${result.created_at ?? 'now'}\n\nUse utem_stride_analyze with model_id "${result.id}" to run STRIDE analysis.`,
        );
      }

      case 'utem_stride_analyze': {
        const { model_id } = args as { model_id: string };
        const result = await this.client.post<{
          analysis_id: string;
          model_id: string;
          status: string;
          threats_identified: number;
        }>(`/api/v1/stride/threat-models/${model_id}/analyze`);
        if (result.analysis_id) {
          this.jobs.startJob(result.analysis_id, 'stride-analysis');
        }
        return textResult(
          `STRIDE analysis started:\n- Analysis ID: ${result.analysis_id}\n- Model: ${result.model_id}\n- Status: ${result.status}\n- Threats Identified: ${result.threats_identified ?? 'pending'}`,
        );
      }

      case 'utem_stride_threats': {
        const { model_id } = args as { model_id: string };
        const result = await this.client.get<{
          items: Array<{
            id: string;
            category: string;
            title: string;
            severity: string;
            component: string;
            mitigation: string;
          }>;
          total: number;
        }>(`/api/v1/stride/threat-models/${model_id}/threats`);
        if (!result.items?.length) return textResult('No threats identified yet. Run utem_stride_analyze first.');
        const table = formatTable(
          ['ID', 'Category', 'Title', 'Severity', 'Component', 'Mitigation'],
          result.items.map((t) => [t.id, t.category, t.title, t.severity, t.component ?? '-', t.mitigation?.substring(0, 60) ?? '-']),
        );
        return textResult(`Identified Threats (${result.total} total):\n\n${table}`);
      }

      case 'utem_stride_dfd': {
        const { model_id } = args as { model_id: string };
        const result = await this.client.get<{
          model_id: string;
          processes: Array<{ id: string; name: string; trust_level: string }>;
          data_stores: Array<{ id: string; name: string; type: string }>;
          data_flows: Array<{ id: string; source: string; target: string; data_type: string }>;
          trust_boundaries: Array<{ id: string; name: string; components: string[] }>;
        }>(`/api/v1/stride/threat-models/${model_id}/dfd`);

        let output = `Data Flow Diagram for model ${result.model_id}:\n`;

        if (result.processes?.length) {
          const processTable = formatTable(
            ['ID', 'Name', 'Trust Level'],
            result.processes.map((p) => [p.id, p.name, p.trust_level ?? '-']),
          );
          output += `\n**Processes (${result.processes.length}):**\n\n${processTable}\n`;
        }

        if (result.data_stores?.length) {
          const storeTable = formatTable(
            ['ID', 'Name', 'Type'],
            result.data_stores.map((s) => [s.id, s.name, s.type ?? '-']),
          );
          output += `\n**Data Stores (${result.data_stores.length}):**\n\n${storeTable}\n`;
        }

        if (result.data_flows?.length) {
          const flowTable = formatTable(
            ['ID', 'Source', 'Target', 'Data Type'],
            result.data_flows.map((f) => [f.id, f.source, f.target, f.data_type ?? '-']),
          );
          output += `\n**Data Flows (${result.data_flows.length}):**\n\n${flowTable}\n`;
        }

        if (result.trust_boundaries?.length) {
          const boundaryTable = formatTable(
            ['ID', 'Name', 'Components'],
            result.trust_boundaries.map((b) => [b.id, b.name, b.components?.join(', ') ?? '-']),
          );
          output += `\n**Trust Boundaries (${result.trust_boundaries.length}):**\n\n${boundaryTable}`;
        }

        if (!result.processes?.length && !result.data_stores?.length && !result.data_flows?.length) {
          return textResult('No DFD data available for this model. Run STRIDE analysis first.');
        }

        return textResult(output);
      }

      default:
        return textResult(`Unknown tool: ${toolName}`, true);
    }
  }
}
