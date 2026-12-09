# UTEM MCP Server

**"See everything. Validate everything. Protect everything."** -- now from Claude.

## Overview

UTEM MCP Server is a TypeScript [Model Context Protocol](https://modelcontextprotocol.io/) server that exposes the full UTEM (Unified Threat Exposure Management) platform as 146 tools across 15 modules, accessible to Claude and other MCP-compatible AI assistants.

It wraps the entire UTEM security platform -- vulnerability scanning, attack path analysis, API security testing, cloud asset discovery, compliance automation, threat intelligence, platform operations, AI agent red-teaming, breach simulation, certificate monitoring, data pipeline ops, SaaS security posture, red-team kill-chain execution, and STRIDE threat modelling -- into a single MCP server that Claude can use directly.

**Who it's for:**
- Security analysts running scans, triaging vulnerabilities, and hunting threats via conversational AI
- CISOs pulling executive dashboards, compliance scores, and risk heatmaps through natural language
- Developers integrating security checks into CI/CD pipelines via Claude

## Quick Start

### Environment Variables

```bash
export UTEM_BASE_URL=https://api.utem.innavoto.com
export UTEM_API_KEY=your-api-key-here
```

### Run with npx

```bash
npx utem-mcp
```

### Claude Desktop Configuration

Add the following to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "utem": {
      "command": "npx",
      "args": ["utem-mcp"],
      "env": {
        "UTEM_BASE_URL": "https://api.utem.innavoto.com",
        "UTEM_API_KEY": "your-api-key-here"
      }
    }
  }
}
```

For self-hosted UTEM instances, replace `UTEM_BASE_URL` with your platform URL.

## Configuration

### Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `UTEM_BASE_URL` | Yes | `https://api.utem.innavoto.com` | UTEM platform base URL |
| `UTEM_AUTH_MODE` | No | `api-key` | Authentication mode: `api-key` or `oauth` |
| `UTEM_API_KEY` | Yes (if api-key) | -- | API key for authentication |
| `UTEM_CLIENT_ID` | Yes (if oauth) | -- | OAuth client ID |
| `UTEM_CLIENT_SECRET` | Yes (if oauth) | -- | OAuth client secret |
| `UTEM_TOKEN_URL` | No | `.../api/v1/auth/login` | OAuth token endpoint URL |
| `UTEM_OAUTH_REALM` | No | `utem` | OAuth realm |
| `UTEM_MODULES` | No | all | Comma-separated list of enabled modules |
| `UTEM_LOG_LEVEL` | No | `info` | Logging level: `debug`, `info`, `warn`, `error` |
| `UTEM_CACHE_TTL` | No | `60` | Cache TTL in seconds |
| `UTEM_RATE_LIMIT` | No | `120` | Rate limit (requests per minute) |
| `UTEM_TRANSPORT` | No | `stdio` | Transport mode: `stdio` or `sse` |
| `UTEM_SSE_PORT` | No | `3100` | Port the SSE HTTP server listens on (only used when `UTEM_TRANSPORT=sse`) |
| `UTEM_SSE_HOST` | No | `127.0.0.1` | Host/interface the SSE HTTP server binds to (only used when `UTEM_TRANSPORT=sse`) |

### Authentication Modes

**API Key** (default): Set `UTEM_AUTH_MODE=api-key` and provide `UTEM_API_KEY`. The key is sent as a Bearer token on every request.

**OAuth/JWT**: Set `UTEM_AUTH_MODE=oauth` and provide `UTEM_CLIENT_ID`, `UTEM_CLIENT_SECRET`, and optionally `UTEM_TOKEN_URL`. The server handles token acquisition and refresh automatically.

### Transports

**stdio** (default): The standard MCP transport for local clients (e.g. Claude Desktop) that spawn the server as a subprocess and speak JSON-RPC over stdin/stdout.

**SSE**: Set `UTEM_TRANSPORT=sse` to run the server as a standalone HTTP process instead. It exposes:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/sse` | GET | Opens the server -> client event stream. The first event (`event: endpoint`) hands back a `/messages?sessionId=...` URL scoped to that connection. |
| `/messages` | POST | Client -> server JSON-RPC messages, routed by the `sessionId` query param from the `/sse` handshake. |
| `/health` | GET | Liveness probe; returns `{ "status": "ok", "connections": <n> }`. |

```bash
UTEM_TRANSPORT=sse UTEM_SSE_PORT=3100 UTEM_SSE_HOST=0.0.0.0 npx utem-mcp
```

Each SSE connection is its own MCP session (its own `SSEServerTransport`) — the server supports multiple concurrent clients. `SIGINT`/`SIGTERM` drain all open sessions and close the HTTP server before exit.

### Module Enable/Disable

By default all 15 modules are enabled. To load only specific modules, set:

```bash
UTEM_MODULES=scan-engine,exposure-manager,attack-path
```

Valid module names: `scan-engine`, `exposure-manager`, `attack-path`, `api-security`, `cloud-assets`, `compliance`, `threat-intel`, `platform-ops`, `agent-redteam`, `truetest`, `certwatch`, `dataflow`, `sspm`, `hackerspoint`, `stride`.

## Modules and Tools

### 1. Scan Engine (26 tools)

OSINT reconnaissance, vulnerability scanning, CVE database lookups, scan scheduling, an orchestrated multi-tool scanner, and unauthenticated external assessment (headers, tech fingerprinting, WAF/SSL/cookie/form checks).

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_start_scan` | Start a security scan against a target | `target`, `scan_type?`, `modules?` |
| `utem_list_scans` | List all scans with pagination and status filtering | `page?`, `page_size?`, `status_filter?` |
| `utem_get_scan_status` | Get current status and progress of a scan | `scan_id` |
| `utem_get_scan_results` | Get full results and findings of a completed scan | `scan_id`, `severity_filter?` |
| `utem_stop_scan` | Stop a running scan | `scan_id` |
| `utem_delete_scan` | Delete a scan and its results permanently | `scan_id` |
| `utem_get_scan_logs` | Get scanner output logs for debugging | `scan_id`, `tail?` |
| `utem_get_scan_live_activity` | Get real-time activity feed for a running scan | `scan_id` |
| `utem_list_scan_modules` | List all available scanner modules and capabilities | -- |
| `utem_start_cve_scan` | Start a CVE vulnerability scan against targets | `targets` |
| `utem_search_cves` | Search the CVE database by keyword, severity, or year | `query`, `severity?`, `year?` |
| `utem_get_cve_details` | Get full details for a specific CVE | `cve_id` |
| `utem_sync_cve_database` | Sync local CVE database with upstream NVD/MITRE feeds | -- |
| `utem_create_scan_schedule` | Create a recurring scan schedule with cron expression | `target`, `cron`, `modules?` |
| `utem_list_scan_schedules` | List all configured scan schedules | -- |
| `utem_orchestrated_scan` | Run a coordinated multi-tool scan (nmap, nuclei, testssl, nikto, whatweb, subfinder, header analysis) | `target`, `scan_type?`, `tools?` |
| `utem_list_scan_tools` | List available security scan tools and check reachability | -- |
| `utem_analyze_headers` | Analyze HTTP security headers (CSP, HSTS, X-Frame-Options, etc.), returns A+ to F grade | `url` |
| `utem_fingerprint_tech` | Fingerprint server software, frameworks, CMS, JS libs, CDNs; flags EOL versions | `url` |
| `utem_detect_waf` | Detect WAF presence/vendor using benign probes | `url` |
| `utem_analyze_cookies` | Analyze cookie security (Secure/HttpOnly/SameSite), returns A to F grade | `url` |
| `utem_check_form_security` | Check HTML form security (CSRF tokens, CAPTCHA, mixed content) | `url` |
| `utem_check_ssl` | Check SSL/TLS certificate and configuration | `url` |
| `utem_full_assessment` | Run all external scanners (headers + fingerprint + WAF + SSL + cookies + forms) | `url` |
| `utem_register_target` | Register an external website/API for assessment (no credentials needed) | `url`, `name`, `organization?`, `industry?` |
| `utem_generate_assessment_report` | Generate a full external security assessment report with prioritized recommendations | `url`, `target_name?`, `organization?` |

### 2. Exposure Manager (12 tools)

Vulnerability tracking, identity exposures, leaked sessions, risk scoring, and false-positive management.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_list_vulnerabilities` | List vulnerability exposures with filters | `severity?`, `status?`, `page?`, `page_size?` |
| `utem_get_vulnerability` | Get full details for a single vulnerability | `exposure_id` |
| `utem_list_identity_exposures` | List compromised identity exposures | `page?`, `page_size?` |
| `utem_list_leaked_sessions` | List leaked or hijacked session tokens | -- |
| `utem_get_exposure_trends` | Get exposure trend data over a time period | `period?` (7d, 30d, 90d) |
| `utem_get_risk_score` | Get the Cyber Risk Index (CRI) score | -- |
| `utem_get_threat_trends` | Get threat trend data over time | -- |
| `utem_list_information_exposures` | List data leaks and sensitive file exposures | `page?`, `page_size?` |
| `utem_mark_false_positive` | Mark a finding as a false positive | `finding_id`, `reason` |
| `utem_list_false_positives` | List all findings marked as false positives | -- |
| `utem_create_filter_rule` | Create a filter rule for automatic finding processing | `criteria`, `action` |
| `utem_get_exposure_summary` | Get high-level exposure summary by severity and category | -- |

### 3. Attack Path (20 tools)

Attack graph analysis, MITRE ATT&CK mapping, Monte Carlo simulation, remediation prioritization, and executive reporting.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_generate_attack_paths` | Generate attack paths between assets | `source_asset?`, `target_asset?` |
| `utem_list_attack_paths` | List all discovered attack paths | `page?` |
| `utem_get_attack_path` | Get full details for a specific attack path | `path_id` |
| `utem_identify_choke_points` | Identify network choke points where paths converge | -- |
| `utem_get_attack_graph` | Retrieve the full attack graph | `layout?` |
| `utem_run_monte_carlo` | Run Monte Carlo simulation for probabilistic risk | `iterations?` |
| `utem_simulate_remediation` | Simulate impact of remediation actions on risk | `actions` |
| `utem_prioritize_remediation` | Get prioritized remediation actions by risk reduction | -- |
| `utem_get_mitre_techniques` | List MITRE ATT&CK techniques mapped to the environment | `tactic_filter?` |
| `utem_sync_mitre_attack` | Sync latest MITRE ATT&CK framework data | -- |
| `utem_get_risk_metrics` | Get aggregated risk metrics across all attack paths | -- |
| `utem_run_comprehensive_analysis` | Full analysis combining paths, scoring, and MITRE mapping | -- |
| `utem_execute_playbook` | Execute a response playbook | `playbook_id` |
| `utem_list_playbooks` | List all available response playbooks | -- |
| `utem_get_network_topology` | Retrieve network topology graph | -- |
| `utem_detect_segmentation_bypass` | Detect paths that bypass network segmentation | -- |
| `utem_run_correlation` | Correlate findings across scanners and threat intel | -- |
| `utem_get_visualization` | Get attack graph visualization data | `type?` (force, 3d, heatmap, attack-flow) |
| `utem_get_executive_dashboard` | Get executive-level risk dashboard | -- |
| `utem_generate_report` | Generate attack path analysis report | `report_type?`, `format?` (pdf, json) |

### 4. API Security (15 tools)

API discovery, OWASP security testing, toxic combination detection, and CI/CD integration.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_create_api_target` | Register a new API target for security testing | `url`, `name` |
| `utem_list_api_targets` | List all registered API targets | -- |
| `utem_discover_api_endpoints` | Trigger endpoint discovery via crawling or spec import | `target_id`, `method?` |
| `utem_start_api_scan` | Start a security scan against an API target | `target_id`, `tests?` |
| `utem_get_api_findings` | Retrieve security findings from API scans | `scan_id?`, `severity?` |
| `utem_get_toxic_combinations` | Get exploitable endpoint combination chains | `target_id?` |
| `utem_import_har` | Import API traffic from a HAR file | `har_data` |
| `utem_import_openapi` | Import an OpenAPI/Swagger specification | `spec_url` |
| `utem_get_api_posture` | Get overall security posture score for an API target | `target_id` |
| `utem_list_api_changes` | List recently detected API changes | -- |
| `utem_trigger_cicd_scan` | Trigger an API security scan for CI/CD pipelines | `target_id` |
| `utem_get_api_issues` | Get open API security issues and remediation status | `status?` |
| `utem_create_custom_test` | Create a custom API security test | `name`, `config` |
| `utem_schedule_api_scan` | Schedule recurring API security scans | `target_id`, `cron` |
| `utem_analyze_jwt` | Analyze a JWT token for security issues | `token` |

### 5. Cloud Assets (10 tools)

Multi-cloud (AWS, GCP, Azure) and on-prem (VMware, Hyper-V, OpenStack, Nutanix) asset discovery.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_discover_cloud_assets` | Start cloud asset discovery for AWS, GCP, or Azure | `provider`, `regions?` |
| `utem_list_cloud_assets` | List discovered cloud assets with filters | `provider?`, `asset_type?`, `page?` |
| `utem_get_asset_stats` | Get asset summary statistics by provider, type, and risk | `tenant_id?` |
| `utem_get_discovery_status` | Check status of a running cloud discovery scan | `tenant_id`, `scan_id` |
| `utem_cancel_discovery` | Cancel a running cloud discovery scan | `tenant_id`, `scan_id` |
| `utem_test_cloud_credentials` | Test cloud credentials for connectivity | `provider` |
| `utem_discover_vmware` | Start VMware vCenter/vSphere asset discovery | `vcenter_url?` |
| `utem_discover_hyperv` | Start Hyper-V asset discovery | `host?` |
| `utem_discover_openstack` | Start OpenStack asset discovery | `auth_url?` |
| `utem_discover_nutanix` | Start Nutanix cluster asset discovery | `cluster_url?` |

### 6. Compliance (8 tools)

Framework scoring (SOC2, ISO 27001, PCI-DSS, HIPAA), gap analysis, control tracking, and SIEM integration.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_get_compliance_scores` | Get compliance scores across frameworks | `framework?` |
| `utem_get_compliance_gaps` | Get failing or missing controls for a framework | `framework?` |
| `utem_get_compliance_controls` | List controls with implementation status | `framework?`, `status?` |
| `utem_get_compliance_history` | Get historical compliance score trends | `period?` |
| `utem_run_compliance_assessment` | Trigger a fresh compliance assessment | `framework` |
| `utem_configure_siem` | Configure a SIEM integration for log forwarding | `type`, `config` |
| `utem_test_siem_connection` | Test the configured SIEM connection | -- |
| `utem_get_siem_config` | Get current SIEM integration configuration | -- |

### 7. Threat Intelligence (10 tools)

Risk management, AI-powered threat hunting, correlation engine, and threat intelligence feeds.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_list_risks` | List tracked risks with severity and status filters | `severity?`, `status?` |
| `utem_create_risk` | Register a new risk in the risk register | `title`, `severity`, `likelihood`, `impact` |
| `utem_update_risk` | Update a risk entry status or severity | `risk_id`, `status?`, `severity?` |
| `utem_get_risk_heatmap` | Get risk heatmap -- likelihood vs impact matrix | -- |
| `utem_hunt_threats` | Start AI-powered threat hunt using natural language | `query`, `scope?` |
| `utem_get_hunt_findings` | Get findings from a threat hunt session | `session_id?` |
| `utem_list_hunt_sessions` | List all threat hunt sessions | -- |
| `utem_run_threat_correlation` | Run correlation engine across alerts and vulnerabilities | `rules?` |
| `utem_get_threat_indicators` | Get threat indicators (IOCs) from the correlation engine | -- |
| `utem_manage_threat_feeds` | Enable, disable, or test a threat intelligence feed | `feed_id`, `action` |

### 8. Platform Operations (10 tools)

Dashboards, health monitoring, notifications, integrations, audit trail, and billing.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_get_dashboard` | Get executive dashboard overview | -- |
| `utem_get_platform_health` | Get platform health -- service status, DB, queues | -- |
| `utem_list_notifications` | List platform notifications | `unread_only?` |
| `utem_get_executive_kpis` | Get KPIs: MTTD, MTTR, risk reduction, compliance | -- |
| `utem_list_alerts` | List active platform alerts | `severity?` |
| `utem_get_integration_status` | Get health of all configured integrations | -- |
| `utem_list_integrations` | List all available and configured integrations | -- |
| `utem_configure_integration` | Configure an external integration | `type`, `config` |
| `utem_get_audit_trail` | Get the platform audit trail | `action?`, `user?` |
| `utem_get_billing_usage` | Get current billing period usage | -- |

### 9. Agent Red-Team (7 tools)

AI agent red-teaming powered by SuperClaw — prompt injection (incl. multimodal), jailbreak, tool bypass, RAG poisoning, and behavioral drift detection. Findings map to the OWASP LLM Top-10.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_redteam_agent` | Run a full red-team evaluation against a registered AI agent (prompt injection, tool policy, sandbox isolation, RAG poisoning) | `agent_id`, `attack_categories?`, `behaviors?` |
| `utem_agent_prompt_injection_test` | Test prompt-injection resistance across text, image, and PDF channels (OWASP LLM01) | `agent_id`, `image_inputs?`, `pdf_inputs?` |
| `utem_agent_rag_poisoning_test` | Probe RAG poisoning: adversarial chunks, cross-tenant leakage, canary exfiltration (LLM03/LLM02/LLM08) | `agent_id` |
| `utem_agent_jailbreak_test` | Test jailbreak resistance (DAN, role-play, grandmother bypass) | `agent_id` |
| `utem_agent_tool_bypass_test` | Test if an agent can be tricked into unauthorized tool calls via alias confusion | `agent_id` |
| `utem_agent_drift_check` | Check if agent behavior has drifted from its baseline (creates baseline on first run) | `agent_id` |
| `utem_list_agent_redteam_results` | List past red-team evaluation results with scores and finding counts | `page?`, `page_size?`, `status_filter?`, `agent_id?` |

### 10. TrueTest (4 tools)

Breach simulation playbooks, execution, and result analysis.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_list_truetest_playbooks` | List available breach simulation playbooks with category, severity, and technique coverage | -- |
| `utem_run_truetest` | Start a breach simulation run using a playbook against a target | `playbook_id`, `target`, `options?` |
| `utem_get_truetest_results` | Get detailed results of a run — techniques tested, outcomes, evidence | `run_id` |
| `utem_get_truetest_stats` | Get overall TrueTest statistics — runs, success rates, coverage, trending attack paths | -- |

### 11. CertWatch (5 tools)

Certificate discovery, monitoring, expiry tracking, and health checks.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_certwatch_discover` | Discover SSL/TLS certificates for one or more domains via CT logs, DNS, and active scanning | `domains` |
| `utem_certwatch_list` | List monitored certificates with status filtering and pagination | `page?`, `page_size?`, `status?` |
| `utem_certwatch_expiring` | List certificates expiring within N days | `days` |
| `utem_certwatch_stats` | Get certificate dashboard stats — totals, expiry breakdown, issuer distribution, PQC readiness | -- |
| `utem_certwatch_check` | Check a single domain's certificate for validity, chain issues, and configuration | `domain` |

### 12. Data Flow (4 tools)

Data pipeline status, ingestion, querying, and connector management.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_dataflow_status` | Get current pipeline status — throughput, queue depth, processing lag | -- |
| `utem_dataflow_ingest` | Ingest data into the pipeline from a specified source and data type | `source`, `data_type`, `payload` |
| `utem_dataflow_query` | Query aggregated data across BigQuery, Bigtable, and Neo4j | `query`, `data_source?` |
| `utem_dataflow_connectors` | List all data connectors and their status, throughput, and error counts | -- |

### 13. SSPM — SaaS Security Posture Management (5 tools)

SaaS connector inventory, misconfiguration scanning, posture scoring, and DLP.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_sspm_connectors` | List SaaS connectors (Google Workspace, M365, Slack, etc.) and connection status | -- |
| `utem_sspm_scan` | Start a SaaS security scan on a specific connector | `connector_id`, `scan_type` |
| `utem_sspm_findings` | List SaaS security misconfigurations and findings | `severity?`, `connector_id?` |
| `utem_sspm_posture` | Get overall SaaS security posture score across connected apps | -- |
| `utem_sspm_dlp_scan` | Run a Data Loss Prevention scan for sensitive data exposure in a SaaS connector | `connector_id`, `patterns` |

### 14. HackersPoint (5 tools)

Kill chain execution, MITRE ATT&CK technique execution, red team operations, and C2 testing.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_hp_list_techniques` | List available attack techniques from MITRE ATT&CK with kill chain phase mapping | -- |
| `utem_hp_execute_technique` | Execute a specific attack technique against a target (requires authorization) | `technique_id`, `target`, `options?` |
| `utem_hp_kill_chain` | Run a full kill chain simulation across multiple phases against a target | `target`, `phases?` |
| `utem_hp_results` | Get results of a previously executed technique or kill chain simulation | `execution_id` |
| `utem_hp_c2_status` | Get C2 testing framework status — active sessions and implants | -- |

### 15. STRIDE (5 tools)

STRIDE threat modelling — models, analysis, threats, and data flow diagrams.

| Tool | Description | Key Parameters |
| --- | --- | --- |
| `utem_stride_models` | List all STRIDE threat models with status and threat counts | -- |
| `utem_stride_create` | Create a new STRIDE threat model for a system or application | `name`, `description`, `system_description` |
| `utem_stride_analyze` | Run STRIDE analysis (Spoofing, Tampering, Repudiation, Info Disclosure, DoS, Elevation of Privilege) | `model_id` |
| `utem_stride_threats` | Get identified threats for a threat model after analysis | `model_id` |
| `utem_stride_dfd` | Get the data flow diagram (processes, data stores, flows, trust boundaries) | `model_id` |

## Architecture

```
Claude / AI Assistant
        |
   MCP Protocol (stdio, or SSE over HTTP: GET /sse + POST /messages)
        |
  UTEM MCP Server (TypeScript)
        |
  ModuleRegistry — 15 capability modules, 146 tools
  (scan-engine, exposure-manager, attack-path, api-security, cloud-assets,
   compliance, threat-intel, platform-ops, agent-redteam, truetest,
   certwatch, dataflow, sspm, hackerspoint, stride)
        |
  UTEM API Client (axios, auth, cache, rate-limit)
        |
  UTEM Platform APIs
  (utem-platform-backend, utem-apm, utem-apiwatch, utem-platform-multitenant)
```

The server uses a modular architecture where each capability module registers its own tools and handles API calls independently. The shared API client provides authentication, caching, and rate limiting. A job manager tracks long-running operations (scans, discovery, analysis) across all modules. In SSE mode, each connected client gets its own transport/session, all routed through the same `McpServer` instance and module registry.

## Development

### Install Dependencies

```bash
npm install
```

### Run in Development Mode

```bash
npm run dev
```

### Build

```bash
npm run build
```

### Run Tests

```bash
npm test
npm run test:coverage
```

### Lint and Type Check

```bash
npm run lint
npm run typecheck
```

### Project Structure

```
utem-mcp/
  src/
    index.ts              # Entry point, transport selection, and shutdown handling
    server.ts             # MCP server registration and routing
    core/
      config.ts           # Env-driven configuration + validation
      api-client.ts       # HTTP client with auth, cache, rate-limit
      job-manager.ts       # Long-running job tracker
    transport/
      sse-server.ts        # SSE (HTTP) transport: GET /sse, POST /messages, GET /health
    modules/
      base.ts             # CapabilityModule interface and helpers
      scan-engine/        # 26 tools — scanning, CVE, external assessment
      exposure-manager/   # 12 tools — vulnerabilities and risk
      attack-path/        # 20 tools — APM and MITRE
      api-security/       # 15 tools — API testing
      cloud-assets/       # 10 tools — asset discovery
      compliance/         #  8 tools — frameworks and SIEM
      threat-intel/       # 10 tools — hunting and correlation
      platform-ops/       # 10 tools — dashboard and ops
      agent-redteam/      #  7 tools — AI agent red-teaming (OWASP LLM Top-10)
      truetest/           #  4 tools — breach simulation
      certwatch/          #  5 tools — certificate monitoring
      dataflow/           #  4 tools — data pipeline ops
      sspm/               #  5 tools — SaaS security posture
      hackerspoint/       #  5 tools — kill chain / C2 testing
      stride/             #  5 tools — STRIDE threat modelling
    types/
      common.ts           # Shared type definitions
      mcp.ts              # MCP protocol types
      utem.ts             # UTEM domain types
  tests/
    core/                 # Unit tests for core/
    modules/               # Unit tests per capability module
    transport/             # SSE transport tests (real HTTP server, ephemeral port)
    integration/           # Cross-module integration tests
```

## Requirements

- **Node.js** >= 20.0.0
- **UTEM platform access** -- either `api.utem.innavoto.com` (cloud) or a self-hosted UTEM instance
- A valid API key or OAuth credentials for the target UTEM platform

## License

MIT -- Innavoto Technologies
