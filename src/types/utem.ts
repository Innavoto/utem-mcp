/**
 * UTEM API response types — maps to the actual backend API responses.
 */

// === Scan Engine ===
export interface Scan {
  id: string;
  target: string;
  status: string;
  scan_type?: string;
  modules?: string[];
  progress?: number;
  findings_count?: number;
  created_at: string;
  updated_at?: string;
}

export interface ScanResult {
  scan_id: string;
  findings: ScanFinding[];
  summary: Record<string, number>;
}

export interface ScanFinding {
  id: string;
  type: string;
  module: string;
  data: Record<string, unknown>;
  severity?: string;
}

export interface ScanModule {
  name: string;
  description: string;
  category: string;
}

export interface ScanSchedule {
  id: string;
  target: string;
  cron: string;
  modules: string[];
  enabled: boolean;
}

// === CVE ===
export interface CVE {
  cve_id: string;
  description: string;
  severity: string;
  cvss_score: number;
  published_date: string;
  affected_products?: string[];
}

// === Exposures ===
export interface VulnerabilityExposure {
  id: string;
  cve_id?: string;
  title: string;
  severity: string;
  cvss_score?: number;
  status: string;
  asset?: string;
  discovered_at: string;
}

export interface IdentityExposure {
  id: string;
  email?: string;
  username?: string;
  source: string;
  exposure_type: string;
  discovered_at: string;
}

export interface RiskScore {
  score: number;
  trend: string;
  factors: Record<string, number>;
}

// === Attack Path ===
export interface AttackPath {
  id: string;
  source: string;
  target: string;
  hops: string[];
  risk_score: number;
  techniques: string[];
}

export interface ChokePoint {
  id: string;
  asset: string;
  centrality_score: number;
  paths_through: number;
}

export interface MitreTechnique {
  technique_id: string;
  name: string;
  tactic: string;
  description: string;
  score?: number;
}

// === API Security ===
export interface ApiTarget {
  id: string;
  url: string;
  name: string;
  endpoints_count?: number;
  posture_score?: number;
}

export interface ApiFinding {
  id: string;
  scan_id: string;
  title: string;
  severity: string;
  category: string;
  endpoint: string;
  method: string;
  description: string;
}

export interface ToxicCombination {
  id: string;
  endpoints: string[];
  risk_level: string;
  description: string;
}

// === Cloud Assets ===
export interface CloudAsset {
  id: string;
  provider: string;
  resource_type: string;
  name: string;
  region?: string;
  tags?: Record<string, string>;
  security_findings?: number;
}

export interface AssetStats {
  total: number;
  by_provider: Record<string, number>;
  by_type: Record<string, number>;
  with_findings: number;
}

// === Compliance ===
export interface ComplianceScore {
  framework: string;
  score: number;
  max_score: number;
  percentage: number;
  last_assessed: string;
}

export interface ComplianceGap {
  id: string;
  framework: string;
  control: string;
  description: string;
  severity: string;
  remediation: string;
}

// === Threat Intel ===
export interface Risk {
  id: string;
  title: string;
  severity: string;
  likelihood: string;
  impact: string;
  status: string;
  owner?: string;
}

export interface HuntSession {
  id: string;
  query: string;
  status: string;
  findings_count: number;
  created_at: string;
}

// === Platform Ops ===
export interface DashboardOverview {
  risk_score: number;
  total_assets: number;
  total_vulnerabilities: number;
  critical_findings: number;
  compliance_score: number;
  modules: Record<string, unknown>[];
}

export interface HealthStatus {
  status: string;
  components: Record<string, { status: string; latency_ms?: number }>;
  uptime: string;
}

export interface Notification {
  id: string;
  title: string;
  message: string;
  severity: string;
  read: boolean;
  created_at: string;
}
