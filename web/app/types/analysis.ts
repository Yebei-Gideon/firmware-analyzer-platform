// web/app/types/analysis.ts
export type RunStatus = 'QUEUED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED'
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
export type FindingCategory
  = | 'SECRET'
    | 'VULNERABILITY'
    | 'BINARY_HARDENING'
    | 'YARA'
    | 'CONFIGURATION'
    | 'CRYPTO'
    | 'EMULATION'
    | 'GENERAL'

export interface ProgressEvent {
  timestamp: string
  step: string
  status: string
  progress_pct: number
  message: string
}

export interface RunRecord {
  run_id: string
  filename?: string
  status: RunStatus
  progress_pct: number
  created_at?: string
  updated_at?: string
  error?: string | null
  events: ProgressEvent[]
}

export interface InputMetadata {
  filename: string
  size_bytes: number
  sha256: string
  md5: string
  mime_type: string
  file_description: string
  shannon_entropy: number
  likely_encrypted: boolean
}

export interface Finding {
  id: string
  title: string
  category: FindingCategory
  severity: Severity
  description: string
  file_path?: string | null
  line_number?: number | null
  evidence?: string | null
  remediation?: string | null
  metadata?: Record<string, unknown>
}

export interface VulnerabilityMatch {
  cve_id: string
  source: string
  severity: Severity
  cvss_score?: number | null
  summary: string
  fixed_version?: string | null
  references: string[]
}

export interface ComponentItem {
  name: string
  version: string
  ecosystem: string
  purl?: string | null
  cpe?: string | null
  source_file?: string | null
  confidence: number
  vulnerabilities: VulnerabilityMatch[]
}

export interface ElfMitigations {
  nx: boolean
  pie: boolean
  relro: 'full' | 'partial' | 'none'
  canary: boolean
  fortify: boolean
  stripped: boolean
}

export interface ElfBinaryInfo {
  relative_path: string
  architecture: string
  bits: number
  endianness: string
  elf_type: string
  entry_point: string
  interpreter?: string | null
  needed_libraries: string[]
  mitigations: ElfMitigations
}

export interface ExtractedFileRecord {
  relative_path: string
  size_bytes: number
  sha256: string
  mime_type: string
  is_elf: boolean
  is_symlink: boolean
}

export interface AnalysisResult {
  run_id: string
  status: RunStatus
  completed_at?: string | null
  duration_seconds?: number | null
  input?: InputMetadata | null
  extraction_summary: {
    max_depth_configured?: number
    depth_reached?: number
    extractors_used?: string[]
    staged_monolithic_image?: boolean
    total_extracted_files?: number
    total_extracted_bytes?: number
    quota_halted?: boolean
  }
  findings: Finding[]
  components: ComponentItem[]
  elf_binaries: ElfBinaryInfo[]
  extracted_files: ExtractedFileRecord[]
  emulation: Record<string, unknown>
  step_errors: Record<string, string>
}

export interface CreateAnalysisResponse {
  run_id: string
  status_url: string
  result_url: string
}
