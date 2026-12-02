export type AdvancedModule = 'disk' | 'memory' | 'yara'
export type DiskFormat = 'auto' | 'raw' | 'ewf'
export type DiskEntries = 'all' | 'allocated' | 'deleted'
export type MemoryPlugin = 'info' | 'pslist' | 'pstree' | 'netscan' | 'netstat' | 'modules' | 'dlllist' | 'cmdline' | 'cmdscan' | 'process_review'

export type AdvancedRequest =
  | { evidence_ids: string[]; limit: number; format: DiskFormat; recursive: boolean; entries: DiskEntries; offset_bytes?: number }
  | { evidence_ids: string[]; limit: number; plugin: MemoryPlugin }
  | { evidence_ids: string[]; limit: number; rule_ids: string[] }

export type AdvancedCapabilities = Record<AdvancedModule | 'ewf' | 'memory_symbols', boolean>
