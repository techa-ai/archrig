// Main exports for archrig package

export { loadConfig, validateConfig } from './policy/loader.js';
export { mergeLayers, validateMergedConfig } from './policy/merger.js';
export { checkPolicy, checkDiff } from './policy/checker.js';
export { compileConfig } from './compiler/index.js';
export { AuditLedger } from './ledger/index.js';
export { startMCPServer } from './mcp/server.js';

export type {
  ArchRigConfig,
  Layer,
  PIIRule,
  ApprovalAction,
  Gate,
  GateCheck,
  CheckResult,
  LedgerEntry,
  MergedConfig
} from './types.js';
