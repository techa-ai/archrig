// OCSF 1.3.0 mapping for ArchRig audit ledger events.
// Schema confirmed from schema.ocsf.io/1.3.0/classes.

import { LedgerEntry } from '../types.js';
import { EVENTS } from '../runtime/contracts.js';

export interface OcsfEvent {
  class_uid: number;
  category_uid: number;
  activity_id: number;
  severity_id: number;
  status_id: number;
  type_uid: number;
  time: number;
  metadata: OcsfMetadata;
  actor?: OcsfActor;
  api?: OcsfApi;
  user?: OcsfUser;
  message: string;
  unmapped: Record<string, unknown>;
}

interface OcsfMetadata {
  product: { name: string; vendor_name: string; version: string };
  version: string;
  logged_time?: number;
  original_time?: string;
}

interface OcsfActor {
  user?: OcsfUser;
  process?: { name?: string };
}

interface OcsfUser {
  name?: string;
  uid?: string;
  type?: string;
}

interface OcsfApi {
  operation?: string;
  request?: { uid?: string };
  response?: { code?: number; message?: string };
}

/** Map ArchRig ledger entry to OCSF 1.3.0 event. */
export function toOcsf(entry: LedgerEntry, version: string): OcsfEvent {
  const baseTime = new Date(entry.timestamp).getTime();
  const baseMetadata: OcsfMetadata = {
    product: { name: 'ArchRig', vendor_name: 'Techa', version },
    version: '1.3.0',
    logged_time: baseTime,
    original_time: entry.timestamp,
  };

  // Map event types to OCSF classes
  switch (entry.event) {
    case EVENTS.toolDecision:
    case EVENTS.hookDecision:
    case EVENTS.gatewayRequest:
    case EVENTS.textDecision:
      return mapApiActivity(entry, baseTime, baseMetadata);

    case EVENTS.approvalRequested:
    case EVENTS.approvalGranted:
    case EVENTS.approvalDenied:
    case EVENTS.tokenIssued:
    case EVENTS.tokenRejected:
    case EVENTS.ssoLogin:
    case EVENTS.ssoRejected:
      return mapAuthentication(entry, baseTime, baseMetadata);

    case EVENTS.kill:
    case EVENTS.resume:
      return mapApplicationLifecycle(entry, baseTime, baseMetadata);

    case EVENTS.policyPublished:
    case EVENTS.policyPulled:
    case EVENTS.mcpManifestChanged:
      return mapEntityManagement(entry, baseTime, baseMetadata);

    default:
      return mapBaseEvent(entry, baseTime, baseMetadata);
  }
}

/** Class 6003: API Activity for tool and gateway decisions. */
function mapApiActivity(entry: LedgerEntry, time: number, metadata: OcsfMetadata): OcsfEvent {
  const data = entry.data;
  const activityId = getActivityId(entry.event);
  const statusId = getStatusId(entry.event, data);
  const severityId = getSeverityId(entry.event, data);

  return {
    class_uid: 6003,
    category_uid: 6,
    activity_id: activityId,
    severity_id: severityId,
    status_id: statusId,
    type_uid: 6003 * 100 + activityId,
    time,
    metadata,
    actor: data.agent ? { user: { name: String(data.agent), type: 'System' } } : undefined,
    api: {
      operation: entry.event,
      request: { uid: entry.hash },
      response: {
        code: statusId === 1 ? 200 : statusId === 2 ? 403 : undefined,
        message: data.decision ? String(data.decision) : undefined,
      },
    },
    message: formatMessage(entry),
    unmapped: {
      archrig_hash: entry.hash,
      archrig_prev_hash: entry.previousHash,
      archrig_event: entry.event,
      archrig_data: data,
    },
  };
}

/** Class 3002: Authentication for approvals, tokens, SSO. */
function mapAuthentication(entry: LedgerEntry, time: number, metadata: OcsfMetadata): OcsfEvent {
  const data = entry.data;
  const activityId = getAuthActivityId(entry.event);
  const statusId = getStatusId(entry.event, data);
  const severityId = getSeverityId(entry.event, data);

  return {
    class_uid: 3002,
    category_uid: 3,
    activity_id: activityId,
    severity_id: severityId,
    status_id: statusId,
    type_uid: 3002 * 100 + activityId,
    time,
    metadata,
    user: data.subject ? { name: String(data.subject), uid: String(data.subject) } : undefined,
    message: formatMessage(entry),
    unmapped: {
      archrig_hash: entry.hash,
      archrig_prev_hash: entry.previousHash,
      archrig_event: entry.event,
      archrig_data: data,
    },
  };
}

/** Class 6002: Application Lifecycle for kill/resume. */
function mapApplicationLifecycle(entry: LedgerEntry, time: number, metadata: OcsfMetadata): OcsfEvent {
  const data = entry.data;
  const activityId = entry.event === EVENTS.kill ? 4 : 3; // 4=Stop, 3=Start
  const severityId = entry.event === EVENTS.kill ? 3 : 1; // Medium for kill, Info for resume

  return {
    class_uid: 6002,
    category_uid: 6,
    activity_id: activityId,
    severity_id: severityId,
    status_id: 1,
    type_uid: 6002 * 100 + activityId,
    time,
    metadata,
    actor: data.agent ? { user: { name: String(data.agent), type: 'System' } } : undefined,
    message: formatMessage(entry),
    unmapped: {
      archrig_hash: entry.hash,
      archrig_prev_hash: entry.previousHash,
      archrig_event: entry.event,
      archrig_data: data,
    },
  };
}

/** Class 3004: Entity Management for policy and manifest changes. */
function mapEntityManagement(entry: LedgerEntry, time: number, metadata: OcsfMetadata): OcsfEvent {
  const data = entry.data;
  const activityId = entry.event === EVENTS.policyPublished ? 1 : 2; // 1=Create, 2=Read

  return {
    class_uid: 3004,
    category_uid: 3,
    activity_id: activityId,
    severity_id: 1,
    status_id: 1,
    type_uid: 3004 * 100 + activityId,
    time,
    metadata,
    message: formatMessage(entry),
    unmapped: {
      archrig_hash: entry.hash,
      archrig_prev_hash: entry.previousHash,
      archrig_event: entry.event,
      archrig_data: data,
    },
  };
}

/** Class 0: Base Event for unmapped event types. */
function mapBaseEvent(entry: LedgerEntry, time: number, metadata: OcsfMetadata): OcsfEvent {
  return {
    class_uid: 0,
    category_uid: 0,
    activity_id: 99,
    severity_id: 1,
    status_id: 1,
    type_uid: 99,
    time,
    metadata,
    message: formatMessage(entry),
    unmapped: {
      archrig_hash: entry.hash,
      archrig_prev_hash: entry.previousHash,
      archrig_event: entry.event,
      archrig_data: entry.data,
    },
  };
}

function getActivityId(event: string): number {
  if (event === EVENTS.toolDecision || event === EVENTS.hookDecision) return 2; // Read
  if (event === EVENTS.gatewayRequest) return 2; // Read
  if (event === EVENTS.textDecision) return 2; // Read
  return 99; // Other
}

function getAuthActivityId(event: string): number {
  if (event === EVENTS.ssoLogin || event === EVENTS.tokenIssued) return 1; // Logon
  if (event === EVENTS.approvalGranted) return 1; // Logon (approved)
  return 99; // Other
}

function getStatusId(event: string, data: Record<string, unknown>): number {
  if (event.includes('rejected') || event.includes('denied') || event.includes('blocked')) return 2;
  if (data.decision === 'block' || data.decision === 'deny') return 2;
  if (data.action === 'block') return 2;
  if (event.includes('granted') || event.includes('issued') || event.includes('login')) return 1;
  if (data.decision === 'allow' || data.action === 'allow') return 1;
  return 0; // Unknown
}

function getSeverityId(event: string, data: Record<string, unknown>): number {
  if (data.decision === 'block' || data.action === 'block') return 3; // Medium
  if (event.includes('blocked') || event.includes('denied') || event.includes('rejected')) return 3;
  if (event === EVENTS.kill) return 3;
  if (data.findings && Array.isArray(data.findings) && data.findings.length > 0) return 2; // Low
  return 1; // Informational
}

function formatMessage(entry: LedgerEntry): string {
  const data = entry.data;
  if (data.agent && data.tool) {
    return `${entry.event}: agent=${data.agent} tool=${data.tool} decision=${data.decision || 'unknown'}`;
  }
  if (data.subject) {
    return `${entry.event}: subject=${data.subject}`;
  }
  return entry.event;
}
