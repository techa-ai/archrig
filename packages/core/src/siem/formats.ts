// Output format encoders for SIEM systems: CEF, JSON Lines.

import { OcsfEvent } from './ocsf.js';

/** CEF (Common Event Format) encoding per ArcSight spec. */
export function toCef(event: OcsfEvent): string {
  const cefVersion = 0;
  const vendor = event.metadata.product.vendor_name;
  const product = event.metadata.product.name;
  const version = event.metadata.product.version;
  const signature = event.unmapped.archrig_event || event.class_uid.toString();
  const name = event.message.replace(/[|\\]/g, ' ');
  const severity = mapSeverityToCef(event.severity_id);

  const extensions: string[] = [];
  extensions.push(`cat=${event.class_uid}`);
  extensions.push(`act=${event.activity_id}`);
  extensions.push(`outcome=${mapStatusToCef(event.status_id)}`);
  extensions.push(`rt=${event.time}`);

  if (event.actor?.user?.name) {
    extensions.push(`suser=${cefEscape(event.actor.user.name)}`);
  }
  if (event.user?.name) {
    extensions.push(`duser=${cefEscape(event.user.name)}`);
  }
  if (event.api?.operation) {
    extensions.push(`request=${cefEscape(event.api.operation)}`);
  }
  if (event.api?.response?.code) {
    extensions.push(`responseCode=${event.api.response.code}`);
  }

  // ArchRig chain integrity fields
  if (event.unmapped.archrig_hash) {
    extensions.push(`cs1=${event.unmapped.archrig_hash}`);
    extensions.push(`cs1Label=LedgerHash`);
  }
  if (event.unmapped.archrig_prev_hash) {
    extensions.push(`cs2=${event.unmapped.archrig_prev_hash}`);
    extensions.push(`cs2Label=PreviousHash`);
  }

  const header = `CEF:${cefVersion}|${cefEscape(vendor)}|${cefEscape(product)}|${cefEscape(version)}|${cefEscape(String(signature))}|${cefEscape(name)}|${severity}`;
  return `${header}|${extensions.join(' ')}`;
}

function cefEscape(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

function mapSeverityToCef(severityId: number): number {
  // CEF severity: 0-3 Low, 4-6 Medium, 7-8 High, 9-10 Critical
  switch (severityId) {
    case 1:
      return 2; // Informational
    case 2:
      return 3; // Low
    case 3:
      return 5; // Medium
    case 4:
      return 7; // High
    case 5:
    case 6:
      return 9; // Critical/Fatal
    default:
      return 0;
  }
}

function mapStatusToCef(statusId: number): string {
  switch (statusId) {
    case 1:
      return 'success';
    case 2:
      return 'failure';
    default:
      return 'unknown';
  }
}

/** JSON Lines encoding: one event per line. */
export function toJsonl(event: OcsfEvent): string {
  return JSON.stringify(event);
}
