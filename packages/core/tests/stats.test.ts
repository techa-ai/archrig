import { describe, it, expect, beforeEach } from 'vitest';
import { mkdtempSync, rmSync, mkdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { computeStats } from '../src/stats/index.js';
import { AuditLedger } from '../src/ledger/index.js';
import { ledgerPath, EVENTS } from '../src/runtime/contracts.js';

describe('Stats', () => {
  let testRoot: string;
  let ledger: AuditLedger;

  beforeEach(() => {
    testRoot = mkdtempSync(join(tmpdir(), 'archrig-test-'));
    mkdirSync(join(testRoot, '.archrig'), { recursive: true });
    ledger = new AuditLedger(ledgerPath(testRoot));
  });

  afterEach(() => {
    rmSync(testRoot, { recursive: true, force: true });
  });

  it('returns empty stats for empty ledger', () => {
    const stats = computeStats(testRoot);
    expect(stats.events).toEqual({});
  });

  it('counts events', () => {
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'allow' });
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', action: 'allow', controls: [] });
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent2', action: 'block' });

    const stats = computeStats(testRoot);

    expect(stats.events[EVENTS.gatewayRequest]).toBe(2);
    expect(stats.events[EVENTS.toolDecision]).toBe(1);
  });

  it('computes claim stats', () => {
    ledger.append(EVENTS.claimVerified, { agent: 'agent1', claim: 'test' });
    ledger.append(EVENTS.claimVerified, { agent: 'agent1', claim: 'test2' });
    ledger.append(EVENTS.claimBlocked, { agent: 'agent1', claim: 'bad' });

    const stats = computeStats(testRoot);

    expect(stats.claims!.verified).toBe(2);
    expect(stats.claims!.blocked).toBe(1);
    expect(stats.claims!.verifiedRate).toBeCloseTo(2 / 3);
    expect(stats.claims!.blockedRate).toBeCloseTo(1 / 3);
  });

  it('sets rates to null when no claims', () => {
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'allow' });

    const stats = computeStats(testRoot);

    expect(stats.claims!.verified).toBe(0);
    expect(stats.claims!.blocked).toBe(0);
    expect(stats.claims!.verifiedRate).toBeNull();
    expect(stats.claims!.blockedRate).toBeNull();
  });

  it('groups tool decisions by action', () => {
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', action: 'allow', controls: [] });
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', action: 'allow', controls: [] });
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', action: 'block', controls: [] });

    const stats = computeStats(testRoot);

    expect(stats.tools!.byAction.allow).toBe(2);
    expect(stats.tools!.byAction.block).toBe(1);
  });

  it('groups tool decisions by control', () => {
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', action: 'allow', controls: ['AR-GOV-04'] });
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', action: 'block', controls: ['AR-DEF-05', 'AR-GOV-04'] });

    const stats = computeStats(testRoot);

    expect(stats.tools!.byControl['AR-GOV-04']).toBe(2);
    expect(stats.tools!.byControl['AR-DEF-05']).toBe(1);
  });

  it('groups hook decisions by action and control', () => {
    ledger.append(EVENTS.hookDecision, { agent: 'agent1', action: 'allow', controls: ['AR-GAT-02'] });
    ledger.append(EVENTS.hookDecision, { agent: 'agent1', action: 'block', controls: ['AR-GAT-02'] });

    const stats = computeStats(testRoot);

    expect(stats.hooks!.byAction.allow).toBe(1);
    expect(stats.hooks!.byAction.block).toBe(1);
    expect(stats.hooks!.byControl['AR-GAT-02']).toBe(2);
  });

  it('computes gateway stats', () => {
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'allow' });
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'block' });
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'redact' });
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'redact' });

    const stats = computeStats(testRoot);

    expect(stats.gateway!.total).toBe(4);
    expect(stats.gateway!.blocked).toBe(1);
    expect(stats.gateway!.redacted).toBe(2);
  });

  it('breaks down stats by agent', () => {
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'allow' });
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', action: 'allow', controls: [] });
    ledger.append(EVENTS.claimVerified, { agent: 'agent1', claim: 'test' });
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent2', action: 'allow' });

    const stats = computeStats(testRoot);

    expect(stats.agents!.agent1.events).toBe(3);
    expect(stats.agents!.agent1.tools).toBe(1);
    expect(stats.agents!.agent1.claims!.verified).toBe(1);
    expect(stats.agents!.agent2.events).toBe(1);
  });

  it('filters by specific agent', () => {
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'allow' });
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent2', action: 'allow' });

    const stats = computeStats(testRoot, 'agent1');

    expect(stats.events[EVENTS.gatewayRequest]).toBe(1);
  });

  it('records period timestamps', () => {
    ledger.append(EVENTS.gatewayRequest, { agent: 'agent1', action: 'allow' });
    // Small delay to ensure different timestamps
    ledger.append(EVENTS.toolDecision, { agent: 'agent1', action: 'allow', controls: [] });

    const stats = computeStats(testRoot);

    expect(stats.period).toBeDefined();
    expect(stats.period!.first).toBeDefined();
    expect(stats.period!.last).toBeDefined();
  });
});
