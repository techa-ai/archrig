import { describe, it, expect, beforeEach } from 'vitest';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { isKilled, kill, resume } from '../src/control/killswitch.js';

describe('Kill switch', () => {
  let testRoot: string;

  const deps = {
    AuditLedger: class {
      append() {}
    }
  };

  beforeEach(() => {
    testRoot = mkdtempSync(join(tmpdir(), 'archrig-test-'));
  });

  afterEach(() => {
    rmSync(testRoot, { recursive: true, force: true });
  });

  it('returns not killed when nothing is stopped', () => {
    const state = isKilled(testRoot);
    expect(state.killed).toBe(false);
  });

  it('kills all agents', () => {
    const state = kill(testRoot, {
      reason: 'Emergency stop',
      by: 'admin'
    }, deps);

    expect(state.killed).toBe(true);
    expect(state.scope).toBe('all');
    expect(state.reason).toBe('Emergency stop');
    expect(state.by).toBe('admin');
    expect(state.at).toBeDefined();
  });

  it('detects when all agents are killed', () => {
    kill(testRoot, {
      reason: 'Emergency',
      by: 'admin'
    }, deps);

    const state = isKilled(testRoot);
    expect(state.killed).toBe(true);
    expect(state.scope).toBe('all');
  });

  it('kills specific agent', () => {
    const state = kill(testRoot, {
      agent: 'agent1',
      reason: 'Misbehaving',
      by: 'admin'
    }, deps);

    expect(state.killed).toBe(true);
    expect(state.scope).toBe('agent1');
  });

  it('detects when specific agent is killed', () => {
    kill(testRoot, {
      agent: 'agent1',
      reason: 'Misbehaving',
      by: 'admin'
    }, deps);

    const state1 = isKilled(testRoot, 'agent1');
    expect(state1.killed).toBe(true);
    expect(state1.scope).toBe('agent1');

    const state2 = isKilled(testRoot, 'agent2');
    expect(state2.killed).toBe(false);
  });

  it('all kill affects specific agent check', () => {
    kill(testRoot, {
      reason: 'Emergency',
      by: 'admin'
    }, deps);

    const state = isKilled(testRoot, 'agent1');
    expect(state.killed).toBe(true);
    expect(state.scope).toBe('all');
  });

  it('resumes all agents', () => {
    kill(testRoot, {
      reason: 'Emergency',
      by: 'admin'
    }, deps);

    resume(testRoot, { by: 'admin' }, deps);

    const state = isKilled(testRoot);
    expect(state.killed).toBe(false);
  });

  it('resumes specific agent', () => {
    kill(testRoot, {
      agent: 'agent1',
      reason: 'Misbehaving',
      by: 'admin'
    }, deps);

    resume(testRoot, { agent: 'agent1', by: 'admin' }, deps);

    const state = isKilled(testRoot, 'agent1');
    expect(state.killed).toBe(false);
  });

  it('allows multiple agents to be killed independently', () => {
    kill(testRoot, {
      agent: 'agent1',
      reason: 'Issue 1',
      by: 'admin'
    }, deps);

    kill(testRoot, {
      agent: 'agent2',
      reason: 'Issue 2',
      by: 'admin'
    }, deps);

    const state1 = isKilled(testRoot, 'agent1');
    expect(state1.killed).toBe(true);
    expect(state1.reason).toBe('Issue 1');

    const state2 = isKilled(testRoot, 'agent2');
    expect(state2.killed).toBe(true);
    expect(state2.reason).toBe('Issue 2');
  });

  it('resuming one agent does not affect others', () => {
    kill(testRoot, {
      agent: 'agent1',
      reason: 'Issue 1',
      by: 'admin'
    }, deps);

    kill(testRoot, {
      agent: 'agent2',
      reason: 'Issue 2',
      by: 'admin'
    }, deps);

    resume(testRoot, { agent: 'agent1', by: 'admin' }, deps);

    expect(isKilled(testRoot, 'agent1').killed).toBe(false);
    expect(isKilled(testRoot, 'agent2').killed).toBe(true);
  });
});
