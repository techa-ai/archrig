import { describe, it, expect } from 'vitest';
import { mergeLayers, validateMergedConfig } from '../src/policy/merger.js';
import { ArchRigConfig } from '../src/types.js';

describe('Layer merger', () => {
  it('merges layers with tighten-only semantics', () => {
    const config: ArchRigConfig = {
      org: { name: 'Test' },
      tools: {
        allow: ['read', 'write'],
        deny: ['delete']
      },
      paths: {
        forbidden: ['.env']
      },
      approvals: {
        actions: ['payment']
      },
      layers: {
        department: {
          tools: {
            deny: ['execute']
          },
          paths: {
            forbidden: ['secrets/*']
          }
        },
        agent: {
          approvals: {
            actions: ['deploy']
          }
        }
      }
    };

    const merged = mergeLayers(config);

    expect(merged.tools?.deny).toContain('delete');
    expect(merged.tools?.deny).toContain('execute');
    expect(merged.paths?.forbidden).toContain('.env');
    expect(merged.paths?.forbidden).toContain('secrets/*');
    expect(merged.approvals?.actions).toContain('payment');
    expect(merged.approvals?.actions).toContain('deploy');
  });

  it('rejects attempts to loosen policy', () => {
    const config: ArchRigConfig = {
      org: { name: 'Test' },
      tools: {
        allow: ['read'],
        deny: []
      },
      layers: {
        department: {
          tools: {
            allow: ['write', 'execute']  // Attempting to add allows
          }
        }
      }
    };

    const merged = mergeLayers(config);

    expect(merged._mergeErrors).toBeDefined();
    expect(merged._mergeErrors?.length).toBeGreaterThan(0);
    expect(merged._mergeErrors?.[0]).toContain('loosen');
  });

  it('validates merged config', () => {
    const config: ArchRigConfig = {
      org: { name: 'Test' },
      layers: {
        department: {
          tools: {
            allow: ['bad']
          }
        }
      }
    };

    const merged = mergeLayers(config);

    expect(() => validateMergedConfig(merged)).toThrow('Policy merge failed');
  });

  it('allows empty layers', () => {
    const config: ArchRigConfig = {
      org: { name: 'Test' }
    };

    const merged = mergeLayers(config);

    expect(merged._mergeErrors).toBeUndefined();
  });
});
