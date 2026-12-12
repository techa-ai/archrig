import { describe, it, expect } from 'vitest';
import { checkPolicy } from '../src/policy/checker.js';
import { ArchRigConfig } from '../src/types.js';

describe('Policy checker', () => {
  it('detects forbidden paths', () => {
    const config: ArchRigConfig = {
      org: { name: 'Test' },
      paths: {
        forbidden: ['.env', 'secrets/*', '*.key']
      }
    };

    const result = checkPolicy(config, ['.env', 'src/index.ts', 'secrets/api.key']);

    expect(result.passed).toBe(false);
    expect(result.errors.length).toBeGreaterThanOrEqual(2);
    expect(result.errors.some(e => e.includes('.env'))).toBe(true);
    expect(result.errors.some(e => e.includes('secrets/api.key'))).toBe(true);
  });

  it('allows files not matching forbidden patterns', () => {
    const config: ArchRigConfig = {
      org: { name: 'Test' },
      paths: {
        forbidden: ['*.secret']
      }
    };

    const result = checkPolicy(config, ['src/index.ts', 'README.md']);

    expect(result.passed).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('handles empty forbidden list', () => {
    const config: ArchRigConfig = {
      org: { name: 'Test' }
    };

    const result = checkPolicy(config, ['any-file.ts']);

    expect(result.passed).toBe(true);
  });
});
