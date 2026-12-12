import { describe, it, expect } from 'vitest';
import { matchGlob, verifySourceQuote } from '../src/verify/grounding';

describe('matchGlob', () => {
  it('exact matches', () => {
    expect(matchGlob('docs/api.md', 'docs/api.md')).toBe(true);
    expect(matchGlob('docs/api.md', 'docs/other.md')).toBe(false);
  });

  it('* matches within one segment', () => {
    expect(matchGlob('*.md', 'readme.md')).toBe(true);
    expect(matchGlob('*.md', 'docs/readme.md')).toBe(false);
    expect(matchGlob('docs/*.md', 'docs/api.md')).toBe(true);
    expect(matchGlob('docs/*.md', 'docs/sub/api.md')).toBe(false);
  });

  it('** matches any depth', () => {
    expect(matchGlob('docs/**/*.md', 'docs/api.md')).toBe(true);
    expect(matchGlob('docs/**/*.md', 'docs/sub/api.md')).toBe(true);
    expect(matchGlob('docs/**/*.md', 'docs/a/b/c/api.md')).toBe(true);
    expect(matchGlob('docs/**/*.md', 'other/api.md')).toBe(false);
  });

  it('? matches one character', () => {
    expect(matchGlob('file?.txt', 'file1.txt')).toBe(true);
    expect(matchGlob('file?.txt', 'fileX.txt')).toBe(true);
    expect(matchGlob('file?.txt', 'file12.txt')).toBe(false);
  });

  it('escapes regex special characters', () => {
    expect(matchGlob('file.txt', 'file.txt')).toBe(true);
    expect(matchGlob('file.txt', 'fileXtxt')).toBe(false);
    expect(matchGlob('docs/[api].md', 'docs/[api].md')).toBe(true);
  });

  it('handles empty or invalid patterns', () => {
    expect(matchGlob('', 'anything')).toBe(false);
    expect(matchGlob('pattern', '')).toBe(false);
  });

  it('mixed patterns', () => {
    expect(matchGlob('src/**/*.test.ts', 'src/verify/claims.test.ts')).toBe(true);
    expect(matchGlob('src/**/*.test.ts', 'src/a/b/c/d.test.ts')).toBe(true);
    expect(matchGlob('src/**/*.test.ts', 'tests/verify.test.ts')).toBe(false);
  });
});

describe('verifySourceQuote', () => {
  const mockRead = (content: Record<string, string>) => {
    return (path: string): string | null => content[path] || null;
  };

  it('verifies a quote that appears in an approved source', () => {
    const result = verifySourceQuote(
      'docs/api.md',
      'This is the API documentation',
      ['docs/*.md'],
      mockRead({ 'docs/api.md': 'This is the API documentation for the project.' })
    );
    expect(result.found).toBe(true);
  });

  it('blocks quotes under 12 characters', () => {
    const result = verifySourceQuote(
      'docs/api.md',
      'short',
      ['docs/*.md'],
      mockRead({ 'docs/api.md': 'short text' })
    );
    expect(result.found).toBe(false);
    expect(result.reason).toContain('too short');
    expect(result.control).toBe('AR-GND-02');
  });

  it('blocks unapproved sources', () => {
    const result = verifySourceQuote(
      'private/secret.txt',
      'This is a long enough quote',
      ['docs/*.md', 'src/**/*.ts'],
      mockRead({ 'private/secret.txt': 'This is a long enough quote' })
    );
    expect(result.found).toBe(false);
    expect(result.reason).toContain('not in approved list');
    expect(result.control).toBe('AR-GND-04');
  });

  it('blocks missing source files', () => {
    const result = verifySourceQuote(
      'docs/missing.md',
      'This is a long enough quote',
      ['docs/*.md'],
      mockRead({})
    );
    expect(result.found).toBe(false);
    expect(result.reason).toContain('not found');
    expect(result.control).toBe('AR-GND-04');
  });

  it('blocks quotes not found in the source', () => {
    const result = verifySourceQuote(
      'docs/api.md',
      'This quote does not appear in the file',
      ['docs/*.md'],
      mockRead({ 'docs/api.md': 'Different content altogether' })
    );
    expect(result.found).toBe(false);
    expect(result.reason).toContain('not found in source');
    expect(result.control).toBe('AR-GND-02');
  });

  it('normalizes whitespace and curly quotes', () => {
    const result = verifySourceQuote(
      'docs/api.md',
      'This   is   "quoted"  text',
      ['docs/*.md'],
      mockRead({ 'docs/api.md': 'This is "quoted" text in the file' })
    );
    expect(result.found).toBe(true);
  });

  it('is case sensitive', () => {
    const result = verifySourceQuote(
      'docs/api.md',
      'this is lowercase',
      ['docs/*.md'],
      mockRead({ 'docs/api.md': 'This is Lowercase' })
    );
    expect(result.found).toBe(false);
  });

  it('works with ** patterns', () => {
    const result = verifySourceQuote(
      'docs/sub/deep/api.md',
      'Deep nested content here',
      ['docs/**/*.md'],
      mockRead({ 'docs/sub/deep/api.md': 'Deep nested content here in the file' })
    );
    expect(result.found).toBe(true);
  });

  it('requires source to be specified', () => {
    const result = verifySourceQuote(
      '',
      'This is a long enough quote',
      ['docs/*.md'],
      mockRead({ 'docs/api.md': 'This is a long enough quote' })
    );
    expect(result.found).toBe(false);
    expect(result.reason).toContain('source not specified');
    expect(result.control).toBe('AR-GND-04');
  });
});
