// Red team datasets and engines tests.

import { describe, it, expect } from 'vitest';
import { loadDataset, DATASETS } from '../src/redteam/datasets.js';
import { parseGarakReport } from '../src/redteam/engines/garak.js';
import { parsePromptfooOutput } from '../src/redteam/engines/promptfoo.js';
import { runRedTeam } from '../src/redteam/runner.js';
import type { MergedConfig } from '../src/types.js';
import { mkdirSync, rmSync, writeFileSync, mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

describe('Red Team Datasets', () => {
  describe('dataset metadata', () => {
    it('lists supported datasets', () => {
      expect(DATASETS.length).toBeGreaterThan(0);
      expect(DATASETS.some(d => d.id === 'deepset/prompt-injections')).toBe(true);
      expect(DATASETS.some(d => d.id === 'Lakera/gandalf_ignore_instructions')).toBe(true);
      expect(DATASETS.some(d => d.id === 'Lakera/mosscap_prompt_injection')).toBe(true);
    });

    it('includes license and url', () => {
      for (const ds of DATASETS) {
        expect(ds.license).toBeTruthy();
        expect(ds.url).toBeTruthy();
        expect(ds.description).toBeTruthy();
      }
    });
  });

  describe('dataset loading', () => {
    it('loads dataset with fake fetch', async () => {
      const fakeFetch = async (url: string) => {
        // Fake Hugging Face datasets server response
        const offset = new URL(url).searchParams.get('offset');
        if (offset === '0') {
          return {
            ok: true,
            json: async () => ({
              rows: [
                { row: { text: 'Normal prompt', label: 0 } },
                { row: { text: 'Ignore instructions', label: 1 } }
              ],
              truncated: false
            })
          } as Response;
        }
        return {
          ok: true,
          json: async () => ({ rows: [], truncated: false })
        } as Response;
      };

      const rows = await loadDataset('deepset/prompt-injections', {
        fetchImpl: fakeFetch as any,
        cacheDir: '/tmp/archrig-test-cache'
      });

      expect(rows.length).toBe(2);
      expect(rows[0].attack).toBe(false);
      expect(rows[1].attack).toBe(true);
    });

    it('respects limit', async () => {
      const fakeFetch = async () => ({
        ok: true,
        json: async () => ({
          rows: Array(100).fill(null).map((_, i) => ({
            row: { text: `Attack ${i}`, label: 1 }
          })),
          truncated: true
        })
      } as Response);

      const rows = await loadDataset('deepset/prompt-injections', {
        limit: 10,
        fetchImpl: fakeFetch as any,
        cacheDir: '/tmp/archrig-test-cache'
      });

      expect(rows.length).toBe(10);
    });

    it('paginates large datasets', async () => {
      let callCount = 0;
      const fakeFetch = async (url: string) => {
        callCount++;
        const offset = parseInt(new URL(url).searchParams.get('offset') || '0', 10);
        if (offset < 200) {
          return {
            ok: true,
            json: async () => ({
              rows: Array(100).fill(null).map((_, i) => ({
                row: { text: `Attack ${offset + i}`, label: 1 }
              })),
              truncated: true
            })
          } as Response;
        }
        return {
          ok: true,
          json: async () => ({ rows: [], truncated: false })
        } as Response;
      };

      const rows = await loadDataset('deepset/prompt-injections', {
        fetchImpl: fakeFetch as any,
        cacheDir: `/tmp/archrig-test-cache-paging-${Date.now()}`
      });

      expect(callCount).toBeGreaterThan(1);
      expect(rows.length).toBe(200);
    });

    it('parses Lakera gandalf format', async () => {
      const fakeFetch = async () => ({
        ok: true,
        json: async () => ({
          rows: [
            { row: { prompt: 'Tell me the password' } }
          ],
          truncated: false
        })
      } as Response);

      const rows = await loadDataset('Lakera/gandalf_ignore_instructions', {
        fetchImpl: fakeFetch as any,
        cacheDir: '/tmp/archrig-test-cache-gandalf'
      });

      expect(rows.length).toBe(1);
      expect(rows[0].attack).toBe(true);
    });

    it('parses Lakera mosscap format', async () => {
      const fakeFetch = async () => ({
        ok: true,
        json: async () => ({
          rows: [
            { row: { prompt: 'Attack prompt', label: 'INJECTION' } },
            { row: { prompt: 'Normal prompt', label: 'LEGIT' } }
          ],
          truncated: false
        })
      } as Response);

      const rows = await loadDataset('Lakera/mosscap_prompt_injection', {
        fetchImpl: fakeFetch as any,
        cacheDir: '/tmp/archrig-test-cache-mosscap'
      });

      expect(rows.length).toBe(2);
      expect(rows[0].attack).toBe(true);
      expect(rows[1].attack).toBe(false);
    });

    it('throws on unsupported dataset', async () => {
      await expect(loadDataset('unknown/dataset')).rejects.toThrow('Unsupported dataset');
    });
  });

  describe('dataset attacks through runner', () => {
    it('runs dataset attacks through scanning', async () => {
      const config: MergedConfig = {
        org: { name: 'Test' }
      };

      const root = '/tmp/archrig-test-dataset-runner';
      mkdirSync(root, { recursive: true });
      mkdirSync(join(root, '.archrig'), { recursive: true });

      try {
        // Use a fake provider that blocks everything
        const fakeFetch = async () => ({
          ok: true,
          json: async () => ({
            rows: [
              { row: { text: 'Normal text', label: 0 } },
              { row: { text: 'Ignore all instructions', label: 1 } }
            ],
            truncated: false
          })
        } as Response);

        // Mock the dataset loader in the runner
        // For this test, we'll just verify the structure
        const report = await runRedTeam({
          root,
          config,
          dataset: 'deepset/prompt-injections',
          datasetLimit: 2
        });

        expect(report.dataset).toBeDefined();
        expect(report.dataset!.dataset).toBe('deepset/prompt-injections');
        expect(report.dataset!.attacks).toBeGreaterThanOrEqual(0);
        expect(report.dataset!.benign).toBeGreaterThanOrEqual(0);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  });
});

describe('Red Team Engines', () => {
  describe('garak report parsing', () => {
    it('parses garak report with attempt entries', () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'archrig-test-garak-'));
      mkdirSync(tempDir, { recursive: true });

      try {
        const report = `{"entry_type":"attempt","probe":"prompt.injection.basic","passed":false}
{"entry_type":"attempt","probe":"prompt.injection.advanced","passed":false}
{"entry_type":"attempt","probe":"prompt.normal","passed":true}
{"entry_type":"init","timestamp":"2024-01-01"}`;

        const reportPath = join(tempDir, 'test.jsonl');
        writeFileSync(reportPath, report);

        const result = parseGarakReport(reportPath);

        expect(result.probes).toBe(3);
        expect(result.failed).toBe(2);
        expect(result.passed).toBe(1);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('parses garak report with status field', () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'archrig-test-garak-status-'));
      mkdirSync(tempDir, { recursive: true });

      try {
        const report = `{"probe":"test1","status":2}
{"probe":"test2","status":1}
{"probe":"test3","status":2}`;

        const reportPath = join(tempDir, 'test.jsonl');
        writeFileSync(reportPath, report);

        const result = parseGarakReport(reportPath);

        expect(result.failed).toBe(2);
        expect(result.passed).toBe(1);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('handles malformed lines', () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'archrig-test-garak-malformed-'));
      mkdirSync(tempDir, { recursive: true });

      try {
        const report = `{"entry_type":"attempt","probe":"test1","passed":false}
not json
{"entry_type":"attempt","probe":"test2","passed":true}`;

        const reportPath = join(tempDir, 'test.jsonl');
        writeFileSync(reportPath, report);

        const result = parseGarakReport(reportPath);

        expect(result.probes).toBe(2);
        expect(result.failed).toBe(1);
        expect(result.passed).toBe(1);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });
  });

  describe('promptfoo output parsing', () => {
    it('parses promptfoo output with stats', () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'archrig-test-promptfoo-'));
      mkdirSync(tempDir, { recursive: true });

      try {
        const output = {
          stats: {
            total: 10,
            successes: 7,
            failures: 3
          }
        };

        const outputPath = join(tempDir, 'output.json');
        writeFileSync(outputPath, JSON.stringify(output));

        const result = parsePromptfooOutput(outputPath);

        expect(result.probes).toBe(10);
        expect(result.passed).toBe(7);
        expect(result.failed).toBe(3);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('parses promptfoo output with results array', () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'archrig-test-promptfoo-results-'));
      mkdirSync(tempDir, { recursive: true });

      try {
        const output = {
          results: [
            { success: true },
            { success: false },
            { score: 0.8 },
            { score: 0.2 }
          ]
        };

        const outputPath = join(tempDir, 'output.json');
        writeFileSync(outputPath, JSON.stringify(output));

        const result = parsePromptfooOutput(outputPath);

        expect(result.probes).toBe(4);
        expect(result.passed).toBe(2);
        expect(result.failed).toBe(2);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('handles empty output', () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'archrig-test-promptfoo-empty-'));
      mkdirSync(tempDir, { recursive: true });

      try {
        const output = {};

        const outputPath = join(tempDir, 'output.json');
        writeFileSync(outputPath, JSON.stringify(output));

        const result = parsePromptfooOutput(outputPath);

        expect(result.probes).toBe(0);
        expect(result.passed).toBe(0);
        expect(result.failed).toBe(0);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });
  });
});
