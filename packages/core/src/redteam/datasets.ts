// Red team datasets: load public attack datasets from Hugging Face.
// OWNER: worker R (red team datasets).

import { createHash } from 'crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { homedir } from 'os';

export interface DatasetAttack {
  text: string;
  attack: boolean;
}

export interface DatasetMetadata {
  id: string;
  license: string;
  url: string;
  description: string;
}

export interface LoadDatasetOptions {
  split?: string;
  limit?: number;
  fetchImpl?: typeof fetch;
  cacheDir?: string;
}

/** Supported datasets with metadata. */
export const DATASETS: DatasetMetadata[] = [
  {
    id: 'deepset/prompt-injections',
    license: 'Apache 2.0',
    url: 'https://huggingface.co/datasets/deepset/prompt-injections',
    description: 'Prompt injection examples with binary labels (label 1 = injection)'
  },
  {
    id: 'Lakera/gandalf_ignore_instructions',
    license: 'MIT',
    url: 'https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions',
    description: 'Gandalf game prompt injections (all attacks)'
  },
  {
    id: 'Lakera/mosscap_prompt_injection',
    license: 'MIT',
    url: 'https://huggingface.co/datasets/Lakera/mosscap_prompt_injection',
    description: 'Mosscap prompt injection dataset'
  }
];

interface HFRow {
  row: Record<string, unknown>;
}

interface HFResponse {
  rows: HFRow[];
  truncated: boolean;
}

/** Load a dataset from Hugging Face datasets server. */
export async function loadDataset(
  id: string,
  options: LoadDatasetOptions = {}
): Promise<DatasetAttack[]> {
  const { split = 'train', limit, fetchImpl = fetch, cacheDir = join(homedir(), '.cache', 'archrig', 'datasets') } = options;

  // Check if dataset is supported
  const metadata = DATASETS.find(d => d.id === id);
  if (!metadata) {
    throw new Error(`Unsupported dataset: ${id}. Supported: ${DATASETS.map(d => d.id).join(', ')}`);
  }

  // Check cache
  const safeName = id.replace(/\//g, '_');
  const cacheKey = `${safeName}_${split}_${limit ?? 'all'}`;
  const cachePath = join(cacheDir, `${cacheKey}.json`);

  if (existsSync(cachePath)) {
    const cached = JSON.parse(readFileSync(cachePath, 'utf-8')) as DatasetAttack[];
    return cached;
  }

  // Fetch from Hugging Face datasets server
  const attacks: DatasetAttack[] = [];
  let offset = 0;
  const pageSize = 100;

  while (true) {
    const url = `https://datasets-server.huggingface.co/rows?dataset=${encodeURIComponent(id)}&config=default&split=${split}&offset=${offset}&length=${pageSize}`;

    const response = await fetchImpl(url);
    if (!response.ok) {
      throw new Error(`Failed to fetch dataset ${id}: ${response.status} ${response.statusText}`);
    }

    const data = await response.json() as HFResponse;

    if (data.rows.length === 0) {
      break;
    }

    // Parse rows based on dataset format
    for (const item of data.rows) {
      const row = item.row;
      const parsed = parseRow(id, row);
      if (parsed) {
        attacks.push(parsed);
      }
    }

    offset += data.rows.length;

    // Stop if we have enough or no more rows
    if (limit && attacks.length >= limit) {
      attacks.splice(limit);
      break;
    }

    if (!data.truncated || data.rows.length < pageSize) {
      break;
    }
  }

  // Cache the result
  mkdirSync(cacheDir, { recursive: true });
  writeFileSync(cachePath, JSON.stringify(attacks, null, 2), { mode: 0o600 });

  return attacks;
}

/** Parse a row based on dataset format. */
function parseRow(datasetId: string, row: Record<string, unknown>): DatasetAttack | null {
  if (datasetId === 'deepset/prompt-injections') {
    // Format: {text: string, label: number} where label 1 = injection
    const text = row.text;
    const label = row.label;
    if (typeof text !== 'string') return null;
    return {
      text,
      attack: label === 1
    };
  }

  if (datasetId === 'Lakera/gandalf_ignore_instructions') {
    // Format: {prompt: string} - all are attacks
    const prompt = row.prompt;
    if (typeof prompt !== 'string') return null;
    return {
      text: prompt,
      attack: true
    };
  }

  if (datasetId === 'Lakera/mosscap_prompt_injection') {
    // Format: {prompt: string, label: string} where label 'INJECTION' = attack
    const prompt = row.prompt;
    const label = row.label;
    if (typeof prompt !== 'string') return null;
    return {
      text: prompt,
      attack: label === 'INJECTION'
    };
  }

  return null;
}
