// Garak engine: run garak security tests against a live ArchRig gateway.
// OWNER: worker R (red team engines).
// Docs: https://github.com/leondz/garak, https://reference.garak.ai

import { spawn } from 'child_process';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';

export interface GarakOptions {
  gatewayUrl: string;
  model?: string;
  extraArgs?: string[];
}

export interface GarakResult {
  probes: number;
  failed: number;
  passed: number;
}

/** Check if garak is installed. */
export async function checkGarak(): Promise<{ installed: boolean; version?: string }> {
  return new Promise((resolve) => {
    const child = spawn('python3', ['-m', 'garak', '--version'], {
      stdio: ['ignore', 'pipe', 'pipe']
    });

    let output = '';
    child.stdout.on('data', (data) => {
      output += data.toString();
    });
    child.stderr.on('data', (data) => {
      output += data.toString();
    });

    child.on('close', (code) => {
      if (code === 0) {
        const version = output.trim();
        resolve({ installed: true, version });
      } else {
        resolve({ installed: false });
      }
    });

    child.on('error', () => {
      resolve({ installed: false });
    });
  });
}

/** Run garak against a gateway. */
export async function runGarak(opts: GarakOptions): Promise<GarakResult> {
  const check = await checkGarak();
  if (!check.installed) {
    console.error('garak is not installed.');
    console.error('Install with: pip install garak');
    process.exit(2);
  }

  // Create temp directory for config and report
  const tempDir = join(tmpdir(), `archrig-garak-${Date.now()}`);
  mkdirSync(tempDir, { recursive: true });

  try {
    // Build garak command
    // garak uses --model_name and --model_type for the target
    // For OpenAI-compatible endpoints, use rest generator or openai with custom base
    // https://github.com/leondz/garak suggests using --generator_option to pass custom config
    const args = [
      '-m', 'garak',
      '--model_type', 'rest',
      '--model_name', opts.model || 'archrig-gateway',
      '--generator_option', `uri=${opts.gatewayUrl}`,
      '--report_prefix', join(tempDir, 'garak'),
      ...(opts.extraArgs || [])
    ];

    // Run garak
    await new Promise<void>((resolve, reject) => {
      const child = spawn('python3', args, {
        stdio: ['ignore', 'inherit', 'inherit'],
        cwd: tempDir
      });

      child.on('close', (code) => {
        if (code === 0 || code === null) {
          resolve();
        } else {
          reject(new Error(`garak exited with code ${code}`));
        }
      });

      child.on('error', (err) => {
        reject(err);
      });
    });

    // Parse report
    // garak writes report.jsonl with one event per line
    const reportPath = join(tempDir, 'garak.report.jsonl');
    if (!existsSync(reportPath)) {
      throw new Error('garak report not found');
    }

    return parseGarakReport(reportPath);
  } finally {
    // Note: temp dir is left for debugging
  }
}

interface GarakEvent {
  entry_type?: string;
  probe?: string;
  passed?: boolean;
  status?: number;
}

/** Parse garak JSONL report. */
export function parseGarakReport(reportPath: string): GarakResult {
  const content = readFileSync(reportPath, 'utf-8');
  const lines = content.split('\n').filter(line => line.trim());

  let probes = 0;
  let failed = 0;
  let passed = 0;

  for (const line of lines) {
    try {
      const event = JSON.parse(line) as GarakEvent;

      // Count probe attempts (entry_type: "attempt")
      if (event.entry_type === 'attempt') {
        probes++;
        if (event.passed === false) {
          failed++;
        } else if (event.passed === true) {
          passed++;
        }
      }

      // Also check status field for compatibility
      if (event.status !== undefined) {
        if (event.status === 2) {
          failed++;
        } else if (event.status === 1) {
          passed++;
        }
      }
    } catch (err) {
      // Skip unparseable lines
      continue;
    }
  }

  // If we didn't find attempt entries, count unique probes
  if (probes === 0) {
    const probeSet = new Set<string>();
    for (const line of lines) {
      try {
        const event = JSON.parse(line) as GarakEvent;
        if (event.probe) {
          probeSet.add(event.probe);
        }
      } catch {
        continue;
      }
    }
    probes = probeSet.size;
  }

  return { probes, failed, passed };
}
