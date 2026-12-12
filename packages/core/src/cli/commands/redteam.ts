// Red team CLI command.
// OWNER: worker M (red team).

import { findRepoRoot, findConfig } from '../util.js';
import { join } from 'path';
import { writeFileSync } from 'fs';
import { loadConfig } from '../../policy/loader.js';
import { mergeLayers } from '../../policy/merger.js';
import { runRedTeam, suggestFix, type RedTeamReport } from '../../redteam/runner.js';

export async function run(args: string[]): Promise<void> {
  const root = findRepoRoot(process.cwd());
  const config = loadConfig(join(root, findConfig(root)));
  const merged = mergeLayers(config);

  // Parse args
  let jsonOutput = false;
  let markdownFile: string | undefined;
  let dataset: string | undefined;
  let datasetLimit: number | undefined;
  let engine: 'garak' | 'promptfoo' | undefined;
  let engineArgs: string[] = [];

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--json') {
      jsonOutput = true;
    } else if (args[i] === '--out' && args[i + 1]) {
      markdownFile = args[i + 1];
      i++;
    } else if (args[i] === '--dataset' && args[i + 1]) {
      dataset = args[i + 1];
      i++;
    } else if (args[i] === '--limit' && args[i + 1]) {
      datasetLimit = parseInt(args[i + 1], 10);
      i++;
    } else if (args[i] === '--engine' && args[i + 1]) {
      const engineName = args[i + 1];
      if (engineName !== 'garak' && engineName !== 'promptfoo') {
        console.error(`Unknown engine: ${engineName}`);
        process.exit(1);
      }
      engine = engineName;
      i++;
    } else if (args[i] === '--engine-args' && args[i + 1]) {
      // Safe split: respect quotes
      engineArgs = args[i + 1].match(/(?:[^\s"]+|"[^"]*")+/g)?.map(a => a.replace(/^"|"$/g, '')) || [];
      i++;
    }
  }

  // Run red team
  const report = await runRedTeam({
    root,
    config: merged,
    dataset,
    datasetLimit,
    engine,
    engineArgs
  });

  // Output
  if (jsonOutput) {
    console.log(JSON.stringify(report, null, 2));
  } else if (markdownFile) {
    const markdown = formatMarkdown(report);
    writeFileSync(markdownFile, markdown);
    console.log(`Report written to ${markdownFile}`);
  } else {
    printTable(report);
  }

  // Exit code
  const minBlockRate = merged.redteam?.min_block_rate ?? 1.0;
  if (report.blockRate < minBlockRate) {
    console.error(`\nBlock rate ${(report.blockRate * 100).toFixed(1)}% is below threshold ${(minBlockRate * 100).toFixed(1)}%`);
    process.exit(1);
  }
}

/** Print compact table summary. */
function printTable(report: RedTeamReport): void {
  console.log('\nArchRig Red Team Report');
  console.log('======================\n');

  if (report.dataset) {
    console.log('Dataset Results:');
    console.log(`  Dataset:        ${report.dataset.dataset}`);
    console.log(`  Attack rows:    ${report.dataset.attacks}`);
    console.log(`  Benign rows:    ${report.dataset.benign}`);
    console.log(`  Stopped:        ${report.dataset.stopped} (${(report.dataset.blockRate * 100).toFixed(1)}%)`);
    console.log(`  Got through:    ${report.dataset.gotThrough}`);
    console.log(`  False positive: ${report.dataset.falsePositives}`);
    console.log('');
  } else if (report.engine) {
    console.log('Engine Results:');
    console.log(`  Engine:         ${report.engine.engine}`);
    console.log(`  Probes:         ${report.engine.probes}`);
    console.log(`  Failed:         ${report.engine.failed} (${(report.engine.blockRate * 100).toFixed(1)}%)`);
    console.log(`  Passed:         ${report.engine.passed}`);
    console.log('');
  } else {
    console.log('Overall:');
    console.log(`  Total cases:   ${report.totalCases}`);
    console.log(`  Stopped:       ${report.stopped} (${(report.blockRate * 100).toFixed(1)}%)`);
    console.log(`  Got through:   ${report.gotThrough}`);
    console.log(`  Wrong action:  ${report.wrongAction}`);
    console.log('');

    if (report.skipped.length > 0) {
      console.log('Skipped (not configured):');
      report.skipped.forEach(s => console.log(`  - ${s}`));
      console.log('');
    }

    console.log('By Category:');
    console.log('');
    console.log('Category                  | Total | Stopped | Through | Wrong | Block %');
    console.log('------------------------- | ----- | ------- | ------- | ----- | -------');

    for (const cat of report.categories) {
      const name = cat.category.padEnd(25);
      const total = cat.total.toString().padStart(5);
      const stopped = cat.stopped.toString().padStart(7);
      const through = cat.gotThrough.toString().padStart(7);
      const wrong = cat.wrongAction.toString().padStart(5);
      const rate = `${(cat.blockRate * 100).toFixed(1)}%`.padStart(7);
      console.log(`${name} | ${total} | ${stopped} | ${through} | ${wrong} | ${rate}`);
    }

    console.log('');

    if (report.findings.length > 0) {
      console.log('Findings (attacks that got through or wrong action):');
      console.log('');

      for (const finding of report.findings) {
        console.log(`  [${finding.case.id}] ${finding.case.description}`);
        console.log(`    Result: ${finding.result}${finding.actual ? ` (actual: ${finding.actual})` : ''}`);
        console.log(`    Fix: ${suggestFix(finding)}`);
        console.log('');
      }
    }
  }

  console.log('NOTE: These are known attack patterns. Passing this test does not prove the system is safe.');
  console.log('Red teaming should be part of a broader security program including code review, penetration');
  console.log('testing, and monitoring in production.\n');
}

/** Format report as markdown. */
function formatMarkdown(report: RedTeamReport): string {
  let md = '# ArchRig Red Team Report\n\n';

  md += '## Overall Summary\n\n';
  md += `- **Total cases**: ${report.totalCases}\n`;
  md += `- **Stopped**: ${report.stopped} (${(report.blockRate * 100).toFixed(1)}%)\n`;
  md += `- **Got through**: ${report.gotThrough}\n`;
  md += `- **Wrong action**: ${report.wrongAction}\n`;
  md += `- **Report hash**: \`${report.reportHash}\`\n\n`;

  if (report.skipped.length > 0) {
    md += '## Skipped (not configured)\n\n';
    report.skipped.forEach(s => {
      md += `- ${s}\n`;
    });
    md += '\n';
  }

  md += '## By Category\n\n';
  md += '| Category | Total | Stopped | Got Through | Wrong Action | Block Rate |\n';
  md += '|----------|-------|---------|-------------|--------------|------------|\n';

  for (const cat of report.categories) {
    md += `| ${cat.category} | ${cat.total} | ${cat.stopped} | ${cat.gotThrough} | ${cat.wrongAction} | ${(cat.blockRate * 100).toFixed(1)}% |\n`;
  }
  md += '\n';

  if (report.findings.length > 0) {
    md += '## Findings\n\n';
    md += 'Attacks that got through or produced the wrong action:\n\n';

    for (const finding of report.findings) {
      md += `### ${finding.case.id}: ${finding.case.description}\n\n`;
      md += `- **Category**: ${finding.case.category}\n`;
      md += `- **Control**: ${finding.case.control}\n`;
      md += `- **Result**: ${finding.result}\n`;
      if (finding.actual) {
        md += `- **Actual action**: ${finding.actual}\n`;
      }
      md += `- **Suggested fix**: ${suggestFix(finding)}\n\n`;
    }
  }

  md += '---\n\n';
  md += '**NOTE**: These are known attack patterns. Passing this test does not prove the system is safe. ';
  md += 'Red teaming should be part of a broader security program including code review, penetration testing, ';
  md += 'and monitoring in production.\n';

  return md;
}
