/**
 * ModSentinel CLI – static Minecraft JAR scanner using the same engine as the web app.
 *
 * Usage:
 *   npm run scan -- <file.jar> [--json] [--quiet]
 */
import { readFile, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { scanJar } from '../src/engine/scan';
import type { Report, Severity, Verdict } from '../src/engine/types';

const args = process.argv.slice(2);
const json = args.includes('--json');
const quiet = args.includes('--quiet');
const outIdx = args.indexOf('--out');
const outFile = outIdx >= 0 ? args[outIdx + 1] : undefined;
const files = args.filter(
  (a, i) => !a.startsWith('--') && !(outIdx >= 0 && i === outIdx + 1),
);

if (files.length === 0 || (outIdx >= 0 && (!outFile || outFile.startsWith('--'))) || (outFile && files.length !== 1)) {
  console.error('Usage: npm run scan -- <file.jar> [...] [--json] [--out report.json]');
  if (outFile && files.length > 1) console.error('--out requires exactly one input file.');
  process.exit(2);
}

const useColor = !json && process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code: string, s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = (s: string) => c('1', s);
const dim = (s: string) => c('2', s);

const VERDICT_COLOR: Record<Verdict, string> = {
  malicious: '91',
  suspicious: '93',
  clean: '92',
};

const SEV_COLOR: Record<Severity, string> = {
  critical: '91',
  high: '38;5;208',
  medium: '93',
  low: '96',
  info: '92',
};

const SEV_LABEL: Record<Severity, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
};

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} kB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function printReport(report: Report): void {
  const vc = VERDICT_COLOR[report.verdict];
  console.log('');
  console.log(`${bold(c(vc, report.headline))}  ${dim(`· score ${report.score}/100`)}`);
  console.log(dim('─'.repeat(76)));
  console.log(`${bold(report.fileName)}  ${dim(`(${formatBytes(report.size)}, ${report.stats.scanMs} ms)`)}`);
  console.log(dim(`SHA-256 ${report.sha256}`));
  console.log(report.summary);

  if (report.manifest) {
    const m = report.manifest;
    const bits = [
      m.name && `name: ${m.name}`,
      m.id && `id: ${m.id}`,
      m.version && `version: ${m.version}`,
      m.environment && `environment: ${m.environment}`,
      m.entrypoint && `entrypoint: ${m.entrypoint}`,
      m.mainClass && `Main-Class: ${m.mainClass}`,
    ].filter(Boolean);
    if (bits.length) console.log(`\n${bold('Manifest:')} ${bits.join(' · ')}`);
  }

  console.log(
    `\n${bold('Statistics:')} ${report.stats.entries} files · ${report.stats.classes} classes · ` +
      `${report.stats.i2cTotal}× i2c · ${report.stats.obfuscatedClasses} obf. classes · ` +
      `max entropy ${report.stats.maxEntropy.toFixed(2)} · ${report.stats.urlCount} URLs`,
  );

  if (report.findings.length > 0) {
    console.log(`\n${bold(`Findings (${report.findings.length}):`)}`);
    report.findings.forEach((f, i) => {
      const sev = c(SEV_COLOR[f.severity], `[${SEV_LABEL[f.severity]}]`);
      console.log(`  ${String(i + 1).padStart(2)}. ${sev} ${bold(f.title)} ${dim(`(+${f.weight} pts · ${f.category})`)}`);
      for (const ev of f.evidence) {
        console.log(dim(`      › ${ev}`));
      }
    });
  } else {
    console.log(`\n${c('92', 'No findings.')}`);
  }

  if (report.iocs.length > 0) {
    console.log(`\n${bold(`IoC (${report.iocs.length}):`)}`);
    for (const ioc of report.iocs.slice(0, 40)) {
      const known = ioc.known ? c('91', ' [KNOWN]') : '';
      const note = ioc.note ? dim(` – ${ioc.note}`) : '';
      console.log(`  ${dim(ioc.type.padEnd(9))} ${ioc.value}${known}${note}`);
    }
    if (report.iocs.length > 40) console.log(dim(`  … and ${report.iocs.length - 40} more`));
  }
  console.log('');
}

let exitCode = 0;
for (const file of files) {
  try {
    const data = await readFile(file);
    const report = await scanJar(new Uint8Array(data.buffer, data.byteOffset, data.byteLength), basename(file));
    if (report.error) {
      throw new Error(report.error);
    }
    if (outFile) {
      await writeFile(outFile, JSON.stringify(report, null, 2), 'utf8');
      if (!quiet && !json) console.log(dim(`Report saved to ${outFile}`));
    }
    if (json && !outFile) {
      const text = JSON.stringify(report, null, 2);
      console.log(text);
    } else if (!json && !quiet) {
      printReport(report);
    }
    if (report.verdict === 'malicious' && exitCode === 0) exitCode = 1;
  } catch (e) {
    console.error(`Error in ${file}: ${e instanceof Error ? e.message : String(e)}`);
    exitCode = 2;
  }
}

process.exit(exitCode);
