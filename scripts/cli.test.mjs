import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { zipSync, strToU8 } from 'fflate';

test('CLI validates output options and writes quiet reports', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'modsentinel-test-'));
  try {
    const jar = join(dir, 'sample.jar');
    const output = join(dir, 'report.json');
    await writeFile(jar, zipSync({ 'test.txt': strToU8('hello') }));
    const run = (...args) => spawnSync(process.execPath, ['--import', 'tsx', 'scripts/scan.ts', ...args], { encoding: 'utf8' });
    const quiet = run(jar, '--quiet', '--out', output);
    assert.equal(quiet.status, 0, quiet.stderr);
    assert.equal(quiet.stdout, '');
    assert.equal(JSON.parse(await readFile(output, 'utf8')).fileName, 'sample.jar');
    assert.equal(run(jar, '--out').status, 2);
    assert.equal(run(jar, jar, '--out', output).status, 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('a later malicious result does not hide an earlier error', async (t) => {
  const sample = 'C:/Users/Administrator/minecraft-injector-dev/uploads/krypton-5.5-1.21.11.jar';
  try { await readFile(sample); } catch { t.skip('Malicious regression sample is unavailable'); return; }
  const result = spawnSync(process.execPath, ['--import', 'tsx', 'scripts/scan.ts', 'missing-test-file.jar', sample, '--quiet'], { encoding: 'utf8' });
  assert.equal(result.status, 2, result.stderr);
});
