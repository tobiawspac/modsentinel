import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compare, readExamples, remember, STORAGE_KEY } from '../src/learning';
import type { Report } from '../src/engine/types';

const report = (hash: string, value: string) => ({ sha256: hash.repeat(64), iocs: [{ type: 'domain', value }] }) as Report;

test('learning distinguishes exact labels and shared malicious indicators', () => {
  const first = report('a', 'example.com');
  const second = report('b', 'example.com');
  let examples = remember([], first, 'malicious');
  assert.equal(compare(examples, first).exact?.label, 'malicious');
  assert.deepEqual(compare(examples, second).shared, ['domain: example.com']);
  examples = remember(examples, first, 'safe');
  assert.equal(examples.length, 1);
  assert.deepEqual(compare(examples, second).shared, []);
});

test('invalid saved data is ignored', () => {
  const storage = { getItem: (key: string) => key === STORAGE_KEY ? '{bad' : null } as Storage;
  assert.deepEqual(readExamples(storage), []);
});
