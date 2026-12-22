import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isNodeVersion, nodeNotice } from '../cli/node-notice.ts';

test('the runtime notice names every Node 26 release without the JSON.parse fix, and no other', () => {
  const vulnerable = ['v26.0.0', 'v26.11.0', 'v26.14.9', 'v26.15.0', 'v26.15.1-rc.1', 'v26.15.1-rc-1'];
  const fixed = ['v26.15.1', 'v26.15.2', 'v26.16.0', 'v26.16.0-nightly20261222'];
  const otherLines = ['v24.0.0', 'v24.19.0', 'v25.9.0', 'v27.0.0'];
  for (const version of vulnerable) assert.match(nodeNotice(version) ?? '', /CVE-2026-143945.*26\.15\.1 or later/, version);
  for (const version of [...fixed, ...otherLines]) assert.equal(nodeNotice(version), undefined, version);
});

test('a text that is not a version gets no notice and is not printed', () => {
  for (const text of ['', 'v26', '26.15', 'v26.15.0\u001b[2J', 'v26.15.0\n', 'x v26.15.0', `v26.15.0-${'a'.repeat(100)}`]) {
    assert.equal(isNodeVersion(text), false, JSON.stringify(text));
    assert.equal(nodeNotice(text), undefined, JSON.stringify(text));
  }
  assert.equal(isNodeVersion(26), false);
  assert.equal(isNodeVersion('v24.19.0'), true);
});
