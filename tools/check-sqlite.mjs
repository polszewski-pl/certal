import assert from 'node:assert/strict';
import sqlite from 'node:sqlite';

// Node 24 exposes the Sync names. Node 26.11 introduced the shorter names.
// Keep testing the old imports while Node 24 remains the minimum runtime.
const [major, minor] = process.versions.node.split('.').map(Number);
const pairs = [['DatabaseSync','StatementSync']];
if (major > 26 || (major === 26 && minor >= 11) || sqlite.Database || sqlite.Statement) {
  pairs.push(['Database','Statement']);
}
for (const [database, statement] of pairs) {
  assert.equal(typeof sqlite[database], 'function', database);
  assert.equal(typeof sqlite[statement], 'function', statement);
  const db = new sqlite[database](':memory:');
  try {
    const query = db.prepare('SELECT ? AS value');
    assert.ok(query instanceof sqlite[statement]);
    assert.equal(query.get(42).value, 42);
    console.log(process.version, database, statement, 'OK');
  } finally {
    db.close();
  }
}
