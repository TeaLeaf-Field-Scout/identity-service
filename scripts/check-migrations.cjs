const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync, readdirSync } = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const manifest = require('../identity.migrations.json');
const journal = require('../drizzle/meta/_journal.json');
assert.equal(journal.dialect, 'postgresql');
assert.equal(manifest.length, 7);
assert.equal(journal.entries.length, manifest.length);
const files = readdirSync(path.join(root, 'drizzle'))
  .filter((f) => f.endsWith('.sql'))
  .sort();
assert.deepEqual(
  files,
  manifest.map((m) => m.file),
);
for (const [i, migration] of manifest.entries()) {
  const entry = journal.entries[i];
  assert.equal(entry.idx, i);
  assert.equal(entry.tag + '.sql', migration.file);
  assert.equal(entry.when, migration.when);
  const bytes = readFileSync(path.join(root, 'drizzle', migration.file));
  assert.equal(
    createHash('sha256').update(bytes).digest('hex'),
    migration.sha256,
    migration.file,
  );
}
console.log('Verified seven PostgreSQL migration hashes and journal order.');
