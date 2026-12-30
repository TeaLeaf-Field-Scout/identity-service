const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync, readdirSync } = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const manifest = require('../identity.migrations.json');
const journal = require('../drizzle/meta/_journal.json');
assert.equal(journal.dialect, 'postgresql');
assert.equal(manifest.length, 18);
assert.equal(journal.entries.length, manifest.length);
const files = readdirSync(path.join(root, 'drizzle'))
  .filter((f) => f.endsWith('.sql'))
  .sort();
const snapshotFiles = readdirSync(path.join(root, 'drizzle', 'meta'))
  .filter((f) => /^\d{4}_snapshot\.json$/.test(f))
  .sort();
assert.deepEqual(
  files,
  manifest.map((m) => m.file),
);
assert.deepEqual(
  snapshotFiles,
  manifest.map((_, index) => `${String(index).padStart(4, '0')}_snapshot.json`),
);
let previousSnapshot;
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
  const snapshot = require(
    path.join(root, 'drizzle', 'meta', snapshotFiles[i]),
  );
  assert.equal(snapshot.version, entry.version);
  assert.equal(snapshot.dialect, journal.dialect);
  if (previousSnapshot) assert.equal(snapshot.prevId, previousSnapshot.id);
  previousSnapshot = snapshot;
}
console.log(
  'Verified eighteen PostgreSQL migrations, journal order, and snapshot chain.',
);
