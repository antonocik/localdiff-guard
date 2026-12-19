import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseUnifiedDiff } from '../dist/index.js';

const PATCH = `diff --git a/src/a.ts b/src/a.ts
index 1111111..2222222 100644
--- a/src/a.ts
+++ b/src/a.ts
@@ -1,0 +2,2 @@
+line two
+line three
@@ -10 +12 @@
-old
+new
diff --git a/new.txt b/new.txt
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+hello
diff --git a/gone.ts b/gone.ts
deleted file mode 100644
index 4444444..0000000
--- a/gone.ts
+++ /dev/null
@@ -1,2 +0,0 @@
-a
-b
diff --git a/old-name.ts b/new-name.ts
similarity index 90%
rename from old-name.ts
rename to new-name.ts
diff --git a/assets/logo.png b/assets/logo.png
index 5555555..6666666 100644
Binary files a/assets/logo.png and b/assets/logo.png differ
`;

test('parses added line numbers across hunks', () => {
  const files = parseUnifiedDiff(PATCH);
  const first = files[0];
  assert.equal(first.path, 'src/a.ts');
  assert.equal(first.status, 'modified');
  assert.deepEqual(first.addedLines, [
    { line: 2, text: 'line two' },
    { line: 3, text: 'line three' },
    { line: 12, text: 'new' },
  ]);
  assert.equal(first.addedCount, 3);
  assert.equal(first.removedCount, 1);
});

test('detects added, deleted, renamed and binary files', () => {
  const files = parseUnifiedDiff(PATCH);
  const byPath = new Map(files.map((file) => [file.path, file]));

  assert.equal(byPath.get('new.txt').status, 'added');
  assert.equal(byPath.get('new.txt').addedLines[0].text, 'hello');

  assert.equal(byPath.get('gone.ts').status, 'deleted');
  assert.equal(byPath.get('gone.ts').addedCount, 0);

  assert.equal(byPath.get('new-name.ts').status, 'renamed');
  assert.equal(byPath.get('new-name.ts').oldPath, 'old-name.ts');

  assert.equal(byPath.get('assets/logo.png').status, 'binary');
  assert.equal(byPath.get('assets/logo.png').addedCount, 0);
});

test('ignores the no-newline marker and keeps quoted paths usable', () => {
  const patch = `diff --git "a/weird name.txt" "b/weird name.txt"
new file mode 100644
--- /dev/null
+++ "b/weird name.txt"
@@ -0,0 +1 @@
+content
\\ No newline at end of file
`;
  const files = parseUnifiedDiff(patch);
  assert.equal(files.length, 1);
  assert.equal(files[0].path, 'weird name.txt');
  assert.equal(files[0].addedCount, 1);
});

test('returns an empty list for an empty patch', () => {
  assert.deepEqual(parseUnifiedDiff(''), []);
});
