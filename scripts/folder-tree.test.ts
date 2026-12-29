import assert from 'node:assert/strict';
import test from 'node:test';
import { buildFolderTree, flattenFolderTree } from '../webapp/src/lib/folder-tree';

test('preserves duplicate and orphaned folders; collapsing a parent hides only its descendants', () => {
  const roots = buildFolderTree(['home', 'home', 'home/work', 'home/work/a', 'missing/child'].map((decName, index) => ({
    id: String(index), name: 'encrypted', decName,
  })));
  assert.deepEqual(flattenFolderTree(roots, new Set()).map(r => [r.folder.id, r.label, r.depth]), [
    ['0', 'home', 0], ['2', 'work', 1], ['3', 'a', 2], ['1', 'home', 0], ['4', 'missing/child', 0],
  ]);
  assert.deepEqual(flattenFolderTree(roots, new Set(['0'])).map(r => r.folder.id), ['0', '1', '4']);
});
