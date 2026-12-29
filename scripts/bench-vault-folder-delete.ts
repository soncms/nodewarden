// Local SQLite comparison only: no Worker network, account or D1 credentials.
// Run: node --import tsx --import ./scripts/offline-workers-loader.mjs scripts/bench-vault-folder-delete.ts
import { DatabaseSync } from 'node:sqlite';
import { performance } from 'node:perf_hooks';
import { createSqliteD1 } from './helpers/sqlite-d1';
import { StorageService } from '../src/services/storage';

const sql = new DatabaseSync(':memory:');
sql.exec(`CREATE TABLE folders(id TEXT PRIMARY KEY,user_id TEXT,name TEXT,created_at TEXT,updated_at TEXT);
  CREATE INDEX idx_folders_user_updated ON folders(user_id,updated_at);
  CREATE TABLE ciphers(id TEXT PRIMARY KEY,user_id TEXT,folder_id TEXT, data TEXT, updated_at TEXT);
  CREATE INDEX idx_ciphers_user_folder ON ciphers(user_id,folder_id);
  CREATE TABLE user_revisions(user_id TEXT PRIMARY KEY,revision_date TEXT);
  BEGIN;`);
const ids = Array.from({length:250}, (_,i) => 'folder-' + i);
const stamp = '2020-01-01T00:00:00.000Z';
const folder = sql.prepare('INSERT INTO folders VALUES(?,?,?,?,?)');
const cipher = sql.prepare('INSERT INTO ciphers VALUES(?,?,?,?,?)');
for (const id of ids) folder.run(id,'fixture','opaque',stamp,stamp);
for (let i=0;i<10000;i++) {
  const folderId = i % 4 === 0 ? ids[(i / 4) % ids.length] : null;
  cipher.run('cipher-' + i,'fixture',folderId,JSON.stringify({folderId,login:{uris:[]}}),stamp);
}
sql.exec('COMMIT');
const { db } = createSqliteD1(sql);
const batch = db.batch.bind(db);
let writeStatements = 0;
db.batch = (statements) => { writeStatements = statements.length; return batch(statements); };
const storage = new StorageService(db);
const timings:number[] = [];
for (let i=0;i<10;i++) {
  sql.exec('BEGIN');
  const start = performance.now();
  await storage.bulkDeleteFolders(ids,'fixture');
  if (i > 0) timings.push(performance.now() - start);
  sql.exec('ROLLBACK');
}
timings.sort((a,b)=>a-b);
console.log(JSON.stringify({environment:'in-memory SQLite, one warm-up, nine samples',ciphers:10000,folders:250,
  affectedCiphers:2500,batchWriteStatements:writeStatements,p50Ms:+timings[4].toFixed(2),minMs:+timings[0].toFixed(2),maxMs:+timings[8].toFixed(2)}));
sql.close();
