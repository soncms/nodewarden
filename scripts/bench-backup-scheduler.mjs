// node --import tsx scripts/bench-backup-scheduler.mjs [path-to-checkout]
// Run once for each checkout on the same machine. This measures scheduling CPU,
// not remote backup latency, Workers request time, or throughput in production.
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const root = resolve(process.argv[2] || '.');
const load = (file) => import(pathToFileURL(resolve(root,file)).href);
const { isBackupDueNow } = await load('src/services/backup-config.ts');
const { createBackupDestinationRecord } = await load('shared/backup-schema.ts');
const zones = ['UTC','Asia/Ho_Chi_Minh','America/New_York','Europe/Berlin'];
const dests = zones.map(z => {
  const d = createBackupDestinationRecord('s3',1);
  d.schedule.enabled = true;
  d.schedule.timezone = z;
  return d;
});
const now = new Date('2026-03-10T12:01:00Z');
const samples = [];
for (let i=0; i<9; i++) {
  const t = performance.now();
  for (let j=0; j<240; j++) isBackupDueNow(dests[j%zones.length],now);
  if (i>=2) samples.push(performance.now()-t);
}
samples.sort((a,b)=>a-b);
console.log(JSON.stringify({checksPerSample:240,samples:7,medianMs:samples[3],minMs:samples[0],maxMs:samples[6]}));
