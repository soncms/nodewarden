// Expand paths here rather than relying on shell globs or POSIX env syntax.
const { readdirSync } = require('node:fs');
const { join, resolve } = require('node:path');
const { spawnSync } = require('node:child_process');
const root = resolve(__dirname, '..');
const tests = readdirSync(__dirname).filter(name => /\.test\.(?:ts|mjs)$/.test(name)).sort();
const result = spawnSync(process.execPath, [
  '--import', 'tsx', '--import', './scripts/offline-workers-loader.mjs', '--test',
  ...tests.map(name => join('scripts', name)),
], { cwd: root, stdio: 'inherit', env: { ...process.env, TSX_TSCONFIG_PATH: join(root, 'webapp', 'tsconfig.json') } });
if (result.error) console.error(result.error.message);
process.exitCode = result.status ?? 1;
