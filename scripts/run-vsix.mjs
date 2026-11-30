// Packages the extension as a .vsix (production build), installs it in a throwaway VS Code
// instance and opens that instance. Like --profile-temp, but with the packaged extension
// instead of the development build, so startup can be measured as users will see it.
//
// Usage: node scripts/run-vsix.mjs [folder to open]
//
// The instance has its own user data and extensions directories, wiped on every run, so
// none of your other extensions (e.g. the original SFTP extension) load in it.
import { execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const base = path.join(os.tmpdir(), 'krisl-sftp-vsix-test');
const vsix = path.join(base, 'krisl-sftp.vsix');
const userDataDir = path.join(base, 'user-data');
const extensionsDir = path.join(base, 'extensions');
const folder = process.argv[2];
const isWindows = process.platform === 'win32';

// When this runs from VS Code's terminal or debugger, these variables would make `code`
// hand the request to the running VS Code (or attach the debugger to the CLI) instead of
// starting a separate instance.
const env = { ...process.env };
for (const key of Object.keys(env)) {
  if (key.startsWith('VSCODE_') || key.startsWith('ELECTRON_') || key === 'NODE_OPTIONS') {
    delete env[key];
  }
}

const run = (cmd, args) => execFileSync(cmd, args, { cwd: root, env, stdio: 'inherit', shell: isWindows });

fs.rmSync(base, { recursive: true, force: true });
fs.mkdirSync(base, { recursive: true });

console.log('> Packaging (production build)');
run('npx', ['vsce', 'package', '--out', vsix]);

const dirs = ['--user-data-dir', userDataDir, '--extensions-dir', extensionsDir];
console.log(`> Installing into ${base}`);
run('code', [...dirs, '--install-extension', vsix]);

console.log(`> Opening ${folder || 'a new window'}`);
const child = spawn('code', [...dirs, '--new-window', ...(folder ? [folder] : [])], {
  env,
  detached: true,
  stdio: 'ignore',
  shell: isWindows,
});
child.unref();
