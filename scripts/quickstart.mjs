// Explicit operator command; preserves existing runtime state and never deploys.
import { mkdir, readFile, stat } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
const run = promisify(execFile);
const root = resolve(process.argv[2] ?? 'data-form-state');
await mkdir(root, { recursive: true, mode: 0o700 });
const config = join(root, 'config.json');
try { await stat(config); }
catch (e) {
  if (e.code !== 'ENOENT') throw e;
  const policyFile = join(root, 'security-policy.json');
  const receipt = JSON.parse((await run(process.execPath, ['dist/cli.js', 'policy-create', '--policy-output', policyFile, '--public-origin', 'http://127.0.0.1:8787'])).stdout);
  await run(process.execPath, ['dist/cli.js', 'init', '--directory', root, '--policy', policyFile, '--policy-sha256', receipt.policySha256]);
}
const launch = join(root, `launch-${randomUUID()}.url`);
const child = spawn(process.execPath, ['dist/cli.js', 'serve', '--config', config, '--local-open', '--launch-file', launch], { stdio: 'inherit' });
for (let i = 0; i < 100; i++) {
  try {
    const url = (await readFile(launch, 'utf8')).trim();
    process.stdout.write(process.stdout.isTTY ? `Open the one-use private dashboard link: ${url}\n` : `Private launch URL saved in ${launch}\n`);
    break;
  } catch { await new Promise(resolve => setTimeout(resolve, 50)); }
}
process.once('SIGINT', () => child.kill('SIGINT'));
process.once('SIGTERM', () => child.kill('SIGTERM'));
child.once('exit', code => { process.exitCode = code ?? 1; });
