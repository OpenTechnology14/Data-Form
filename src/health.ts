/** Container liveness only; host-update acceptance also probes auth/data/forms. */
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { request as http } from 'node:http';
import { request as https } from 'node:https';
import { runtimeConfig } from './runtime.js';
import { CentralSecurityPolicy } from './security/policy.js';
async function check() {
  const configFile = resolve(process.env.DATA_FORM_CONFIG ?? '/var/lib/data-form/config.json');
  const config = runtimeConfig.parse(JSON.parse(await readFile(configFile, 'utf8')) as unknown);
  const policy = await new CentralSecurityPolicy(resolve(dirname(configFile), config.securityPolicyFile), config.securityPolicySha256).read();
  const origin = new URL(policy.publicOrigin);
  await new Promise<void>((resolve, reject) => {
    const request = origin.protocol === 'https:' ? https : http;
    const req = request({ hostname: config.server.bind === '::1' ? '::1' : '127.0.0.1', servername: origin.hostname,
      port: config.server.port, path: '/healthz', headers: { Host: origin.host }, timeout: 6000 }, res => {
      let content = ''; res.setEncoding('utf8');
      res.on('data', chunk => { content += chunk; if (content.length > 16384) req.destroy(); });
      res.on('end', () => { try { const data = JSON.parse(content); if (res.statusCode !== 200 || data.securityModule !== 'AR-NETSEC-01' || data.status !== 'process_ready') throw new Error('Not ready'); resolve(); } catch { reject(new Error('Unhealthy')); } });
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy()); req.on('error', reject); req.end();
  });
}
check().catch(() => { process.exitCode = 1; });
