import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile, rm, chmod, symlink, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { CentralSecurityPolicy, requiredControls, sha256 } from '../src/security/policy.js';
import { Accounts, validateAccounts } from '../src/security/accounts.js';
import { LocalDocumentStore } from '../src/storage/local.js';
import { StoreConflict } from '../src/storage/contracts.js';
import { emptyWorkspace, workspace } from '../src/model.js';
import { DataFormService } from '../src/service.js';
import { createDataFormMcpServer } from '../src/mcp-server.js';
import { createDataFormHandler } from '../src/http-server.js';
import { ReportingOutbox } from '../src/reporting-outbox.js';
import { approvalProof, verifyApproval } from '../src/host-runtime.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execute = promisify(execFile);
async function fixture(origin = 'http://127.0.0.1:8787') {
  const root = await mkdtemp(join(tmpdir(), 'data-form-runtime-')); await chmod(root, 0o700);
  const workspaceId = randomUUID();
  const policyData = { moduleId: 'AR-NETSEC-01', revision: '1.0', requiredControls: [...requiredControls], workspaceId,
    publicOrigin: origin, publicForms: true, maxSubmissionsPerMinute: 10, hostTargets: [] };
  const text = JSON.stringify(policyData); const file = join(root, 'policy.json'); await writeFile(file, text, { mode: 0o600 });
  const policy = new CentralSecurityPolicy(file, sha256(text));
  const accounts = await Accounts.create(join(root, 'accounts'));
  const admin = await accounts.add({ name: 'Owner', role: 'admin', workspaceId });
  const editor = await accounts.add({ name: 'Editor', role: 'editor', workspaceId });
  const viewer = await accounts.add({ name: 'Viewer', role: 'viewer', workspaceId });
  const store = await LocalDocumentStore.create(join(root, 'workspace'), x => workspace.parse(x));
  await store.compareAndSwap(null, emptyWorkspace(workspaceId, 'Test workspace'));
  const service = new DataFormService(accounts, policy, async () => store, async () => store);
  const outbox = new ReportingOutbox(join(root, 'outbox'));
  return { root, workspaceId, policy, policyData, policyFile: file, accounts, admin, editor, viewer, store, service, outbox,
    close: () => rm(root, { recursive: true, force: true }) };
}
const schema = [{ id: 'message', label: 'Message', type: 'text' as const, required: true }];
async function makeForm(fx: Awaited<ReturnType<typeof fixture>>, publish = false) {
  const plan = await fx.service.preview(fx.admin.token, { action: 'create_form', title: 'Contact', fields: schema });
  await fx.service.apply(fx.admin.token, plan.previewId, randomUUID(), plan.confirmationHash);
  if (publish) { const publishPlan = await fx.service.preview(fx.admin.token, { action: 'publish_form', formId: plan.entityId });
    await fx.service.apply(fx.admin.token, publishPlan.previewId, randomUUID(), publishPlan.confirmationHash); }
  return plan.entityId;
}

test('local store compare-and-swap rejects stale/create conflicts and symlink state', async () => {
  const fx = await fixture(); try {
    const a = await fx.store.read(); assert.ok(a);
    await assert.rejects(() => fx.store.compareAndSwap(null, a.data), StoreConflict);
    const b = await fx.store.compareAndSwap(a.revision, { ...a.data, name: 'Changed' });
    assert.notEqual(b, a.revision); await assert.rejects(() => fx.store.compareAndSwap(a.revision, a.data), StoreConflict);
    const other = await LocalDocumentStore.create(join(fx.root, 'other'), x => workspace.parse(x));
    await symlink(join(fx.root, 'workspace/state.json'), join(fx.root, 'other/state.json'));
    await assert.rejects(() => other.read());
  } finally { await fx.close(); }
});
test('overlapping store writers cannot overwrite one another', async () => {
  const fx = await fixture(); try { const a = await fx.store.read(); assert.ok(a);
    const outcomes = await Promise.allSettled([fx.store.compareAndSwap(a.revision, { ...a.data, name: 'A' }), fx.store.compareAndSwap(a.revision, { ...a.data, name: 'B' })]);
    assert.equal(outcomes.filter(x => x.status === 'fulfilled').length, 1);
  } finally { await fx.close(); }
});
test('central policy tamper, missing controls and non-TLS remote origins fail closed', async () => {
  const fx = await fixture(); try {
    const text = JSON.stringify({ ...fx.policyData, requiredControls: [] }); await writeFile(fx.policyFile, text, { mode: 0o600 });
    await assert.rejects(() => fx.service.identity(fx.admin.token));
    await assert.rejects(() => new CentralSecurityPolicy(fx.policyFile, sha256(text)).read());
    const remote = JSON.stringify({ ...fx.policyData, publicOrigin: 'http://example.test' }); await writeFile(fx.policyFile, remote);
    await assert.rejects(() => new CentralSecurityPolicy(fx.policyFile, sha256(remote)).read());
  } finally { await fx.close(); }
});
test('viewer writes and foreign-workspace identities are denied; editor cannot publish', async () => {
  const fx = await fixture(); try {
    await assert.rejects(() => fx.service.preview(fx.viewer.token, { action: 'create_form', title: 'No', fields: schema }));
    const stranger = await fx.accounts.add({ name: 'Foreign', role: 'admin', workspaceId: randomUUID() });
    await assert.rejects(() => fx.service.state(stranger.token));
    const id = await makeForm(fx);
    await assert.rejects(() => fx.service.preview(fx.editor.token, { action: 'publish_form', formId: id }));
    assert.equal((await fx.service.state(fx.viewer.token)).data.forms.length, 1);
  } finally { await fx.close(); }
});
test('confirmed schema changes bind actor/hash/revision and exact retries survive restart', async () => {
  const fx = await fixture(); try {
    const p = await fx.service.preview(fx.admin.token, { action: 'create_form', title: 'One', fields: schema }); const op = randomUUID();
    await assert.rejects(() => fx.service.apply(fx.editor.token, p.previewId, op, p.confirmationHash));
    await assert.rejects(() => fx.service.apply(fx.admin.token, p.previewId, op, '0'.repeat(64)));
    await fx.service.apply(fx.admin.token, p.previewId, op, p.confirmationHash);
    const restarted = new DataFormService(fx.accounts, fx.policy, async () => fx.store);
    assert.equal((await restarted.apply(fx.admin.token, p.previewId, op, p.confirmationHash)).replay, true);
    await assert.rejects(() => restarted.apply(fx.admin.token, randomUUID(), op, p.confirmationHash));
    assert.equal((await fx.store.read())?.data.forms.length, 1);
    assert.equal((await fx.store.read())?.data.audit.length, 1);
  } finally { await fx.close(); }
});
test('stale previews and revoked accounts cannot mutate', async () => {
  const fx = await fixture(); try {
    const p = await fx.service.preview(fx.editor.token, { action: 'create_form', title: 'Stale', fields: schema });
    await makeForm(fx); await assert.rejects(() => fx.service.apply(fx.editor.token, p.previewId, randomUUID(), p.confirmationHash));
    const next = await fx.service.preview(fx.editor.token, { action: 'create_form', title: 'Revoked', fields: schema });
    await fx.accounts.revoke(fx.editor.id);
    await assert.rejects(() => fx.service.apply(fx.editor.token, next.previewId, randomUUID(), next.confirmationHash));
    await assert.rejects(() => fx.accounts.revoke(fx.admin.id));
  } finally { await fx.close(); }
});
test('public forms accept only published bounded field data, deduplicate submissions and never change auth/schema', async () => {
  const fx = await fixture(); try {
    const id = await makeForm(fx); await assert.rejects(() => fx.service.publicForm(id));
    const p = await fx.service.preview(fx.admin.token, { action: 'publish_form', formId: id }); await fx.service.apply(fx.admin.token, p.previewId, randomUUID(), p.confirmationHash);
    const authBefore = await readFile(join(fx.root, 'accounts/state.json'), 'utf8'); const requestId = randomUUID();
    await assert.rejects(() => fx.service.submit(id, { message: 'X', role: 'admin' }, requestId));
    const first = await fx.service.submit(id, { message: '<script>not executable</script>' }, requestId);
    assert.deepEqual(await fx.service.submit(id, { message: '<script>not executable</script>' }, requestId), first);
    await assert.rejects(() => fx.service.submit(id, { message: 'Different' }, requestId));
    const data = (await fx.store.read())?.data; assert.equal(data?.items.length, 1); assert.equal(data?.forms.length, 1);
    assert.equal(data?.items[0]?.source, 'public_form'); assert.equal(await readFile(join(fx.root, 'accounts/state.json'), 'utf8'), authBefore);
  } finally { await fx.close(); }
});
test('revocation and downgrade are checked at apply time and auth changes are audited', async () => {
  const fx = await fixture(); try {
    const p = await fx.service.preview(fx.editor.token, { action: 'create_form', title: 'Pending', fields: schema });
    const store = await LocalDocumentStore.create(join(fx.root, 'accounts'), validateAccounts); const current = await store.read(); assert.ok(current);
    await store.compareAndSwap(current.revision, { ...current.data, accounts: current.data.accounts.map(a => a.id === fx.editor.id ? { ...a, role: 'viewer' as const } : a) });
    await assert.rejects(() => fx.service.apply(fx.editor.token, p.previewId, randomUUID(), p.confirmationHash));
    await fx.accounts.revoke(fx.viewer.id); assert.ok((await store.read())?.data.audit.some(a => a.action === 'account_revoked'));
  } finally { await fx.close(); }
});
test('actual MCP SDK lists and applies forms, rejects viewer writes and routes code proposals only to private inert outbox', async () => {
  const fx = await fixture(); const client = new Client({ name: 'runtime-test', version: '1' });
  const server = createDataFormMcpServer(fx.service, async () => fx.admin.token, { outbox: fx.outbox });
  const [a,b] = InMemoryTransport.createLinkedPair(); await server.connect(b); await client.connect(a);
  try {
    const tools = (await client.listTools()).tools.map(t => t.name); assert.ok(tools.includes('preview_change')); assert.ok(tools.includes('draft_auth_proposal'));
    const response = await client.callTool({ name: 'preview_change', arguments: { change: { action: 'create_form', title: 'MCP form', fields: schema } } });
    const content = response.content as Array<{text:string}>; const plan = JSON.parse(content[0].text);
    assert.notEqual((await client.callTool({ name: 'apply_change', arguments: { previewId: plan.previewId, operationId: randomUUID(), confirmationHash: plan.confirmationHash } })).isError, true);
    const proposed = { summary: 'Add reviewed scoped auth feature', sourceProposal: 'APP-MCP-ALIGN-D01', requirements: ['Preserve tenant checks'], files: [{ path: 'src/proposed.ts', content: 'export const proposed = true;' }], tests: ['Reject foreign tenant'], rollout: 'Review and deploy an isolated preview.', rollback: 'Revert the reviewed application patch.' };
    const draft = await client.callTool({ name: 'draft_auth_proposal', arguments: proposed }); assert.notEqual(draft.isError, true);
    const meta = JSON.parse((draft.content as Array<{text:string}>)[0].text); assert.equal(meta.execution, 'not_run');
    const saved = JSON.parse(await readFile(join(fx.root,'outbox',meta.id+'.json'),'utf8')); assert.equal(saved.status,'draft'); assert.equal(saved.proposal.files[0].content, proposed.files[0].content);
    assert.equal((await fx.store.read())?.data.forms.length, 1);
    assert.ok((await client.readResource({uri:'data-form://security'})).contents.length);
  } finally { await client.close(); await server.close(); await fx.close(); }
});
test('host approvals bind exact plan, operation, principal, action and expiry', () => {
  const key = randomBytes(32).toString('base64url');
  const plan = { id: randomUUID(), principalId: randomUUID(), securityRevision: '1', hostId: 'one', previousImage: 'old', targetImage: 'new', configRevision: 'cfg', rollbackCompatible:true,createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+60000).toISOString() };
  const operationId = randomUUID(); const proof = approvalProof(plan,operationId,plan.principalId,['update'],Date.now()+60000,key);
  const request = {plan,operationId,principalId:plan.principalId,action:'update' as const,proof};
  assert.equal(verifyApproval(request,key),true);
  assert.equal(verifyApproval({...request,operationId:randomUUID()},key),false);
  assert.equal(verifyApproval({...request,plan:{...plan,targetImage:'other'}},key),false);
  assert.equal(verifyApproval({...request,action:'rollback'},key),false);
  assert.equal(verifyApproval(request,''),false);
  assert.equal(verifyApproval({...request,proof:approvalProof(plan,operationId,plan.principalId,['update'],Date.now()-1,key)},key),false);
});

test('HTTP dashboard sessions, CSRF, public portal, real SDK HTTP transport and immediate revocation', async () => {
  let handler: ReturnType<typeof createDataFormHandler> | undefined;
  const http = createServer((req,res) => { if (!handler) {res.writeHead(503);res.end();} else void handler(req,res); });
  http.listen(0,'127.0.0.1'); await once(http,'listening'); const address=http.address(); assert.ok(address && typeof address !== 'string');
  const origin=`http://127.0.0.1:${address.port}`; const fx=await fixture(origin); handler=createDataFormHandler(fx.service,{outbox:fx.outbox});
  const api = (path: string, init: RequestInit = {}) => fetch(origin+path,init);
  let mcpClient: Client | undefined;
  try {
    assert.equal((await api('/api/workspace')).status,401);
    assert.equal((await api('/api/workspace',{headers:{Authorization:'Bearer '+fx.viewer.token,Origin:'https://evil.test'}})).status,403);
    const signed=await api('/session',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({credential:fx.admin.token})}); assert.equal(signed.status,200);
    const cookie=signed.headers.get('set-cookie')?.split(';')[0]; assert.ok(cookie); assert.match(signed.headers.get('set-cookie') ?? '',/HttpOnly/);
    const session=await signed.json() as {csrf:string};
    assert.equal((await api('/api/workspace',{headers:{Cookie:cookie}})).status,200);
    assert.equal((await api('/api/preview',{method:'POST',headers:{Cookie:cookie,Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({action:'create_form',title:'No CSRF',fields:schema})})).status,403);
    const preview=await api('/api/preview',{method:'POST',headers:{Cookie:cookie,Origin:origin,'X-CSRF-Token':session.csrf,'Content-Type':'application/json'},body:JSON.stringify({action:'create_form',title:'<script>alert(1)</script>',fields:schema})}); assert.equal(preview.status,200);
    const plan=await preview.json() as {previewId:string;confirmationHash:string};
    const applied=await api('/api/apply',{method:'POST',headers:{Cookie:cookie,Origin:origin,'X-CSRF-Token':session.csrf,'Content-Type':'application/json'},body:JSON.stringify({...plan,operationId:randomUUID()})});
    // API strict shape intentionally excludes preview response metadata.
    assert.equal(applied.status,400);
    const actual=await api('/api/apply',{method:'POST',headers:{Cookie:cookie,Origin:origin,'X-CSRF-Token':session.csrf,'Content-Type':'application/json'},body:JSON.stringify({previewId:plan.previewId,confirmationHash:plan.confirmationHash,operationId:randomUUID()})}); assert.equal(actual.status,200);
    const formId=(await actual.json() as {entityId:string}).entityId;
    const publish=await fx.service.preview(fx.admin.token,{action:'publish_form',formId}); await fx.service.apply(fx.admin.token,publish.previewId,randomUUID(),publish.confirmationHash);
    const html=await (await api('/f/'+formId)).text(); assert.ok(html.includes('&lt;script&gt;')); assert.ok(!html.includes('<script>alert'));
    const publicResult=await api('/api/public/forms/'+formId+'/submit',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({requestId:randomUUID(),values:{message:'Public'}})}); assert.equal(publicResult.status,201);
    assert.equal((await api('/api/public/forms/'+formId+'/submit',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({requestId:randomUUID(),values:{message:'X',role:'admin'}})})).status,400);
    mcpClient=new Client({name:'real-http-test',version:'1'});
    await mcpClient.connect(new StreamableHTTPClientTransport(new URL(origin+'/mcp'),{requestInit:{headers:{Authorization:'Bearer '+fx.viewer.token}}}));
    assert.ok((await mcpClient.listTools()).tools.some(t=>t.name==='list_forms'));
    assert.notEqual((await mcpClient.callTool({name:'list_forms',arguments:{}})).isError,true);
    assert.equal((await mcpClient.callTool({name:'preview_change',arguments:{change:{action:'create_form',title:'Denied',fields:schema}}})).isError,true);
    await fx.accounts.revoke(fx.viewer.id);
    const revokedClient = mcpClient; await assert.rejects(()=>revokedClient.callTool({name:'list_forms',arguments:{}}));
    assert.equal((await api('/api/workspace',{headers:{Authorization:'Bearer '+fx.viewer.token}})).status,401);
    assert.equal((await api('/api/preview',{method:'POST',headers:{Authorization:'Bearer '+fx.editor.token,'Content-Type':'application/json'},body:' '.repeat(65537)})).status,413);
  } finally { await mcpClient?.close().catch(()=>undefined); http.closeAllConnections(); await new Promise<void>(resolve=>http.close(()=>resolve())); await fx.close(); }
});
test('built CLI initializes private state and actual stdio MCP reads it without private app dependencies', async () => {
  const fx=await fixture(); const directory=join(fx.root,'cli-state'); let client:Client|undefined;
  try {
    const digest=sha256(await readFile(fx.policyFile,'utf8'));
    const result=await execute(process.execPath,['dist/cli.js','init','--directory',directory,'--policy',fx.policyFile,'--policy-sha256',digest]);
    assert.ok(JSON.parse(result.stdout).initialized); assert.ok(!result.stdout.includes(fx.admin.token));
    client=new Client({name:'real-stdio',version:'1'});
    await client.connect(new StdioClientTransport({command:process.execPath,args:['dist/cli.js','stdio','--config',join(directory,'config.json')],stderr:'pipe'}));
    const tools=await client.listTools(); assert.ok(tools.tools.some(t=>t.name==='list_forms'));
    assert.notEqual((await client.callTool({name:'connection_status',arguments:{}})).isError,true);
    assert.equal((await client.callTool({name:'query_items',arguments:{}})).isError,undefined);
  } finally { await client?.close(); await fx.close(); }
});


test('local OS-managed launch is single-use and preserves normal authenticated sessions', async () => {
  let handler: ReturnType<typeof createDataFormHandler> | undefined;
  const server=createServer((req,res)=>{if(handler)void handler(req,res);else{res.writeHead(503);res.end();}});
  server.listen(0,'127.0.0.1');await once(server,'listening');const address=server.address();assert.ok(address&&typeof address!=='string');
  const origin=`http://127.0.0.1:${address.port}`;const fx=await fixture(origin);const code=randomBytes(32).toString('base64url');
  handler=createDataFormHandler(fx.service,{localLaunch:{codeHash:sha256(code),credential:fx.viewer.token,expiresAt:Date.now()+60000}});
  try {
    assert.equal((await fetch(origin+'/local?code='+randomBytes(32).toString('base64url'),{redirect:'manual'})).status,403);
    const response=await fetch(origin+'/local?code='+code,{redirect:'manual'});assert.equal(response.status,303);
    const cookie=response.headers.get('set-cookie')?.split(';')[0];assert.ok(cookie);
    assert.equal((await fetch(origin+'/api/workspace',{headers:{Cookie:cookie}})).status,200);
    assert.equal((await fetch(origin+'/local?code='+code,{redirect:'manual'})).status,403);
    await fx.accounts.revoke(fx.viewer.id);
    assert.equal((await fetch(origin+'/api/workspace',{headers:{Cookie:cookie}})).status,401);
  } finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));await fx.close();}
});
test('publishing boundary survives editor edits and reserved field IDs/required consent are rejected', async () => {
  const fx=await fixture();try{
    const id=await makeForm(fx,true);
    await assert.rejects(()=>fx.service.preview(fx.editor.token,{action:'edit_form',formId:id,title:'Changed public content'}));
    await assert.rejects(()=>fx.service.preview(fx.admin.token,{action:'create_form',title:'Reserved',fields:[{id:'constructor',label:'Bad',type:'text',required:false}]}));
    const create=await fx.service.preview(fx.admin.token,{action:'create_form',title:'Consent',fields:[{id:'consent',label:'Consent',type:'checkbox',required:true}]});
    await fx.service.apply(fx.admin.token,create.previewId,randomUUID(),create.confirmationHash);
    const publish=await fx.service.preview(fx.admin.token,{action:'publish_form',formId:create.entityId});await fx.service.apply(fx.admin.token,publish.previewId,randomUUID(),publish.confirmationHash);
    await assert.rejects(()=>fx.service.submit(create.entityId,{consent:false}));
    assert.ok((await fx.service.submit(create.entityId,{consent:true})).submissionId);
  }finally{await fx.close();}
});
test('policy-create makes a valid private central reference and never overwrites it', async()=>{
  const fx=await fixture();try{
    const output=join(fx.root,'new-policy.json');const args=['dist/cli.js','policy-create','--policy-output',output,'--public-origin','http://127.0.0.1:8787'];
    const result=JSON.parse((await execute(process.execPath,args)).stdout);
    assert.equal((await new CentralSecurityPolicy(output,result.policySha256).read()).moduleId,'AR-NETSEC-01');
    await assert.rejects(()=>execute(process.execPath,args));
  }finally{await fx.close();}
});

test('concurrent local launch redemption issues at most one session', async () => {
  const code = randomBytes(32).toString('base64url'); let identities = 0;
  const fakeService = { policy: { read: async () => ({ publicOrigin: 'http://127.0.0.1:8787' }) },
    identity: async () => { identities++; await new Promise(resolve => setTimeout(resolve, 25)); return {}; } };
  const handler = createDataFormHandler(fakeService as unknown as DataFormService,
    { localLaunch: { codeHash: sha256(code), credential: 'fixture', expiresAt: Date.now() + 60000 } });
  function response() { return { headersSent: false, status: 0,
    setHeader() {}, writeHead(status: number) { this.status = status; this.headersSent = true; }, end() {} }; }
  const request = { method: 'GET', url: '/local?code=' + code, headers: { host: '127.0.0.1:8787' }, socket: { remoteAddress: '127.0.0.1' } };
  const first = response(), second = response();
  await Promise.all([handler(request as unknown as import('node:http').IncomingMessage, first as unknown as import('node:http').ServerResponse),
    handler(request as unknown as import('node:http').IncomingMessage, second as unknown as import('node:http').ServerResponse)]);
  assert.deepEqual([first.status, second.status].sort(), [303, 403]);
  assert.equal(identities, 1);
});

test('initialization preserves its existing pinned policy through a trusted parent-path alias', async () => {
  const fx = await fixture();
  try {
    const base = join(fx.root, 'real-base'); const directory = join(base, 'state');
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const alias = join(fx.root, 'parent-alias'); await symlink(base, alias, 'dir');
    const bytes = await readFile(fx.policyFile, 'utf8');
    await writeFile(join(directory, 'security-policy.json'), bytes, { mode: 0o600 });
    const aliased = join(alias, 'state');
    const result = JSON.parse((await execute(process.execPath, ['dist/cli.js', 'init', '--directory', aliased,
      '--policy', join(aliased, 'security-policy.json'), '--policy-sha256', sha256(bytes)])).stdout);
    assert.equal(result.initialized, true);
    assert.equal(await readFile(join(directory, 'security-policy.json'), 'utf8'), bytes);
  } finally { await fx.close(); }
});
