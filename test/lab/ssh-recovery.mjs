// Disposable integration lab. Requires Docker, OpenSSH, Node, a built plugin,
// an installed znvault CLI, and a Vault source checkout with installed deps.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, isAbsolute, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const vaultSource = process.env.ARCHON_RECOVERY_LAB_VAULT_SRC;
assert(vaultSource && isAbsolute(vaultSource), 'Set ARCHON_RECOVERY_LAB_VAULT_SRC to a local Vault checkout with dependencies.');
const plugin = resolve('dist/cli.js');
assert(existsSync(plugin), 'Run npm run build first.');
const root = mkdtempSync(join(tmpdir(), 'archon-ssh-lab-'));
const name = 'archon-ssh-lab-' + randomBytes(5).toString('hex');
const cli = process.env.ARCHON_RECOVERY_LAB_CLI || 'znvault';
const context = run('docker', ['context', 'show']).trim();
const docker = (args, opts) => run('docker', ['--context', context, ...args], opts);
const containers = [];
const runtimeBefore = new Set(readdirSync('/tmp').filter((name) => name.startsWith('znvault-ssh-recovery-')));
const processes = [];
const env = { PATH: process.env.PATH, HOME: process.env.HOME, TERM: 'dumb', CI: '1',
  ZNVAULT_NO_UPDATE_CHECK: '1', ZNVAULT_CONFIG_DIR: root,
  NODE_EXTRA_CA_CERTS: join(root, 'tls.pem') };
const sshd = name + '-sshd';
const db = name + '-db';

function run(file, args, { input, fail, environment = process.env } = {}) {
  const result = spawnSync(file, args, { input, env: environment, encoding: 'utf8', timeout: 90_000 });
  if (result.error) throw new Error(`${basename(file)} could not run: ${result.error.code}`);
  const output = result.stdout + result.stderr;
  if (fail) {
    assert(result.status !== 0 && fail.test(output), `Expected controlled failure for ${basename(file)}: ${output.slice(-800)}`);
  } else {
    assert.equal(result.status, 0, `${basename(file)} failed: ${output.slice(-800)}`);
  }
  return result.stdout;
}

function launchContainer(id, args) {
  const exactId = docker(['run', '-d', '--name', id, '--label', 'archon.ssh-recovery.lab=' + name, ...args]).trim();
  containers.push({ id: exactId, name: id });
  console.log(`Lab container ${id} ${exactId}`);
}

async function until(probe) {
  for (let i = 0; i < 160; i += 1) {
    if (await Promise.resolve().then(probe).catch(() => false)) return;
    await delay(250);
  }
  throw new Error('A disposable lab service did not become ready.');
}

function port(container, internal) {
  return Number(docker(['port', container, String(internal)]).trim().split(':').at(-1));
}

function key(label) {
  const path = join(root, label);
  run('/usr/bin/ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', path]);
  return { path, pub: path + '.pub', text: readFileSync(path + '.pub', 'utf8').trim() };
}

function stage(name, listener, hostKey, site, id, vault) {
  const path = join(root, site + '-inventory.json');
  writeFileSync(path, JSON.stringify({ data: { id, name, sshPort: listener,
    managementAddress: '127.0.0.1', site: { code: site }, identity: { id: 4 } } }));
  const pin = run('/usr/bin/ssh-keygen', ['-lf', hostKey]).split(/\s+/u)[1];
  recovery('prepare', String(id), '--inventory', path, '--archon', 'https://archon.unavailable.invalid',
    '--account', 'rescue', '--host-key', hostKey, '--verified-fingerprint', pin, '--target-vault', vault);
}

function cliCommand(args, options) {
  return run(cli, ['--plain', ...args], { environment: env, ...options });
}

function recovery(...args) {
  const options = typeof args.at(-1) === 'object' ? args.pop() : undefined;
  return cliCommand(['archon', 'ssh-recovery', ...args], options);
}

function authKeys(...keys) {
  docker(['exec', '-i', sshd, 'sh', '-ec',
    'umask 077; cat >/run/lab/authorized_keys.new; chown rescue:rescue /run/lab/authorized_keys.new; mv /run/lab/authorized_keys.new /run/lab/authorized_keys'],
  { input: keys.map((k) => typeof k === 'string' ? k : k.text).join('\n') + '\n' });
}

async function freePort() {
  const server = createServer();
  await new Promise((ok, reject) => server.once('error', reject).listen(0, '127.0.0.1', ok));
  const result = server.address().port;
  await new Promise((ok) => server.close(ok));
  return result;
}

function route(base, method, path, body, token) {
  return new Promise((ok, reject) => {
    const req = request(new URL(path, base), { method, ca: readFileSync(env.NODE_EXTRA_CA_CERTS), timeout: 3000,
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    }, (res) => {
      let output = '';
      res.setEncoding('utf8');
      res.on('data', (data) => { output += data; });
      res.on('end', () => {
        try {
          ok({ status: res.statusCode, value: JSON.parse(output) });
        } catch {
          reject(new Error(`Invalid Vault response for ${method} ${path}`));
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('Vault request timed out')));
    req.on('error', reject);
    req.end(body === undefined ? undefined : JSON.stringify(body));
  });
}

async function api(base, method, path, body, token, expected = 200) {
  const { status, value } = await route(base, method, path, body, token);
  assert.equal(status, expected, `Vault ${method} ${path} reported ${value.code ?? value.error ?? status}`);
  return value;
}

function saveProfile(origin, login, who) {
  const credentials = login ? { accessToken: login.accessToken, refreshToken: login.refreshToken,
    expiresAt: Date.now() + 1800_000, userId: who.id, username: who.username, role: 'user', tenantId: 'lab' } : undefined;
  writeFileSync(join(root, 'config.json'), JSON.stringify({ activeProfile: 'custody',
    plugins: [{ path: plugin }], profiles: { custody: { url: origin, timeout: 3000, insecure: false, credentials } },
  }), { mode: 0o600 });
}

async function startVault() {
  const dbPassword = randomBytes(24).toString('hex');
  launchContainer(db, ['--tmpfs', '/var/lib/postgresql/data', '-p', '127.0.0.1::5432',
    '-e', 'POSTGRES_PASSWORD=' + dbPassword, 'postgres:16-alpine']);
  await until(() => docker(['exec', db, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres']));
  const vaultPort = await freePort();
  run('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', join(root, 'tls.key'), '-out', env.NODE_EXTRA_CA_CERTS]);
  const data = join(root, 'vault-data');
  const log = [];
  const child = spawn(process.execPath, ['--import', join(vaultSource, 'node_modules/tsx/dist/loader.mjs'),
    join(vaultSource, 'src/server.ts')], {
    cwd: root, stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: env.PATH, HOME: root, NODE_ENV: 'test', HOST: '127.0.0.1', PORT: String(vaultPort),
      DATABASE_URL: `postgres://postgres:${dbPassword}@127.0.0.1:${port(db, 5432)}/postgres`, PG_SSL: 'false',
      TSX_TSCONFIG_PATH: join(vaultSource, 'tsconfig.json'), DATA_DIR: data, HA_ENABLED: 'false', TLS_CERT: env.NODE_EXTRA_CA_CERTS, TLS_KEY: join(root, 'tls.key'),
      KMIP_ENABLED: 'false', LOG_LEVEL: 'error', TRUST_REQUIRE_CLIENT_CERT: 'false' },
  });
  const done = new Promise((ok) => { child.once('close', ok); child.once('error', ok); });
  processes.push({ child, done });
  console.log(`Lab Vault PID ${child.pid}, cwd ${root}`);
  child.stdout.on('data', (data) => log.push(String(data)));
  child.stderr.on('data', (data) => log.push(String(data)));
  const base = `https://127.0.0.1:${vaultPort}`;
  const bootstrap = join(data, 'INITIAL_CREDENTIALS.txt');
  try {
    await until(async () => existsSync(bootstrap) && (await route(base, 'GET', '/v1/health')).status === 200);
  } catch (error) {
    const codes = log.join('').match(/Cannot find (?:package|module) '[A-Za-z0-9_@/.-]+'|(?:ERR_[A-Z_]+|MODULE_NOT_FOUND|EADDRINUSE|ECONNREFUSED|TypeError|SyntaxError)/gu);
    console.error('Vault startup diagnostics:', [...new Set(codes ?? [])].join(', ') || 'no recognized diagnostics');
    throw error;
  }
  const password = readFileSync(bootstrap, 'utf8').match(/Password:\s+([^\n]+)/u)[1].trim();
  const admin = (await api(base, 'POST', '/auth/login', { username: 'admin', password })).accessToken;
  await api(base, 'POST', '/v1/tenants', { id: 'lab', name: 'Recovery lab' }, admin, 201);
  const register = async (username, role) => {
    const requiredClasses = ['ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz', '1234567890', '!@#%'];
    const password = requiredClasses.map((chars) => chars[randomInt(chars.length)]).join('') +
      randomBytes(24).toString('base64url');
    const { user } = await api(base, 'POST', '/auth/register', { username, password,
      email: username + '@example.test', tenant_id: 'lab', role }, admin, 201);
    return { ...user, username, password };
  };
  const tenantRoot = await register('root-operator', 'admin');
  const operator = await register('alice', 'user');
  const denied = await register('bob', 'user');
  await api(base, 'PUT', '/v1/tenants/lab/settings/crypto-mode',
    { mode: 'root-delegated', root_user_id: tenantRoot.id }, admin);
  const login = (user) => api(base, 'POST', '/auth/login', { username: 'lab/' + user.username, password: user.password });
  const rootToken = (await login(tenantRoot)).accessToken;
  const { id } = await api(base, 'POST', '/roles/from-template',
    { templateId: 'tpl-secret-manager', tenantId: 'lab', customName: 'Lab secret operator' }, rootToken, 201);
  for (const user of [operator, denied]) {
    await api(base, 'POST', `/v1/users/${user.id}/roles`, { roleId: id }, rootToken);
  }
  const human = await login(operator);
  const ungranted = await login(denied);
  return { base, operator, denied, human, ungranted, child, done };
}

async function main() {
  console.log(`Disposable lab ${name} (Docker context ${context}, directory ${root})`);
  launchContainer(sshd, ['--tmpfs', '/run/lab', '-p', '127.0.0.1::2222', 'alpine:latest', 'sh', '-ec', `
    apk add --no-cache openssh >/dev/null
    adduser -D -s /bin/sh rescue
    passwd -d rescue >/dev/null
    ssh-keygen -q -t ed25519 -N '' -f /run/lab/host
    exec /usr/sbin/sshd -D -e -f /dev/null -p 2222 -o ListenAddress=0.0.0.0 -h /run/lab/host \\
      -o AuthorizedKeysFile=/run/lab/authorized_keys -o StrictModes=no -o PasswordAuthentication=no \\
      -o PerSourcePenalties=no -o AuthenticationMethods=publickey -o KbdInteractiveAuthentication=no -o PermitEmptyPasswords=no -o AllowUsers=rescue
  `]);
  const liveVault = await startVault();
  const hostKey = join(root, 'host.pub');
  await until(() => {
    const result = spawnSync('docker', ['--context', context, 'exec', sshd, 'cat', '/run/lab/host.pub'], { encoding: 'utf8' });
    if (result.status !== 0) return false;
    writeFileSync(hostKey, result.stdout);
    return true;
  });
  const listener = port(sshd, 2222);
  const targetVault = 'https://vault-target.unavailable.invalid';
  const base = liveVault.base;
  saveProfile(base, liveVault.human, liveVault.operator);
  const target = 'offsite/vault-sec';
  stage('vault-sec', listener, hostKey, 'offsite', 8, targetVault);
  stage('vault-sec', listener, hostKey, 'another', 9, targetVault);
  recovery('probe', 'vault-sec', { fail: /Ambiguous machine name/ });
  recovery('probe', target);
  assert.equal(JSON.parse(recovery('status', target, '--json'))[0].lastHumanAuthentication, null);
  const normal = key('normal');
  const ca = key('ca');
  run('/usr/bin/ssh-keygen', ['-q', '-s', ca.path, '-I', 'ordinary', '-n', 'rescue', '-V', '+1h', normal.pub]);
  const ephemeralKnown = join(root, 'known_hosts');
  writeFileSync(ephemeralKnown, `[127.0.0.1]:${listener} ${readFileSync(hostKey, 'utf8')}`);
  const sshArgs = ['-F', '/dev/null', '-p', String(listener), '-o', 'StrictHostKeyChecking=yes',
    '-o', 'UserKnownHostsFile=' + ephemeralKnown, '-o', 'BatchMode=yes'];
  run('/usr/bin/ssh', [...sshArgs, '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
    '-i', normal.path, 'rescue@127.0.0.1', 'true'], { fail: /Permission denied/ });

  async function enroll(keyPair, label, owner, token) {
    const privateKey = readFileSync(keyPair.path, 'utf8');
    const info = await api(base, 'POST', '/v1/secrets', { alias: 'recovery/' + label, type: 'opaque', subType: 'ssh_key',
      data: { privateKey, publicKey: keyPair.text }, protectionMode: 'USER_SESSION_ONLY', grantUserIds: [owner.id] },
    token, 201);
    assert.equal(info.protectionMode, 'USER_SESSION_ONLY');
    rmSync(keyPair.path);
    recovery('enroll', target, '--credential', label, '--operator', owner.username, '--public-key', keyPair.pub,
      '--custodian', base, '--secret-id', info.id);
    return { ...info, bodyMarker: privateKey.split('\n')[1] };
  }
  const old = key('old');
  const replacement = key('new');
  const blocked = key('blocked');
  const first = await enroll(old, 'alice-old', liveVault.operator, liveVault.human.accessToken);
  const next = await enroll(replacement, 'alice-new', liveVault.operator, liveVault.human.accessToken);
  const denied = await api(base, 'POST', '/v1/secrets', { alias: 'recovery/denied', type: 'opaque', subType: 'ssh_key',
    data: { privateKey: readFileSync(blocked.path, 'utf8'), publicKey: blocked.text },
    protectionMode: 'USER_SESSION_ONLY', grantUserIds: [liveVault.operator.id] }, liveVault.human.accessToken, 201);
  rmSync(blocked.path);
  recovery('enroll', target, '--credential', 'bob-denied', '--operator', 'bob', '--public-key', blocked.pub,
    '--custodian', base, '--secret-id', denied.id);

  authKeys(old, normal);
  cliCommand(['archon', 'ssh', target, '--recovery'], { fail: /absent, inactive or revoked/ });
  recovery('prove', target, '--credential', 'alice-old');
  const shell = spawn(cli, ['--plain', 'archon', 'ssh', target, '--recovery'], {
    env, stdio: ['pipe', 'pipe', 'pipe'],
  });
  const shellExit = new Promise((ok) => { shell.once('close', ok); shell.once('error', () => ok(1)); });
  processes.push({ child: shell, done: shellExit });
  let shellOutput = '';
  shell.stdout.on('data', (data) => { shellOutput += String(data); });
  shell.stderr.on('data', (data) => { shellOutput += String(data); });
  shell.stdin.write('echo recovery-shell-ok\n');
  await until(() => shellOutput.includes('recovery-shell-ok'));
  const currentRuntime = readdirSync('/tmp').filter((file) => file.startsWith('znvault-ssh-recovery-') &&
    !runtimeBefore.has(file));
  assert.equal(currentRuntime.length, 1);
  const runtime = join('/tmp', currentRuntime[0]);
  assert.deepEqual(readdirSync(runtime).sort(), ['agent', 'client.log', 'identity.pub', 'known_hosts']);
  for (const file of ['client.log', 'identity.pub', 'known_hosts']) {
    const content = readFileSync(join(runtime, file), 'utf8');
    assert(!content.includes('PRIVATE KEY') && !content.includes(first.bodyMarker));
  }
  shell.stdin.end('exit\n');
  assert.equal(await shellExit, 0);
  console.log('PASS ordinary certificate rejected and actual CLI recovery shell opened with the target Vault and Archon absent.');

  saveProfile(base, liveVault.ungranted, liveVault.denied);
  recovery('prove', target, '--credential', 'bob-denied', { fail: /permissions|grant/i });
  saveProfile(base, undefined);
  recovery('prove', target, '--credential', 'alice-old', { fail: /log in.*operator/i });
  saveProfile(base, liveVault.human, liveVault.operator);
  cliCommand(['--url', 'https://not-the-custodian.invalid', 'archon', 'ssh-recovery', 'prove', target,
    '--credential', 'alice-old'], { fail: /overrides are disabled/ });

  const agent = join(root, 'ordinary-agent');
  const multiplex = join(root, 'ordinary-mux');
  const usualAgent = spawn('/usr/bin/ssh-agent', ['-D', '-a', agent], { stdio: 'ignore' });
  const agentExit = new Promise((ok) => { usualAgent.once('close', ok); usualAgent.once('error', ok); });
  processes.push({ child: usualAgent, done: agentExit });
  await until(() => existsSync(agent));
  const ambient = { ...env, SSH_AUTH_SOCK: agent };
  try {
    run('/usr/bin/ssh-add', [normal.path], { environment: ambient });
    run('/usr/bin/ssh', [...sshArgs, '-M', '-S', multiplex, '-N', '-f', 'rescue@127.0.0.1'], { environment: ambient });
    recovery('rotate', target, '--from', 'alice-old', '--to', 'alice-new', { fail: /rejected the selected/ });
    authKeys(old, replacement, normal);
    recovery('rotate', target, '--from', 'alice-old', '--to', 'alice-new');
    recovery('revoke', 'alice-old', '--operator', 'alice', { fail: /pending on offsite\/vault-sec/ });
    authKeys(replacement, normal);
    recovery('revoke', 'alice-old', '--operator', 'alice');
    run('/usr/bin/ssh', [...sshArgs, '-S', multiplex, '-O', 'check', 'rescue@127.0.0.1'], { environment: ambient });
    cliCommand(['archon', 'ssh', target, '--recovery', '--credential', 'alice-old'], { fail: /revoked/ });
    authKeys(normal);
    cliCommand(['archon', 'ssh-recovery', 'prove', target, '--credential', 'alice-new'],
      { fail: /rejected the selected/, environment: ambient });
    console.log('PASS rotation order, old public key rejection, and independence from the ordinary agent and live multiplex master.');
  } finally {
    spawnSync('/usr/bin/ssh', [...sshArgs, '-S', multiplex, '-O', 'exit', 'rescue@127.0.0.1'], { stdio: 'ignore' });
    usualAgent.kill('SIGTERM');
    await agentExit;
  }

  authKeys(replacement);
  const pendingTarget = 'offline/vault-idle';
  stage('vault-idle', await freePort(), hostKey, 'offline', 11, targetVault);
  recovery('enroll', pendingTarget, '--credential', 'bob-denied', '--operator', 'bob', '--public-key', blocked.pub,
    '--custodian', base, '--secret-id', denied.id);
  recovery('revoke', 'bob-denied', '--operator', 'alice', { fail: /pending on offline\/vault-idle/ });
  assert.equal(JSON.parse(recovery('status', pendingTarget, '--json'))[0].credentials[0].state, 'retiring');
  const status = JSON.parse(recovery('status', target, '--json'))[0];
  assert.equal(status.lastAutomatic.result, 'host-confirmed');
  assert.equal(status.lastHumanAuthentication.credential, 'alice-new');
  assert.equal(status.credentials.find((item) => item.name === 'alice-old').state, 'revoked');
  assert.equal(status.credentials.find((item) => item.name === 'bob-denied').state, 'revoked');
  docker(['exec', sshd, 'sh', '-ec', `ssh-keygen -q -t ed25519 -N '' -f /run/lab/changed
    mv /run/lab/changed /run/lab/host
    kill -HUP 1`]);
  await until(() => {
    recovery('probe', target, { fail: /Host key verification failed/ });
    return true;
  });
  cliCommand(['archon', 'ssh', target, '--recovery'], { fail: /Host key verification failed/ });

  liveVault.child.kill('SIGTERM');
  await liveVault.done;
  recovery('prove', target, '--credential', 'alice-new', { fail: /Custodian unavailable/ });
  const files = readdirSync(join(root, 'archon', 'ssh-recovery'));
  assert.deepEqual(files, ['catalog.json']);
  const catalog = readFileSync(join(root, 'archon', 'ssh-recovery', 'catalog.json'), 'utf8');
  assert(!catalog.includes('PRIVATE KEY') && !catalog.includes(first.bodyMarker) && !catalog.includes(next.bodyMarker));
  assert.deepEqual(readdirSync('/tmp').filter((name) => name.startsWith('znvault-ssh-recovery-') &&
    !runtimeBefore.has(name)), []);
  console.log('PASS pinned host mismatch, separate receipts, controlled denied/locked/unavailable custodian, per-host revocation and public-only files.');
}

let running = true;
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => {
  if (!running) return;
  for (const { child } of processes) child.kill('SIGTERM');
});
try {
  await main();
} catch (error) {
  if (containers.some((entry) => entry.name === sshd)) {
    const logs = spawnSync('docker', ['--context', context, 'logs', sshd], { encoding: 'utf8' });
    const trace = (logs.stdout + logs.stderr).split('\n').filter((line) =>
      /Authentication refused|Could not open|Failed publickey|Accepted publickey|penalty|Bad configuration option/u.test(line));
    for (const line of trace.slice(-12)) console.error(line);
  }
  throw error;
} finally {
  running = false;
  for (const { child, done } of processes.reverse()) {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    await done;
  }
  for (const { id, name: containerName } of containers.reverse()) {
    const actual = docker(['inspect', '-f', '{{.Name}} {{index .Config.Labels "archon.ssh-recovery.lab"}} {{len .Mounts}}', id]).trim();
    assert.equal(actual, `/${containerName} ${name} 0`);
    docker(['stop', id]);
    docker(['rm', id]);
  }
  rmSync(root, { recursive: true });
  console.log(`Cleaned lab ${name}.`);
}
