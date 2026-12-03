import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { lstat, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { isFido, parsePublicKey, signatureAlgorithms, type Credential, type Entry } from './catalog.js';

const exec = promisify(execFile);
type Result = 'host-confirmed' | 'host-unverified' | 'unreachable' | 'authenticated' |
  'rejected' | 'key-accepted' | 'inconclusive';
type Mode = 'connect' | 'prove' | 'probe' | 'revoke';
type CredentialInput = { credential: Credential; loadKey: () => Promise<Buffer> };

export function classifySsh(code: number, trace: string, fingerprint?: string): Result {
  if (/REMOTE HOST IDENTIFICATION HAS CHANGED|Host key verification failed|no matching host key type found/u.test(trace)) {
    return 'host-unverified';
  }
  if (/^ssh: connect to host |^ssh: Could not resolve hostname /mu.test(trace)) return 'unreachable';
  const lines = trace.split(/\r?\n/u);
  const known = lines.findIndex((line) => /^debug1: Host 'archon-recovery-\d+' is known and matches the /u.test(line));
  if (known < 0 || !lines.slice(known + 1).some((line) => line === 'debug1: SSH2_MSG_NEWKEYS received')) return 'inconclusive';
  if (!fingerprint) return 'host-confirmed';

  const hasFingerprint = (line: string) => line.split(/\s+/u).includes(fingerprint);
  const offer = lines.findIndex((line, index) => index > known &&
    line.startsWith('debug1: Offering public key: ') && hasFingerprint(line));
  if (offer < 0) return 'inconclusive';
  const response = lines.slice(offer + 1);
  const accepted = response.findIndex((line) => line.startsWith('debug1: Server accepts key: ') && hasFingerprint(line));
  if (accepted >= 0) {
    return response.slice(accepted + 1).some((line) => /^Authenticated to .+ using "publickey"\.$/u.test(line))
      ? 'authenticated' : 'key-accepted';
  }
  if (code === 255 && response.some((line) => /^debug1: Authentications that can continue: .*\bpublickey\b/u.test(line)) &&
    response.some((line) => /^[^\s]+: Permission denied \([^)]*\bpublickey\b[^)]*\)\.$/u.test(line))) return 'rejected';
  return 'inconclusive';
}

function sshEnvironment(): NodeJS.ProcessEnv {
  return { PATH: '/usr/bin:/bin', HOME: homedir(), TERM: process.env.TERM, LC_ALL: 'C', SSH_ASKPASS_REQUIRE: 'never' };
}

function childExit(child: ChildProcess): Promise<{ code: number; signal: NodeJS.Signals | null }> {
  return new Promise((resolve) => {
    child.once('error', () => resolve({ code: 1, signal: null }));
    child.once('close', (code, signal) => resolve({ code: code ?? 1, signal }));
  });
}

function sendKey(command: string, socket: string, key: Buffer): Promise<void> {
  const agent = spawn(command, ['-'], { stdio: ['pipe', 'ignore', 'ignore'],
    env: { ...sshEnvironment(), SSH_AUTH_SOCK: socket } });
  const result = childExit(agent);
  const timer = setTimeout(() => { agent.kill('SIGTERM'); }, 5000);
  agent.stdin.on('error', () => key.fill(0));
  agent.stdin.end(key, () => key.fill(0));
  return result.then(({ code }) => {
    clearTimeout(timer);
    key.fill(0);
    if (code !== 0) throw new Error('OpenSSH could not load the sealed SSH key into the isolated agent.');
  });
}

async function setupAgent(bin: string, directory: string, credential: Credential, loadKey: () => Promise<Buffer>,
  stopWith: (child: ChildProcess) => void): Promise<string> {
  const socket = join(directory, 'agent');
  const agent = spawn(join(bin, 'ssh-agent'), ['-D', '-a', socket, '-t', '120'], { stdio: 'ignore', env: sshEnvironment() });
  stopWith(agent);
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (agent.exitCode !== null || !agent.pid) throw new Error('Could not start the isolated OpenSSH agent.');
    const stat = await lstat(socket).catch(() => undefined);
    if (stat?.isSocket()) break;
    if (attempt === 99) throw new Error('Isolated OpenSSH agent socket did not become ready.');
    await delay(20);
  }

  const add = join(bin, 'ssh-add');
  await sendKey(add, socket, await loadKey());
  try {
    const { stdout } = await exec(add, ['-L'], {
      env: { ...sshEnvironment(), SSH_AUTH_SOCK: socket }, timeout: 5000, maxBuffer: 16384,
    });
    if (parsePublicKey(stdout).text === credential.key.text) return socket;
  } catch {
    // Drop subprocess output, which is not part of a recovery receipt.
  }
  throw new Error('The sealed key does not match the recorded public credential.');
}

async function validateHandle(bin: string, credential: Credential, handle: string): Promise<void> {
  if (!isAbsolute(handle) || /[%$\r\n]/u.test(handle)) throw new Error('Use an absolute FIDO handle path.');
  try {
    const stat = await lstat(handle);
    if (!stat.isFile() || stat.uid !== process.getuid?.() || (stat.mode & 0o077) !== 0) throw new Error();
    const { stdout } = await exec(join(bin, 'ssh-keygen'), ['-y', '-P', '', '-f', handle],
      { env: sshEnvironment(), timeout: 5000, maxBuffer: 16384 });
    if (isFido(credential.key) && parsePublicKey(stdout).text === credential.key.text) return;
  } catch {
    // Keep tool diagnostics outside receipts and avoid disclosing local paths.
  }
  throw new Error('FIDO handle is absent, inaccessible or different from the recorded security key.');
}

export async function freshSsh(
  ssh: string, entry: Entry, mode: Mode, input?: CredentialInput, authorizeStart?: () => void,
): Promise<{ result: Result; code: number }> {
  if (!isAbsolute(ssh)) throw new Error('Use an absolute path to the OpenSSH client.');
  const directory = await mkdtemp('/tmp/znvault-ssh-recovery-');
  const children: { child: ChildProcess; done: Promise<unknown> }[] = [];
  let interrupted = false;
  function stopWith(child: ChildProcess) {
    const done = childExit(child);
    children.push({ child, done });
    if (interrupted) child.kill('SIGTERM');
    return done;
  }
  function stop() {
    interrupted = true;
    for (const { child } of children) child.kill('SIGTERM');
  }
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  let timer: NodeJS.Timeout | undefined;
  try {
    const alias = `archon-recovery-${entry.id}`;
    const hosts = join(directory, 'known_hosts');
    const trace = join(directory, 'client.log');
    await writeFile(hosts, `${alias} ${entry.hostKey.text}\n`, { flag: 'wx', mode: 0o600 });
    await writeFile(trace, '', { flag: 'wx', mode: 0o600 });

    const credential = input?.credential;
    const bin = dirname(ssh);
    let agent = 'none';
    let identity = 'none';
    if (credential) {
      if (mode !== 'revoke' && credential.source.kind === 'fido') {
        identity = credential.source.handle;
        await validateHandle(bin, credential, identity);
      } else {
        identity = join(directory, 'identity.pub');
        await writeFile(identity, credential.key.text + '\n', { flag: 'wx', mode: 0o600 });
        if (mode !== 'revoke') {
          if (!input) throw new Error('The selected recovery credential is missing.');
          agent = await setupAgent(bin, directory, credential, input.loadKey, stopWith);
        }
      }
    }

    const options = [
      `HostKeyAlias=${alias}`, `UserKnownHostsFile=${hosts}`, 'GlobalKnownHostsFile=none',
      'StrictHostKeyChecking=yes', 'UpdateHostKeys=no', 'VerifyHostKeyDNS=no',
      `HostKeyAlgorithms=${signatureAlgorithms(entry.hostKey)}`,
      'ControlMaster=no', 'ControlPath=none', 'ControlPersist=no',
      'ProxyCommand=none', 'ProxyJump=none', 'CanonicalizeHostname=no', 'CheckHostIP=no',
      'IdentitiesOnly=yes', 'CertificateFile=none', `IdentityAgent=${agent}`,
      'FingerprintHash=sha256',
      'ForwardAgent=no', 'ForwardX11=no', 'ClearAllForwardings=yes', 'PermitLocalCommand=no',
      'EnableEscapeCommandline=no', 'EscapeChar=none', 'ConnectionAttempts=1', 'ConnectTimeout=8',
      'PasswordAuthentication=no', 'KbdInteractiveAuthentication=no', 'GSSAPIAuthentication=no',
      'HostbasedAuthentication=no', 'NumberOfPasswordPrompts=0',
      `BatchMode=${credential?.source.kind === 'fido' && mode !== 'revoke' ? 'no' : 'yes'}`,
      `PubkeyAuthentication=${credential ? 'yes' : 'no'}`, 'PreferredAuthentications=publickey',
    ];
    if (credential) options.push(`PubkeyAcceptedAlgorithms=${signatureAlgorithms(credential.key)}`);
    const identityArgs = ['-o', 'IdentityFile=none'];
    if (identity !== 'none') identityArgs.push('-i', identity);
    const args = ['-F', '/dev/null', '-v', '-E', trace, ...identityArgs,
      ...options.flatMap((option) => ['-o', option]), '-l', entry.account, '-p', String(entry.port)];
    if (mode !== 'connect') args.push('-T');
    if (mode === 'probe' || mode === 'revoke') args.push('-N');
    args.push('--', entry.address);
    if (mode === 'prove') args.push('true');

    if (interrupted) return { result: 'inconclusive', code: 1 };
    authorizeStart?.();
    const child = spawn(ssh, args, {
      stdio: mode === 'connect' ? 'inherit' :
        mode === 'prove' && credential?.source.kind === 'fido' ? ['ignore', 'ignore', 'inherit'] : 'ignore',
      env: sshEnvironment(),
    });
    const done = stopWith(child);
    if (mode !== 'connect') timer = setTimeout(() => { child.kill('SIGTERM'); }, mode === 'prove' ? 45_000 : 12_000);
    const { code, signal } = await done;
    const log = await readFile(trace, 'utf8');
    const result = classifySsh(code, log, credential?.key.fingerprint);
    if (mode === 'prove' && (code !== 0 || signal) && result === 'authenticated') {
      return { result: 'inconclusive', code: code || 1 };
    }
    return { result, code: signal === 'SIGINT' ? 130 : code };
  } finally {
    if (timer) clearTimeout(timer);
    stop();
    await Promise.all(children.map(({ done }) => done));
    await rm(directory, { recursive: true, force: true });
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
}
