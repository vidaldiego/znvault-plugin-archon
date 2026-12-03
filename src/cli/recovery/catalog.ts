import { createHash, randomUUID } from 'node:crypto';
import { constants, type Stats, closeSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync,
  renameSync, rmdirSync, rmSync, writeFileSync, fsyncSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';

export interface PublicKey {
  text: string;
  type: string;
  fingerprint: string;
}

export type Source = { kind: 'fido'; handle: string } | { kind: 'sealed'; origin: string; id: string };
export type Credential = { name: string; operator: string; key: PublicKey; source: Source };
export type Binding = Credential & { state: 'pending' | 'active' | 'retiring' | 'revoked' };
export type Receipt = {
  at: string;
  revision: string;
  kind: 'automatic' | 'human' | 'session' | 'revocation';
  operator?: string;
  credential?: string;
  fingerprint?: string;
  result: string;
};

type Target = {
  id: number;
  archon: string;
  site: string;
  name: string;
  address: string;
  port: number;
  account: string;
  targetVault?: string;
  hostKey: PublicKey;
};

export type Entry = Target & {
  revision: string;
  verifiedAt: string;
  bindings: Binding[];
  receipts: Receipt[];
};

type State = { version: 1; targets: Entry[] };

const p256 = 'ecdsa-sha2-nistp256';
const skP256 = 'sk-ecdsa-sha2-nistp256@openssh.com';
const skEd25519 = 'sk-ssh-ed25519@openssh.com';
const ordinaryTypes = ['ssh-ed25519', 'ssh-rsa', p256, 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'];

export function isFido(key: PublicKey): boolean {
  return key.type === skEd25519 || key.type === skP256;
}

export function signatureAlgorithms(key: PublicKey): string {
  return key.type === 'ssh-rsa' ? 'rsa-sha2-512,rsa-sha2-256' : key.type;
}

export function parsePublicKey(value: string): PublicKey {
  const invalid = () => new Error('Expected one complete OpenSSH public key in a supported key format.');
  const fields = value.trim().match(/^([a-z0-9@.-]+)[ \t]+([A-Za-z0-9+/]+={0,2})(?:[ \t]+[^\r\n]*)?$/u);
  const type = fields?.[1];
  const base64 = fields?.[2];
  if (!type || !base64 || base64.length > 8192 || ![...ordinaryTypes, skEd25519, skP256].includes(type)) throw invalid();
  const blob = Buffer.from(base64, 'base64');
  if (blob.toString('base64').replace(/=+$/u, '') !== base64.replace(/=+$/u, '')) throw invalid();

  let offset = 0;
  function field(): Buffer {
    if (offset > blob.length - 4) throw invalid();
    const length = blob.readUInt32BE(offset);
    offset += 4;
    if (length === 0 || length > blob.length - offset) throw invalid();
    const result = blob.subarray(offset, offset + length);
    offset += length;
    return result;
  }

  if (field().toString('ascii') !== type) throw invalid();
  if (type === 'ssh-ed25519' || type === skEd25519) {
    if (field().length !== 32) throw invalid();
  } else if (type === 'ssh-rsa') {
    for (const component of [field(), field()]) {
      if ((component[0]! & 0x80) !== 0 || component.every((byte) => byte === 0)) throw invalid();
    }
  } else {
    const curve = type === skP256 ? 'nistp256' : type.slice('ecdsa-sha2-'.length);
    if (field().toString('ascii') !== curve) throw invalid();
    const point = field();
    const length = { nistp256: 65, nistp384: 97, nistp521: 133 }[curve];
    if (point.length !== length || point[0] !== 4) throw invalid();
  }
  if (type === skEd25519 || type === skP256) field(); // FIDO relying-party/application string
  if (offset !== blob.length) throw invalid();

  return {
    type,
    text: `${type} ${blob.toString('base64')}`,
    fingerprint: 'SHA256:' + createHash('sha256').update(blob).digest('base64').replace(/=+$/u, ''),
  };
}

export function identifier(value: unknown, description: string): string {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/u.test(value)) {
    throw new Error(`Invalid ${description}.`);
  }
  return value;
}

export function origin(value: string): string {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('Expected a verified HTTPS origin without a path, credentials or query.');
  }
  return url.origin;
}

export function prepareTarget(
  id: number, inventory: unknown, archon: string, account: string, publicKey: string,
  verifiedFingerprint: string, targetVault?: string,
): Target {
  const item = (inventory as { data?: { id?: number; name?: string; managementAddress?: string; sshPort?: number;
    site?: { code?: string }; derivedSite?: { code?: string }; inventoryOnly?: boolean; identity?: { username?: string } } } | null)?.data;
  if (!Number.isSafeInteger(id) || id < 1 || item?.id !== id) {
    throw new Error('Machine ID does not match the Archon inventory response.');
  }
  if (item.inventoryOnly) throw new Error('Inventory-only machines cannot be enrolled.');
  const name = identifier(item.name, 'machine name');
  const site = identifier(item.site?.code ?? item.derivedSite?.code, 'Archon site code');
  const address = item.managementAddress;
  if (typeof address !== 'string' || address.includes('%') || (!isIP(address) &&
    !/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/u.test(address))) {
    throw new Error('Archon must provide an explicit, direct management address.');
  }
  const port = item.sshPort;
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid SSH port.');
  if (!/^[a-z_][a-z0-9_.-]{0,63}$/u.test(account) || account === 'root' || account === item.identity?.username) {
    throw new Error('Use a named, non-root human SSH account.');
  }
  const hostKey = parsePublicKey(publicKey);
  if (isFido(hostKey) || hostKey.fingerprint !== verifiedFingerprint) {
    throw new Error('Host key does not match the fingerprint verified via the trusted channel.');
  }
  return { id, site, name, address, port, account, hostKey, archon: origin(archon),
    ...(targetVault ? { targetVault: origin(targetVault) } : {}) };
}

export function targetName(target: Target): string {
  return `${target.site}/${target.name}`;
}

export function resolveTarget(entries: Entry[], selector: string): Entry {
  const matches = entries.filter((entry) => targetName(entry) === selector || entry.name === selector);
  if (matches.length > 1) throw new Error(`Ambiguous machine name. Specify ${matches.map(targetName).join(' or ')}.`);
  if (!matches[0]) throw new Error('Machine is absent from the prepared recovery catalogue.');
  return matches[0];
}

function absent(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === 'ENOENT';
}

function requirePrivate(stat: Stats, directory: boolean): void {
  if ((directory ? !stat.isDirectory() : !stat.isFile()) || stat.uid !== process.getuid?.() || (stat.mode & 0o077) !== 0) {
    throw new Error('Recovery catalogue and directory must be private and owned by the current operator.');
  }
}

export class Catalog {
  private readonly path: string;

  constructor(private readonly directory: string) {
    this.path = join(directory, 'catalog.json');
  }

  read(): State {
    let descriptor: number;
    try {
      requirePrivate(lstatSync(this.directory), true);
      descriptor = openSync(this.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch (error) {
      if (absent(error)) return { version: 1, targets: [] };
      throw error;
    }
    try {
      requirePrivate(fstatSync(descriptor), false);
      const state = JSON.parse(readFileSync(descriptor, 'utf8')) as State;
      if (state.version !== 1 || !Array.isArray(state.targets)) throw new Error('Unsupported SSH recovery catalogue.');
      return state;
    } catch {
      throw new Error('Invalid or unsafe SSH recovery catalogue.');
    } finally {
      closeSync(descriptor);
    }
  }

  update<T>(mutate: (state: State) => T): T {
    mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    requirePrivate(lstatSync(this.directory), true);
    const lock = join(this.directory, 'write.lock');
    try {
      mkdirSync(lock, { mode: 0o700 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new Error('Recovery catalogue is locked by another writer.');
      throw error;
    }
    try {
      const state = this.read();
      const result = mutate(state);
      const next = join(lock, 'catalog.json');
      const descriptor = openSync(next, 'wx', 0o600);
      try {
        try {
          writeFileSync(descriptor, JSON.stringify(state, null, 2) + '\n');
          fsyncSync(descriptor);
        } finally {
          closeSync(descriptor);
        }
        renameSync(next, this.path);
      } finally {
        rmSync(next, { force: true });
      }
      return result;
    } finally {
      rmdirSync(lock);
    }
  }

  prepare(target: Target, replace: boolean): void {
    this.update(({ targets }) => {
      if (targets.some((entry) => entry.archon !== target.archon)) {
        throw new Error('This catalogue is already bound to another Archon origin.');
      }
      if (targets.some((entry) => entry.id !== target.id && targetName(entry) === targetName(target))) {
        throw new Error('Multiple Archon IDs share this site/name. Resolve the inventory conflict first.');
      }
      const existing = targets.find((entry) => entry.id === target.id);
      if (existing && Object.keys(target).every((key) =>
        JSON.stringify(existing[key as keyof Target]) === JSON.stringify(target[key as keyof Target])) &&
        existing.targetVault === target.targetVault) return;
      if (existing && !replace) throw new Error('Target changed. Reverify via the trusted channel and supply --replace.');
      if (existing?.bindings.length && existing.account !== target.account) {
        throw new Error('The recorded account has credential history. Use a separate catalogue for account migration.');
      }
      if (existing?.bindings.some((entry) => entry.source.kind === 'sealed' &&
        (!target.targetVault || target.targetVault === entry.source.origin))) {
        throw new Error('Target Vault must remain distinct from all enrolled custodians.');
      }
      const replacement: Entry = { ...target, revision: randomUUID(), verifiedAt: new Date().toISOString(),
        bindings: existing?.bindings.map((entry) => entry.state === 'active' ? { ...entry, state: 'pending' } : entry) ?? [],
        receipts: existing?.receipts ?? [] };
      if (existing) targets[targets.indexOf(existing)] = replacement;
      else targets.push(replacement);
    });
  }
}
