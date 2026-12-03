import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Catalog, parsePublicKey, prepareTarget, resolveTarget } from '../src/cli/recovery/catalog.js';
import { readSealedKey } from '../src/cli/recovery/custodian.js';
import { classifySsh, freshSsh } from '../src/cli/recovery/openssh.js';

function key() {
  const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
  const blob = Buffer.concat([Buffer.from('\0\0\0\x0bssh-ed25519\0\0\0 '), Buffer.from(jwk.x!, 'base64url')]);
  return parsePublicKey('ssh-ed25519 ' + blob.toString('base64') + ' comment');
}

const workdirs: string[] = [];
afterEach(() => {
  for (const dir of workdirs.splice(0)) rmSync(dir, { recursive: true });
});

describe('recovery inventory and host trust', () => {
  it('pins the full management tuple and requires an out-of-band fingerprint', () => {
    const hostKey = key();
    const inventory = { data: { id: 8, name: 'vault-sec', sshPort: 2202, managementAddress: '10.5.0.2',
      ipAddress: '192.0.2.12', derivedSite: { code: 'offsite' }, identity: { id: 4, username: 'worker' } } };
    expect(() => prepareTarget(8, inventory, 'https://archon.example', 'alice', hostKey.text, key().fingerprint)).toThrow(/fingerprint/);
    const target = prepareTarget(8, inventory, 'https://archon.example', 'alice', hostKey.text, hostKey.fingerprint);
    expect(target).toMatchObject({ id: 8, name: 'vault-sec', site: 'offsite', address: '10.5.0.2', port: 2202, account: 'alice', hostKey });
    expect(() => prepareTarget(9, inventory, 'https://archon.example', 'alice', hostKey.text, hostKey.fingerprint)).toThrow(/ID/);
    expect(() => prepareTarget(8, inventory, 'https://archon.example', 'root', hostKey.text, hostKey.fingerprint)).toThrow(/account/);
    expect(() => prepareTarget(8, inventory, 'https://archon.example', 'worker', hostKey.text, hostKey.fingerprint)).toThrow(/account/);
    const missingManagement = { data: { ...inventory.data, managementAddress: null } };
    expect(() => prepareTarget(8, missingManagement, 'https://archon.example', 'alice', hostKey.text, hostKey.fingerprint)).toThrow(/management/);
  });

  it('requires site/name when two provisioned targets share a name', () => {
    const k = key();
    const build = (id: number, site: string) => prepareTarget(id, { data: {
      id, name: 'server', managementAddress: '2001:db8::1', sshPort: 22, site: { code: site },
    } }, 'https://archon.example', 'alice', k.text, k.fingerprint);
    const targets = [build(1, 'a'), build(2, 'b')];
    expect(() => resolveTarget(targets, 'server')).toThrow(/ambiguous.*a\/server.*b\/server/i);
    expect(resolveTarget(targets, 'b/server').id).toBe(2);
  });

  it('requires explicit reprovisioning and saves the private catalogue atomically', () => {
    const dir = mkdtempSync(join(tmpdir(), 'archon-recovery-test-'));
    workdirs.push(dir);
    const catalog = new Catalog(join(dir, 'catalog'));
    const k = key();
    const rotated = key();
    const target = (pin: ReturnType<typeof key>) => prepareTarget(1, { data: {
      id: 1, name: 'server', managementAddress: '127.0.0.1', sshPort: 22, site: { code: 'lab' },
    } }, 'https://archon.example', 'alice', pin.text, pin.fingerprint);
    catalog.prepare(target(k), false);
    expect(() => catalog.prepare(target(rotated), false)).toThrow(/replace/);
    expect(catalog.read().targets[0]?.hostKey.fingerprint).toBe(k.fingerprint);
    catalog.prepare(target(rotated), true);
    expect(catalog.read().targets[0]?.hostKey.fingerprint).toBe(rotated.fingerprint);
    expect(statSync(join(dir, 'catalog/catalog.json')).mode & 0o777).toBe(0o600);
    expect(() => parsePublicKey('ssh-ed25519 AAAA')).toThrow(/public key/);
  });
});

describe('proof receipts', () => {
  it('refuses a missing FIDO handle without reading a Vault key', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'archon-recovery-test-'));
    workdirs.push(dir);
    const k = key();
    const sk = 'sk-ssh-ed25519@openssh.com';
    const algorithm = Buffer.from(sk);
    const publicBlob = Buffer.from(k.text.split(' ')[1]!, 'base64');
    const blob = Buffer.concat([Buffer.from([0, 0, 0, algorithm.length]), algorithm,
      publicBlob.subarray(15), Buffer.from('\0\0\0\x04ssh:')]);
    const fido = parsePublicKey(sk + ' ' + blob.toString('base64'));
    const target = prepareTarget(1, { data: { id: 1, name: 'host', managementAddress: '127.0.0.1',
      sshPort: 22, site: { code: 'lab' } } }, 'https://archon.example', 'alice', k.text, k.fingerprint);
    const loadKey = vi.fn();
    await expect(freshSsh('/usr/bin/ssh', { ...target, revision: '1', verifiedAt: '', bindings: [], receipts: [] },
      'prove', { credential: { name: 'token', operator: 'alice', key: fido,
        source: { kind: 'fido', handle: join(dir, 'absent') } }, loadKey })).rejects.toThrow(/FIDO handle is absent/);
    expect(loadKey).not.toHaveBeenCalled();
  });

  it('distinguishes rejection, accepted unsigned key and an unavailable host', () => {
    const fingerprint = key().fingerprint;
    const host = "debug1: Host 'archon-recovery-1' is known and matches the ED25519 host key.\ndebug1: SSH2_MSG_NEWKEYS received";
    const offer = `debug1: Offering public key: /tmp/key ED25519 ${fingerprint} explicit`;
    const accept = `debug1: Server accepts key: /tmp/key ED25519 ${fingerprint} explicit`;
    const no = 'alice@127.0.0.1: Permission denied (publickey).';
    const auth = 'Authenticated to 127.0.0.1 ([127.0.0.1]:22) using "publickey".';
    expect(classifySsh(0, [host, offer, accept, auth].join('\n'), fingerprint)).toBe('authenticated');
    expect(classifySsh(255, [host, offer, 'debug1: Authentications that can continue: publickey', no].join('\n'), fingerprint)).toBe('rejected');
    expect(classifySsh(255, [host, offer, accept, no].join('\n'), fingerprint)).toBe('key-accepted');
    expect(classifySsh(255, 'ssh: connect to host 127.0.0.1 port 22: Connection refused', fingerprint)).toBe('unreachable');
    expect(classifySsh(0, [host, 'Authenticated to 127.0.0.1 using "none".'].join('\n'), fingerprint)).toBe('inconclusive');
    expect(classifySsh(255, [host, offer, no].join('\n'), fingerprint)).toBe('inconclusive');
  });
});

describe('independent User-Sealed custodian', () => {
  const id = '1c54154c-8fd3-4f69-be75-b7c1edcb9bd0';
  const origin = 'https://custody.example';
  const source = { kind: 'sealed' as const, origin, id };
  const ctx = (mode = 'USER_SESSION_ONLY') => ({
    getConfig: () => ({ url: origin, insecure: false, credentials: { username: 'alice' } }),
    client: {
      getBaseUrl: () => origin, getInsecure: () => false,
      get: vi.fn().mockResolvedValue({ id, type: 'opaque', subType: 'ssh_key', version: 3, protectionMode: mode, updatedAt: '2026-01-01T10:00:00Z' }),
      post: vi.fn().mockResolvedValue({ id, type: 'opaque', subType: 'ssh_key', version: 3, data: { privateKey: 'fixture-secret' } }),
    },
  });
  it('checks protection before decrypt and fences server errors', async () => {
    const standard = ctx('STANDARD');
    await expect(readSealedKey(standard, source, 'https://target.example', 'alice')).rejects.toThrow(/User-Sealed/);
    expect(standard.client.post).not.toHaveBeenCalled();
    const denied = ctx();
    denied.client.post.mockRejectedValue({ statusCode: 403, message: 'do not disclose fixture-secret' });
    await expect(readSealedKey(denied, source, 'https://target.example', 'alice')).rejects.toThrow(/permission/i);
    await expect(readSealedKey(denied, source, origin, 'alice')).rejects.toThrow(/independent/);
    const overridden = ctx();
    overridden.client.getBaseUrl = () => 'https://other.invalid';
    await expect(readSealedKey(overridden, source, 'https://target.example', 'alice')).rejects.toThrow(/profile/);
    expect(overridden.client.get).not.toHaveBeenCalled();
    const converted = ctx();
    converted.client.get.mockResolvedValueOnce({ id, type: 'opaque', subType: 'ssh_key',
      version: 3, protectionMode: 'USER_SESSION_ONLY', updatedAt: '2026-01-01T10:00:00Z' });
    converted.client.get.mockResolvedValueOnce({ id, type: 'opaque', subType: 'ssh_key',
      version: 3, protectionMode: 'STANDARD', updatedAt: '2026-01-01T10:00:01Z' });
    await expect(readSealedKey(converted, source, 'https://target.example', 'alice')).rejects.toThrow(/changed/);
    const ok = ctx();
    expect((await readSealedKey(ok, source, 'https://target.example', 'alice')).toString()).toBe('fixture-secret\n');
    expect(ok.client.post).toHaveBeenCalledWith(`/v1/secrets/${id}/decrypt?resolve=false`, {});
  });
});
