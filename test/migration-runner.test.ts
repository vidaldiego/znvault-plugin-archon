import { beforeEach, afterEach, describe, it, expect, vi } from 'vitest';
import {
  composeEphemeralUrl,
  makeArchonRunPhase,
  probeArchonMigrationCredential,
} from '../src/cli/migration-runner.js';

beforeEach(() => { vi.stubEnv('ARCHON_MIGRATION_CA_FILE', undefined); });
afterEach(() => { vi.unstubAllEnvs(); });

describe('composeEphemeralUrl', () => {
  it('percent-encodes user + password and pins sslmode=require, direct port', () => {
    const url = composeEphemeralUrl({
      leaseId: 'l', username: 'v-migrate-x/y', password: 'p@ss:w#rd',
      host: '203.0.113.250', port: 5432, database: 'archon',
    } as any);
    const parsed = new URL(url);
    expect(parsed.protocol).toBe('postgresql:');
    expect(parsed.username).toBe('v-migrate-x%2Fy');
    expect(parsed.password).toBe('p%40ss%3Aw%23rd');
    expect(parsed.host).toBe('203.0.113.250:5432');
    expect(parsed.pathname).toBe('/archon');
    expect(parsed.search).toBe('?sslmode=require&sslaccept=strict&options=-c%20role%3Darchon');
  });
  it('throws when no database on lease and no override', () => {
    expect(() => composeEphemeralUrl({ leaseId: 'l', username: 'u', password: 'p', host: 'h', port: 5432 } as any))
      .toThrow(/database/i);
  });
});

describe('makeArchonRunPhase orchestration', () => {
  const lease = { leaseId: 'L1', username: 'u', password: 'p', host: 'h', port: 5432, database: 'archon' };
  function deps() {
    const events: string[] = [];
    const client = {
      issueCredential: vi.fn(async (_r, o) => { events.push(`mint:${o.ttlSeconds}`); return lease; }),
      revokeCredential: vi.fn(async () => { events.push('revoke'); }),
    };
    const child = { env: undefined as any, killed: false,
      on(ev: string, cb: (c: number) => void) { if (ev === 'close') setTimeout(() => { events.push('child-exit'); cb(0); }, 5); },
      kill() { this.killed = true; } };
    const spawn = vi.fn((_c, _a, opts) => { child.env = opts.env; events.push('spawn'); return child; });
    return { events, client, spawn, settleMs: 0, now: () => 0 };
  }

  function phase(d: ReturnType<typeof deps>) {
    return makeArchonRunPhase({} as Parameters<typeof makeArchonRunPhase>[0], '/test',
      d as unknown as Parameters<typeof makeArchonRunPhase>[2]);
  }

  for (const mode of ['probe', 'deploy'] as const) {
    for (const sig of ['SIGINT', 'SIGTERM'] as const) {
      it(mode + ' revokes without launching after ' + sig + ' during issuance', async () => {
        const d = deps();
        const previous = process.listeners(sig);
        d.client.issueCredential.mockImplementationOnce(async () => {
          const added = process.listeners(sig).filter(listener => !previous.includes(listener));
          expect(added).toHaveLength(1);
          added[0](sig);
          return lease;
        });
        const result = mode === 'deploy' ? phase(d)({roleId:'r'},'test',{})
          : probeArchonMigrationCredential({} as any, 'r', d as any);
        await expect(result).rejects.toThrow(/interrupted/);
        expect(d.spawn).not.toHaveBeenCalled();
        expect(d.client.revokeCredential).toHaveBeenCalledOnce();
        expect(process.listeners(sig)).toEqual(previous);
      });
    }
    it(mode + ' removes listeners if issuance fails', async () => {
      const d = deps();
      const before = ['SIGTERM','SIGINT'].map(sig => process.listenerCount(sig));
      d.client.issueCredential.mockRejectedValueOnce(new Error('not issued'));
      const result = mode === 'deploy' ? phase(d)({roleId:'r'},'test',{})
        : probeArchonMigrationCredential({} as any, 'r', d as any);
      await expect(result).rejects.toThrow(/not issued/);
      expect(d.spawn).not.toHaveBeenCalled();
      expect(d.client.revokeCredential).not.toHaveBeenCalled();
      expect(['SIGTERM','SIGINT'].map(sig => process.listenerCount(sig))).toEqual(before);
    });
  }

  it('revokes an invalid lease before it can reach Prisma', async () => {
    const d = deps();
    d.client.issueCredential.mockResolvedValueOnce({ ...lease, port: 6432 });
    const run = phase(d);
    await expect(run({roleId:'r'},'test',{})).rejects.toThrow(/direct PostgreSQL/);
    expect(d.spawn).not.toHaveBeenCalled();
    expect(d.client.revokeCredential).toHaveBeenCalledOnce();
  });

  it('does not report success when cleanup fails and removes signal handlers', async () => {
    const d = deps();
    const before = ['SIGTERM','SIGINT'].map(sig => process.listenerCount(sig));
    d.client.revokeCredential.mockRejectedValue(new Error('sensitive error'));
    const run = phase(d);
    await expect(run({roleId:'r'},'test',{})).rejects.toThrow(/^Credential revocation failed\. Check the lease before continuing\.$/);
    expect(d.client.revokeCredential).toHaveBeenCalledTimes(3);
    expect(['SIGTERM','SIGINT'].map(sig => process.listenerCount(sig))).toEqual(before);
  });

  it('waits for close after an error and does not report a green exit', async () => {
    const d = deps();
    const child = new (await import('node:events')).EventEmitter();
    d.spawn.mockReturnValueOnce(child as unknown as ReturnType<typeof d.spawn>);
    const run = phase(d);
    const result = run({roleId:'r'},'test',{});
    await vi.waitFor(() => expect(d.spawn).toHaveBeenCalledOnce());
    child.emit('error', new Error('failed signal'));
    await new Promise(resolve => setImmediate(resolve));
    expect(d.client.revokeCredential).not.toHaveBeenCalled();
    child.emit('close', 0);
    await expect(result).rejects.toThrow(/interrupted/);
    expect(d.client.revokeCredential).toHaveBeenCalledOnce();
  });

  it('stops at the deadline without overlapping a pending revocation', async () => {
    vi.useFakeTimers();
    try {
      const d = deps();
      d.client.revokeCredential.mockImplementationOnce(() => new Promise<void>(() => {}));
      const run = phase(d);
      const result = expect(run({roleId:'r'},'test',{})).rejects.toThrow(/revocation failed/);
      await vi.advanceTimersByTimeAsync(5100);
      await result;
      expect(d.client.revokeCredential).toHaveBeenCalledOnce();
    } finally { vi.useRealTimers(); }
  });

  it('reports both failures without leaking the underlying error', async () => {
    const d = deps();
    d.spawn.mockImplementationOnce(() => { throw new Error('sensitive launch error'); });
    d.client.revokeCredential.mockRejectedValue(new Error('sensitive revoke error'));
    const run = phase(d);
    await expect(run({roleId:'r'},'test',{})).rejects.toThrow(/^Migration failed and revocation could not be confirmed. Check the lease.$/);
    expect(d.client.revokeCredential).toHaveBeenCalledTimes(3);
  });

  it('uses the operator CA without permitting extra URL parameters', () => {
    vi.stubEnv('ARCHON_MIGRATION_CA_FILE','/trust/ca name&test.crt');
    try {
      const url = new URL(composeEphemeralUrl(lease));
      expect(url.searchParams.get('sslaccept')).toBe('strict');
      expect(url.searchParams.get('sslcert')).toBe('/trust/ca name&test.crt');
      expect(() => composeEphemeralUrl({...lease, host:'bad/?sslmode=disable'})).toThrow(/direct PostgreSQL/);
    } finally { vi.unstubAllEnvs(); }
  });

  it('mints 14400s, spawns prisma with the ephemeral URL, then revokes AFTER child exit', async () => {
    const d = deps();
    const runPhase = makeArchonRunPhase({ output: { info: vi.fn(), warn: vi.fn() } } as any, '/opt/archon', d as any);
    await runPhase({ roleId: 'dbr_x' } as any, 'pre-deploy', {} as any);
    expect(d.client.issueCredential).toHaveBeenCalledWith('dbr_x', { ttlSeconds: 14400 });
    expect(d.spawn.mock.calls[0][0]).toBe('/opt/archon/node_modules/.bin/prisma');
    expect(d.spawn.mock.calls[0][1]).toContain('deploy'); // prisma migrate deploy
    const target = new URL(d.spawn.mock.calls[0][2].env.DATABASE_URL);
    expect([target.protocol, target.username, target.password, target.host, target.pathname]).toEqual([
      'postgresql:', lease.username, lease.password, 'h:5432', '/archon',
    ]);
    expect(target.search).toBe('?sslmode=require&sslaccept=strict&options=-c%20role%3Darchon');
    expect(d.spawn.mock.calls[0][2].env.DIRECT_URL).toBe(d.spawn.mock.calls[0][2].env.DATABASE_URL);
    // revoke happens after child-exit, never before
    expect(d.events.indexOf('revoke')).toBeGreaterThan(d.events.indexOf('child-exit'));
  });
});

describe('probeArchonMigrationCredential', () => {
  const lease = { leaseId: 'L-probe', username: 'u', password: 'p', host: 'h', port: 5432, database: 'archon' };

  it('mints a short lease and requires successful revocation without exposing the credential', async () => {
    const client = {
      issueCredential: vi.fn(async () => lease),
      revokeCredential: vi.fn(async () => undefined),
    };

    await probeArchonMigrationCredential({ client: {} as any }, 'dbr_x', { client });

    expect(client.issueCredential).toHaveBeenCalledWith('dbr_x', { ttlSeconds: 300 });
    expect(client.revokeCredential).toHaveBeenCalledWith('L-probe', {
      reason: 'archon migration credential preflight',
    });
  });

  it('fails closed when strict revocation cannot be confirmed', async () => {
    const client = {
      issueCredential: vi.fn(async () => lease),
      revokeCredential: vi.fn(async () => { throw new Error('drop refused'); }),
    };

    await expect(
      probeArchonMigrationCredential({ client: {} as any }, 'dbr_x', { client }),
    ).rejects.toThrow(/revocation failed/);
    expect(client.revokeCredential).toHaveBeenCalledTimes(3);
  });
});
