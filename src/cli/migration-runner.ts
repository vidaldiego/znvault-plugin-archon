import { isAbsolute, resolve as resolvePath } from 'node:path';
import { spawn as nodeSpawn } from 'node:child_process';
import { makeDynamicSecretsClient, type Lease } from '@zincapp/znvault-migrate';
import { makeVaultHttpAdapter, REVOKE_SETTLE_MS } from '../utils/vault-http.js';

/**
 * Prisma migration runner over a reused zn-vault dynamic-secrets lease.
 *
 * Archon injects its own Prisma runner here — it does NOT go through
 * znvault-migrate's `runMigrations`/`MigrationRunner` file-discovery engine.
 * That engine plans/tracks migrations itself (checksum table, baseline
 * markers); Archon already owns that via `prisma migrate deploy` and its own
 * `_prisma_migrations` table, so only the lease lifecycle (mint → spawn →
 * revoke) is reused, via `makeDynamicSecretsClient`.
 */

const LEASE_TTL_SECONDS = 14400; // 4h — generous ceiling for a migrate deploy; revoked immediately after anyway.
const CREDENTIAL_PROBE_TTL_SECONDS = 300;
const ARCHON_SESSION_ROLE = 'archon';
const STRICT_REVOKE_DELAYS_MS = [200, 600];

/**
 * Build the direct (non-pooled) Postgres URL for an ephemeral lease.
 *
 * Lease username/password come back from Vault and may contain
 * URL-reserved bytes (Vault dynamic-secrets usernames often embed `/`,
 * e.g. `v-migrate-x/y`; generated passwords can contain `@`, `:`, `#`, ...).
 * Both MUST be percent-encoded or the URL parses incorrectly (or the
 * connection targets the wrong host/db). `sslmode=require` is pinned —
 * archon's Postgres (Patroni HA) is never reachable insecurely from a
 * migration runner. Uses the lease's own host:port (the direct :5432
 * endpoint Vault's dynamic-secrets connection resolves to), not a pooled
 * proxy — `prisma migrate deploy` needs a direct connection for advisory
 * locks / DDL.
 */
export function composeEphemeralUrl(lease: Lease, dbOverride?: string): string {
  const db = lease.database ?? dbOverride;
  if (!db) throw new Error('no database name on lease and no override provided');
  if (lease.port !== 5432 || typeof lease.host !== 'string' || lease.host.length > 253 ||
      !lease.host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) {
    throw new Error('Expected a direct PostgreSQL endpoint');
  }
  const ca = process.env.ARCHON_MIGRATION_CA_FILE;
  if (ca !== undefined && !isAbsolute(ca)) throw new Error('An absolute migration CA path is required');
  const certificate = ca ? '&sslcert=' + encodeURIComponent(ca) : '';
  const u = encodeURIComponent(lease.username);
  const p = encodeURIComponent(lease.password);
  const database = encodeURIComponent(db);
  const options = encodeURIComponent(`-c role=${ARCHON_SESSION_ROLE}`);
  return `postgresql://${u}:${p}@${lease.host}:${lease.port}/${database}?sslmode=require&sslaccept=strict${certificate}&options=${options}`;
}

export interface RunnerDeps {
  client: {
    issueCredential(roleId: string, o: { ttlSeconds: number }): Promise<Lease>;
    revokeCredential(leaseId: string, o: { reason: string }): Promise<void>;
  };
  spawn: typeof nodeSpawn;
  settleMs: number;
  dbOverride?: string;
}

export interface CLIPluginContext {
  client: { post<T>(p: string, b: unknown): Promise<T> };
  output?: { info?: (m: string) => void; warn?: (m: string) => void };
}

async function revokeCredentialStrict(
  client: RunnerDeps['client'],
  leaseId: string,
  reason = 'archon migration credential preflight',
): Promise<void> {
  const deadline = Date.now() + 5000;
  for (let attempt = 0; attempt <= STRICT_REVOKE_DELAYS_MS.length; attempt++) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let timeout = false;
    try {
      await Promise.race([
        client.revokeCredential(leaseId, { reason }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => { timeout = true; reject(new Error('deadline')); }, remaining);
        }),
      ]);
      return;
    } catch {
      const delay = STRICT_REVOKE_DELAYS_MS[attempt];
      if (timeout || delay === undefined || Date.now() + delay >= deadline) break;
      await new Promise((resolve) => setTimeout(resolve, delay));
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error('Credential revocation failed. Check the lease before continuing.');
}

/**
 * Exercise the production migration role's complete target-side lifecycle
 * without running Prisma or printing the returned credential. This is a
 * deliberately mutating but self-cleaning pre-tag probe: Vault creates the
 * ephemeral PostgreSQL role, this process validates the lease coordinates,
 * and strict revocation must succeed before the command returns green.
 */
export async function probeArchonMigrationCredential(
  ctx: CLIPluginContext,
  roleId: string,
  deps?: { client?: RunnerDeps['client'] },
): Promise<void> {
  const client = deps?.client ?? makeDynamicSecretsClient(makeVaultHttpAdapter(ctx.client));
  const lease = await client.issueCredential(roleId, { ttlSeconds: CREDENTIAL_PROBE_TTL_SECONDS });
  let validationError: unknown;

  try {
    // Build the exact URL shape used by Prisma. Never return or log it: it
    // contains the short-lived password.
    composeEphemeralUrl(lease);
  } catch (error) {
    validationError = error;
  }

  // A green preflight requires proven cleanup. Revocation errors therefore
  // are fatal both here and during a migration.
  await revokeCredentialStrict(client, lease.leaseId);
  if (validationError !== undefined) throw validationError;
}

export type RunPhaseFn = (
  migration: { roleId: string; database?: string },
  phase: string,
  ctx: unknown,
) => Promise<void>;

/**
 * Build a deploy-core `RunPhaseFn` that mints a short-lived dynamic-secrets
 * lease scoped to `migration.roleId`, runs the project-local `prisma migrate deploy`
 * against it, and revokes the lease once the child has fully exited.
 *
 * Teardown ordering is load-bearing: the lease must stay valid for the
 * entire lifetime of the `prisma migrate deploy` child process, and must
 * be revoked only after that process has terminated (never while the
 * connection could still be in use). This is enforced by structure, not
 * by a check: the `spawn` promise resolves/rejects only from the child's
 * `close` event (an error alone does not imply exit), and
 * the settle-then-revoke sequence lives in a `finally` wrapped around
 * that promise — so it can only run once the child promise has settled.
 *
 * On SIGINT/SIGTERM, the signal handler kills the child (not the lease);
 * the awaited spawn promise then settles via the child's own `close`
 * event, and the same `finally` performs settle+revoke. This guarantees
 * revoke-after-exit on both the happy path and the interrupted path.
 */
export function makeArchonRunPhase(
  ctx: CLIPluginContext,
  projectPath: string,
  deps?: Partial<RunnerDeps>,
): RunPhaseFn {
  return async function runPhase(migration, phase): Promise<void> {
    const client = deps?.client ?? makeDynamicSecretsClient(makeVaultHttpAdapter(ctx.client));
    const spawn = deps?.spawn ?? nodeSpawn;
    const settleMs = deps?.settleMs ?? REVOKE_SETTLE_MS;

    const lease = await client.issueCredential(migration.roleId, { ttlSeconds: LEASE_TTL_SECONDS });
    let child: ReturnType<typeof nodeSpawn> | undefined;
    let interrupted = false;
    let failed = false;
    let migrationError: unknown;
    const onSignal = () => {
      interrupted = true;
      if (child && !child.killed) {
        try { child.kill('SIGTERM'); } catch { failed = true; }
      }
    };
    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);

    try {
      ctx.output?.info?.(`[archon] ${phase} lease ${lease.leaseId} (TTL ${LEASE_TTL_SECONDS}s)`);
      const url = composeEphemeralUrl(lease, migration.database ?? deps?.dbOverride);
      await new Promise<void>((resolve, reject) => {
        child = spawn(resolvePath(projectPath, 'node_modules/.bin/prisma'), ['migrate', 'deploy'], {
          cwd: projectPath,
          env: { ...process.env, DATABASE_URL: url, DIRECT_URL: url },
          stdio: ['ignore', 'inherit', 'inherit'],
        });
        child.on('error', () => { failed = true; });
        child.on('close', (code) => {
          if (failed || interrupted) reject(new Error('Prisma process failed or was interrupted'));
          else if (code !== 0) reject(new Error(`prisma migrate deploy exited ${code}`));
          else resolve();
        });
      });
    } catch (error) {
      failed = true;
      migrationError = error;
    }

    try {
      if (child && settleMs > 0) await new Promise((r) => setTimeout(r, settleMs));
      await revokeCredentialStrict(client, lease.leaseId, 'migration complete');
    } catch (error) {
      if (failed) throw new Error('Migration failed and revocation could not be confirmed. Check the lease.');
      throw error;
    } finally {
      process.removeListener('SIGINT', onSignal);
      process.removeListener('SIGTERM', onSignal);
    }
    if (failed) throw migrationError;
    if (interrupted) throw new Error('Migration interrupted after Prisma exit. Verify its status before continuing.');
  };
}
