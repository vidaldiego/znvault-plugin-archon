import type { CLIPluginContext } from '@zincapp/znvault-deploy-core';
import type { Command } from 'commander';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { existsSync, readFileSync } from 'node:fs';
import { Catalog, identifier, isFido, origin, parsePublicKey, prepareTarget, resolveTarget, targetName,
  type Binding, type Credential, type Entry, type Receipt, type Source } from './catalog.js';
import { readSealedKey, secretId } from './custodian.js';
import { freshSsh } from './openssh.js';

const defaultSsh = '/usr/bin/ssh';

function clientFor(ssh: string | undefined, credential: Credential): string {
  if (ssh) return ssh;
  if (credential.source.kind === 'fido') {
    const homebrew = ['/opt/homebrew/opt/openssh/bin/ssh', '/usr/local/opt/openssh/bin/ssh'].find(existsSync);
    if (homebrew) return homebrew;
  }
  return defaultSsh;
}

function operatorId(value: string): string {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.@/-]{0,127}$/u.test(value)) throw new Error('Invalid operator.');
  return value;
}

function binding(entry: Entry, name: string | undefined, active = true): Binding {
  const available = entry.bindings.filter((item) => (!name || item.name === name) &&
    (item.state === 'active' || (!active && item.state === 'pending')));
  if (available.length > 1) throw new Error('Multiple recovery credentials are active. Select one with --credential.');
  if (!available[0]) throw new Error('The requested recovery credential is absent, inactive or revoked.');
  return available[0];
}

function current(targets: Entry[], entry: Entry, expected?: Binding): Entry {
  const now = targets.find((target) => target.id === entry.id && target.revision === entry.revision);
  if (!now) throw new Error('The recovery target changed. Retry with the current catalogue.');
  if (expected && !now.bindings.some((item) => JSON.stringify(item) === JSON.stringify(expected))) {
    throw new Error('The recovery credential changed. Retry with the current catalogue.');
  }
  return now;
}

function receipt(entry: Entry, kind: Receipt['kind'], result: string, credential?: Credential, observer?: string): Receipt {
  const record: Receipt = { at: new Date().toISOString(), revision: entry.revision, kind, result };
  if (credential) {
    record.credential = credential.name;
    record.fingerprint = credential.key.fingerprint;
    record.operator = observer ?? credential.operator;
  }
  entry.receipts.push(record);
  return record;
}

function show(entry: Entry, result: Receipt): string {
  return `${targetName(entry)} (Archon ${entry.id}) ${result.kind} ${result.result}` +
    (result.operator ? ` · ${result.operator} · ${result.credential} ${result.fingerprint}` : '') + ` · ${result.at}`;
}

function status(entry: Entry) {
  const receipts = entry.receipts.filter((record) => record.revision === entry.revision).reverse();
  return {
    id: entry.id, site: entry.site, name: entry.name, address: entry.address, port: entry.port,
    account: entry.account, hostFingerprint: entry.hostKey.fingerprint, verifiedAt: entry.verifiedAt,
    lastAutomatic: receipts.find((record) => record.kind === 'automatic') ?? null,
    lastHumanAuthentication: receipts.find((record) => record.kind === 'human' && record.result === 'authenticated') ?? null,
    credentials: entry.bindings.map((item) => ({ name: item.name, operator: item.operator, state: item.state,
      kind: item.source.kind, fingerprint: item.key.fingerprint,
      lastHumanAuthentication: receipts.find((record) => record.kind === 'human' &&
        record.result === 'authenticated' && record.credential === item.name) ?? null,
      lastRevocationCheck: receipts.find((record) => record.kind === 'revocation' && record.credential === item.name) ?? null,
    })),
  };
}

function reportFailure(result: string): string {
  switch (result) {
    case 'host-unverified': return 'Host key verification failed. Verify the current host key through the trusted channel.';
    case 'unreachable': return 'SSH management address is unreachable.';
    case 'rejected': return 'The server rejected the selected recovery credential.';
    case 'key-accepted': return 'The server accepted the public key but the selected credential did not complete authentication.';
    default: return 'Fresh SSH authentication could not be verified.';
  }
}

export function registerRecoveryCommands(archon: Command, ctx: CLIPluginContext): void {
  const catalog = () => new Catalog(join(process.env.ZNVAULT_CONFIG_DIR ?? join(homedir(), '.znvault'), 'archon', 'ssh-recovery'));
  const load = (store: Catalog, selector: string) => resolveTarget(store.read().targets, selector);

  async function attempt(store: Catalog, entry: Entry, item: Binding, ssh: string | undefined, interactive: boolean, old?: Binding) {
    let outcome: Awaited<ReturnType<typeof freshSsh>>;
    try {
      outcome = await freshSsh(clientFor(ssh, item), entry, interactive ? 'connect' : 'prove', {
        credential: item,
        loadKey: () => {
          if (item.source.kind !== 'sealed') throw new Error('Expected a sealed SSH credential.');
          const global = archon.parent?.opts<{ url?: string; insecure?: boolean; local?: boolean }>();
          if (global?.url || global?.insecure || global?.local || process.env.ZNVAULT_URL) {
            throw new Error('Use the custodial profile directly. Vault URL, TLS and local-mode overrides are disabled for recovery.');
          }
          return readSealedKey(ctx, item.source, entry.targetVault, item.operator);
        },
      }, () => {
        const { targets } = store.read();
        current(targets, entry, item);
        if (old) current(targets, entry, old);
      });
    } catch (error) {
      store.update(({ targets }) => {
        const record = receipt(current(targets, entry), interactive ? 'session' : 'human', 'credential-or-client-unavailable', item);
        ctx.output.warn(show(entry, record));
      });
      throw error;
    }

    const record = store.update(({ targets }) => {
      const now = current(targets, entry, item);
      if (old) current(targets, entry, old);
      if (outcome.result === 'authenticated' && !interactive && !old &&
        !now.bindings.some((previous) => previous.operator === item.operator && previous.state === 'active')) {
        now.bindings.find((previous) => previous.name === item.name)!.state = 'active';
      }
      if (outcome.result === 'authenticated' && old) {
        now.bindings.find((previous) => previous.name === item.name)!.state = 'active';
        now.bindings.find((previous) => previous.name === old.name)!.state = 'retiring';
      }
      return receipt(now, interactive ? 'session' : 'human', outcome.result, item);
    });
    ctx.output.info(show(entry, record));
    if (outcome.result !== 'authenticated') throw new Error(reportFailure(outcome.result));
    if (interactive && outcome.code !== 0) process.exitCode = outcome.code;
  }

  archon.command('ssh <machine>')
    .description('Open a fresh recovery SSH session against the prepared catalogue')
    .requiredOption('--recovery', 'Use the explicit human recovery credential')
    .option('--credential <name>', 'Select an active recovery credential')
    .option('--ssh-client <path>', 'Absolute OpenSSH client path')
    .action(async (selector: string, opts: { credential?: string; sshClient?: string }) => {
      const store = catalog();
      const entry = load(store, selector);
      await attempt(store, entry, binding(entry, opts.credential), opts.sshClient, true);
    });

  const recovery = archon.command('ssh-recovery').description('Prepare and verify human SSH recovery');

  recovery.command('prepare <archon-id>')
    .description('Bind authenticated Archon inventory to an independently verified host key')
    .requiredOption('--archon <origin>', 'Archon inventory origin')
    .requiredOption('--inventory <file>', 'Response from GET /api/machines/<id> on that Archon')
    .requiredOption('--account <name>', 'Nominative human SSH account')
    .requiredOption('--host-key <file>', 'Complete public host key')
    .requiredOption('--verified-fingerprint <sha256>', 'Fingerprint verified via console or established administration')
    .option('--target-vault <origin>', 'Vault service being recovered (required for custodial access)')
    .option('--replace', 'Replace an existing binding after verifying the management tuple')
    .action((id: string, opts: { archon: string; inventory: string; account: string; hostKey: string;
      verifiedFingerprint: string; replace?: boolean; targetVault?: string }) => {
      let inventory: unknown;
      try {
        inventory = JSON.parse(readFileSync(opts.inventory, 'utf8')) as unknown;
      } catch {
        throw new Error('Cannot read the Archon machine JSON response.');
      }
      const target = prepareTarget(Number(id), inventory, opts.archon, opts.account,
        readFileSync(opts.hostKey, 'utf8'), opts.verifiedFingerprint, opts.targetVault);
      catalog().prepare(target, opts.replace === true);
      ctx.output.success(`${targetName(target)} (Archon ${target.id}) pinned to ${target.hostKey.fingerprint}.`);
    });

  recovery.command('enroll <machine>')
    .description('Record a candidate and print the public authorized_keys line for the administrator')
    .requiredOption('--credential <name>', 'Unique credential name across the catalogue')
    .requiredOption('--operator <id>', 'Nominative operator (custodian login for a sealed key)')
    .requiredOption('--public-key <file>', 'Public SSH credential')
    .option('--handle <path>', 'Local OpenSSH FIDO handle')
    .option('--custodian <origin>', 'Independent Vault origin for a User-Sealed SSH key')
    .option('--secret-id <uuid>', 'User-Sealed SSH secret UUID in the custodian')
    .action((selector: string, opts: { credential: string; operator: string; publicKey: string;
      handle?: string; custodian?: string; secretId?: string }) => {
      const name = identifier(opts.credential, 'credential name');
      const operator = operatorId(opts.operator);
      const key = parsePublicKey(readFileSync(opts.publicKey, 'utf8'));
      let source: Source;
      if (opts.handle && !opts.custodian && !opts.secretId && isFido(key)) {
        source = { kind: 'fido', handle: resolve(opts.handle) };
      } else if (!opts.handle && opts.custodian && opts.secretId && !isFido(key)) {
        source = { kind: 'sealed', origin: origin(opts.custodian), id: secretId(opts.secretId) };
      } else {
        throw new Error('Select one matching credential source: a FIDO handle or a User-Sealed SSH secret.');
      }

      catalog().update(({ targets }) => {
        const entry = resolveTarget(targets, selector);
        if (entry.bindings.some((item) => item.name === name)) throw new Error('This credential is already recorded for the machine.');
        if (source.kind === 'sealed' && (!entry.targetVault ||
          new URL(entry.targetVault).hostname === new URL(source.origin).hostname)) {
          throw new Error('Record a target Vault distinct from the independent custodian before enrollment.');
        }
        const same = targets.flatMap((item) => item.bindings).filter((item) => item.name === name || item.key.text === key.text);
        if (same.some((item) => item.name !== name || item.key.text !== key.text || item.operator !== operator ||
          JSON.stringify(item.source) !== JSON.stringify(source) || item.state === 'revoked' || item.state === 'retiring')) {
          throw new Error('Credential conflicts with an existing or retired binding.');
        }
        entry.bindings.push({ name, operator, key, source, state: 'pending' });
      });
      const restrictions = isFido(key) ? 'verify-required,no-agent-forwarding,no-port-forwarding,no-X11-forwarding' :
        'no-agent-forwarding,no-port-forwarding,no-X11-forwarding';
      ctx.output.info(`${restrictions} ${key.text} archon-recovery-${name}`);
    });

  recovery.command('prove <machine>')
    .description('Authenticate in an independent SSH session and record the result')
    .requiredOption('--credential <name>', 'Candidate or active credential')
    .option('--ssh-client <path>', 'Absolute OpenSSH client path')
    .action(async (selector: string, opts: { credential: string; sshClient?: string }) => {
      const store = catalog();
      const entry = load(store, selector);
      await attempt(store, entry, binding(entry, opts.credential, false), opts.sshClient, false);
    });

  recovery.command('rotate <machine>')
    .description('Prove the installed replacement before marking the old authorization for removal')
    .requiredOption('--from <name>', 'Active credential')
    .requiredOption('--to <name>', 'Installed candidate replacement')
    .option('--ssh-client <path>', 'Absolute OpenSSH client path')
    .action(async (selector: string, opts: { from: string; to: string; sshClient?: string }) => {
      const store = catalog();
      const entry = load(store, selector);
      const old = binding(entry, opts.from);
      const replacement = binding(entry, opts.to, false);
      if (replacement.state !== 'pending' || replacement.operator !== old.operator) {
        throw new Error('Select a new pending credential for the same operator.');
      }
      await attempt(store, entry, replacement, opts.sshClient, false, old);
      ctx.output.info(`Replacement active on ${targetName(entry)}. Remove ${old.key.fingerprint} via the administrative channel, then verify revocation.`);
    });

  recovery.command('revoke <credential>')
    .description('Retire a credential locally and verify public-key rejection on each affected machine')
    .requiredOption('--operator <id>', 'Operator conducting the public revocation check')
    .option('--ssh-client <path>', 'Absolute OpenSSH client path')
    .action(async (name: string, opts: { operator: string; sshClient?: string }) => {
      const operator = operatorId(opts.operator);
      const store = catalog();
      const affected = store.update(({ targets }) => {
        const entries = targets.flatMap((entry) => entry.bindings.filter((item) => item.name === name)
          .map((item) => ({ entry, item })));
        if (entries.length === 0) throw new Error('Credential is absent from the recovery catalogue.');
        for (const { item } of entries) item.state = 'retiring';
        return entries;
      });
      const pending: string[] = [];
      for (const { entry, item } of affected) {
        let outcome = 'inconclusive';
        try {
          ({ result: outcome } = await freshSsh(opts.sshClient ?? defaultSsh, entry, 'revoke', { credential: item, loadKey: async () => {
            throw new Error('Revocation check can only use the public key.');
          } }));
        } catch {
          // A local failure leaves this host pending and does not skip the others.
        }
        try {
          const record = store.update(({ targets }) => {
            const now = current(targets, entry, item);
            if (outcome === 'rejected') now.bindings.find((candidate) => candidate.name === name)!.state = 'revoked';
            return receipt(now, 'revocation', outcome, item, operator);
          });
          ctx.output.info(show(entry, record));
        } catch {
          outcome = 'inconclusive';
        }
        if (outcome !== 'rejected') pending.push(targetName(entry));
      }
      if (pending.length) throw new Error(`Revocation verification pending on ${pending.join(', ')}. Check the server authorization and retry.`);
      ctx.output.success(`Revocation verified on ${affected.length} machine(s).`);
    });

  recovery.command('probe <machine>')
    .description('Check reachability and the pinned host key without a human credential')
    .option('--ssh-client <path>', 'Absolute OpenSSH client path')
    .action(async (selector: string, opts: { sshClient?: string }) => {
      const store = catalog();
      const entry = load(store, selector);
      const outcome = await freshSsh(opts.sshClient ?? defaultSsh, entry, 'probe');
      const record = store.update(({ targets }) => receipt(current(targets, entry), 'automatic', outcome.result));
      ctx.output.info(show(entry, record));
      if (outcome.result !== 'host-confirmed') throw new Error(reportFailure(outcome.result));
    });

  recovery.command('status [machine]')
    .description('Show latest automatic and human receipts separately')
    .option('--json', 'Output receipt summary as JSON')
    .action((selector: string | undefined, opts: { json?: boolean }) => {
      const { targets } = catalog().read();
      const summaries = (selector ? [resolveTarget(targets, selector)] : targets).map(status);
      if (opts.json) {
        process.stdout.write(JSON.stringify(summaries, null, 2) + '\n');
        return;
      }
      const describe = (record: Receipt | null) => record ? `${record.at} · ${record.result}` : '—';
      ctx.output.table(['Machine', 'ID', 'Automatic', 'Human authentication', 'Credentials'], summaries.map((entry) => [
        `${entry.site}/${entry.name}`, entry.id, describe(entry.lastAutomatic), describe(entry.lastHumanAuthentication),
        entry.credentials.map((item) => `${item.name} (${item.state})`).join(', ') || '—',
      ]));
    });
}
