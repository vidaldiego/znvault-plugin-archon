import type { CLIPluginContext } from '@zincapp/znvault-deploy-core';
import { origin, type Source } from './catalog.js';

type Context = Pick<CLIPluginContext, 'client' | 'getConfig'>;
type Secret = {
  id: string;
  type: string;
  subType?: string;
  version: number;
  protectionMode?: string;
  updatedAt?: string;
  data?: { privateKey?: string | { filename?: string; content?: string }; passphrase?: unknown };
};

export function secretId(value: string): string {
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/iu.test(value)) {
    throw new Error('Use the custodial SSH secret UUID.');
  }
  return value.toLowerCase();
}

function vaultError(error: unknown): Error {
  const { statusCode, errorCode } = (error ?? {}) as { statusCode?: number; errorCode?: string };
  if (statusCode === 401 || errorCode === 'SECRET_REQUIRES_USER_SESSION') {
    return new Error('Custodian requires an unlocked nominative human session. Log in to the custodian and retry.');
  }
  if (statusCode === 403 || statusCode === 404 || /^SECRET_USER_GRANT_/u.test(errorCode ?? '')) {
    return new Error('Custodial credential unavailable or denied. Check the SSH secret UUID, permissions and nominative grant.');
  }
  if (statusCode && statusCode < 500) return new Error('Custodian refused the request.');
  return new Error('Custodian unavailable. Check network, TLS and Vault availability.');
}

export async function readSealedKey(
  ctx: Context, source: Extract<Source, { kind: 'sealed' }>, targetVault: string | undefined, operator: string,
): Promise<Buffer> {
  const vault = origin(source.origin);
  const id = secretId(source.id);
  if (!targetVault || origin(targetVault) === vault || new URL(targetVault).hostname === new URL(vault).hostname) {
    throw new Error('An independent custodial Vault and a distinct target Vault must be recorded.');
  }
  const requireProfile = () => {
    const client = ctx.client as Context['client'] & { getBaseUrl?: () => string; getInsecure?: () => boolean };
    const config = ctx.getConfig() as ReturnType<Context['getConfig']> & {
      insecure?: boolean; credentials?: { username?: string };
    };
    if (typeof client.getBaseUrl !== 'function' || typeof client.getInsecure !== 'function') {
      throw new Error('User-Sealed recovery requires a Vault CLI with effective TLS transport inspection.');
    }
    if (origin(config.url) !== vault || config.insecure !== false ||
      origin(client.getBaseUrl()) !== vault || client.getInsecure() !== false) {
      throw new Error('Select the recorded custodial Vault profile with TLS verification enabled.');
    }
    if (config.credentials?.username !== operator) {
      throw new Error('Log in to the custodian as the recorded human operator.');
    }
  };
  requireProfile();

  const path = `/v1/secrets/${id}`;
  const metadata = async () => {
    requireProfile();
    return ctx.client.get<Secret>(`${path}/meta`).catch((error: unknown) => { throw vaultError(error); });
  };
  const meta = await metadata();
  if (meta?.id !== id || meta.type !== 'opaque' || meta.subType !== 'ssh_key' ||
    meta.protectionMode !== 'USER_SESSION_ONLY' || !Number.isSafeInteger(meta.version) || !meta.updatedAt) {
    throw new Error('The selected credential must be a User-Sealed SSH key (ssh_key).');
  }
  requireProfile();
  const secret = await ctx.client.post<Secret>(`${path}/decrypt?resolve=false`, {}).catch((error: unknown) => {
    throw vaultError(error);
  });
  requireProfile();
  if (secret?.id !== id || secret.version !== meta.version || secret.type !== 'opaque' || secret.subType !== 'ssh_key') {
    throw new Error('Custodial SSH credential changed during retrieval. Retry explicitly.');
  }
  const after = await metadata();
  requireProfile();
  if (after?.id !== id || after.type !== meta.type || after.subType !== meta.subType ||
    after.protectionMode !== meta.protectionMode || after.version !== meta.version || after.updatedAt !== meta.updatedAt) {
    throw new Error('Custodial SSH credential changed during retrieval. Retry explicitly.');
  }
  const key = secret.data?.privateKey;
  if (secret.data?.passphrase || !key) throw new Error('The sealed SSH key must be directly loadable by OpenSSH.');
  if (typeof key === 'string' && key.length <= 16384) {
    return Buffer.from(key.endsWith('\n') ? key : key + '\n');
  }
  if (typeof key === 'object' && typeof key.content === 'string' && key.content.length <= 24576 &&
    /^[A-Za-z0-9+/]+={0,2}$/u.test(key.content)) {
    const bytes = Buffer.from(key.content, 'base64');
    if (bytes.at(-1) === 10) return bytes;
    const terminated = Buffer.concat([bytes, Buffer.from('\n')]);
    bytes.fill(0);
    return terminated;
  }
  throw new Error('Invalid User-Sealed SSH private key payload.');
}
