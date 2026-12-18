import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import {
  checkServerIdentity,
  TLSSocket,
  createSecureContext,
  type PeerCertificate,
} from 'node:tls';
import type { Socket } from 'node:net';
import type { ServerOptions } from 'node:https';
import type { ConfigService } from '@nestjs/config';
import {
  reviewKeys,
  isReviewKey,
  type ReviewKey,
} from '../src/domain/permissions';
import type { Caller, Evaluation } from '../src/domain/evaluation';
import {
  CommonAuthorization,
  EvaluationFailure,
  type Delegation,
  type WorkspaceAuthority,
  type DecisionStore,
} from '../src/application/use-cases/common-authorization';
import type { ServiceAuthentication } from '../src/presentation/controllers/common-authorization';

// Proposed local URI profile. A server identity is never a downstream caller.
export const identities = Object.freeze({
  Identity: 'urn:tealeaf:service:identity-service',
  Capture: 'urn:tealeaf:service:capture-service',
  Review: 'urn:tealeaf:service:review-service',
  Cases: 'urn:tealeaf:service:cases-service',
  Analytics: 'urn:tealeaf:service:analytics-service',
});
const callers: readonly Caller[] = ['Capture', 'Review', 'Cases', 'Analytics'];
const clientUsage = '1.3.6.1.5.5.7.3.2',
  serverUsage = '1.3.6.1.5.5.7.3.1';
const fingerprint = /^(?:[A-F0-9]{2}:){31}[A-F0-9]{2}$/;
function invalid(): never {
  throw new Error('Invalid isolated mTLS configuration');
}
function leaf(cert: X509Certificate, usage: string) {
  const now = Date.now();
  return (
    !cert.ca &&
    cert.keyUsage?.length === 1 &&
    cert.keyUsage[0] === usage &&
    Date.parse(cert.validFrom) <= now &&
    now < Date.parse(cert.validTo)
  );
}

export function readMtls(config: ConfigService) {
  const enabled = config.get<string>('IDENTITY_MTLS_ENABLED') ?? 'false';
  if (enabled === 'false') return undefined;
  if (enabled !== 'true' || process.env.NODE_ENV !== 'test') invalid();
  function path(key: string) {
    const value = config.get<string>('IDENTITY_MTLS_' + key);
    if (!value || !isAbsolute(value)) invalid();
    return value;
  }
  function timeout(key: string) {
    const value = config.get<string>('IDENTITY_MTLS_' + key) ?? '';
    if (!/^[1-9]\d*$/.test(value) || Number(value) > 30000) invalid();
    return Number(value);
  }
  return {
    ca: path('CA_FILE'),
    cert: path('CERT_FILE'),
    key: path('KEY_FILE'),
    policy: path('POLICY_FILE'),
    handshake: timeout('HANDSHAKE_MS'),
    request: timeout('REQUEST_MS'),
  };
}
type Config = NonNullable<ReturnType<typeof readMtls>>;

// Direct issuance by an explicit, single local test root. Never use default roots.
export function serverOptions(config: Config): ServerOptions {
  if (process.env.NODE_ENV !== 'test') invalid();
  try {
    const ca = readFileSync(config.ca, 'utf8').trim();
    const root = new X509Certificate(ca);
    const cert = readFileSync(config.cert, 'utf8').trim(),
      server = new X509Certificate(cert);
    if (
      !root.ca ||
      root.toString().trim() !== ca.replaceAll('\r\n', '\n') ||
      !root.verify(root.publicKey) ||
      !(
        Date.parse(root.validFrom) <= Date.now() &&
        Date.now() < Date.parse(root.validTo)
      ) ||
      !server.checkIssued(root) ||
      !server.verify(root.publicKey) ||
      !leaf(server, serverUsage) ||
      server.subjectAltName !== 'DNS:localhost, URI:' + identities.Identity
    )
      invalid();
    const options: ServerOptions = {
      ca,
      cert,
      key: readFileSync(config.key),
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      maxVersion: 'TLSv1.3',
      handshakeTimeout: config.handshake,
      requestTimeout: config.request,
      headersTimeout: config.request,
      keepAliveTimeout: config.request,
    };
    createSecureContext(options);
    return options;
  } catch {
    return invalid();
  }
}

// Called by a verifying HTTPS client after chain validation.
export function verifyServer(host: string, peer: PeerCertificate) {
  const err = checkServerIdentity(host, peer);
  if (err) return err;
  const cert = new X509Certificate(peer.raw);
  if (
    !leaf(cert, serverUsage) ||
    cert.subjectAltName !== 'DNS:localhost, URI:' + identities.Identity
  )
    return Error('Unexpected Identity certificate');
  return undefined;
}
export interface Policy {
  validUntil: number;
  revoked: string[];
  clients: {
    caller: Caller;
    enabled: boolean;
    pins: { sha256: string; until: number }[];
    operations: ReviewKey[];
  }[];
}
function validDeadline(n: number) {
  return Number.isSafeInteger(n) && n > 0;
}
function exactFields(value: object, fields: string[]) {
  if (
    Object.keys(value).length !== fields.length ||
    !fields.every((k) => Object.hasOwn(value, k))
  )
    invalid();
}
function compile(policy: Policy) {
  exactFields(policy, ['validUntil', 'revoked', 'clients']);
  const services = new Map<Caller, Policy['clients'][number]>();
  const pins = new Set<string>();
  if (
    !validDeadline(policy.validUntil) ||
    !Array.isArray(policy.clients) ||
    !Array.isArray(policy.revoked) ||
    policy.revoked.some((p) => typeof p !== 'string' || !fingerprint.test(p))
  )
    invalid();
  for (const entry of policy.clients) {
    exactFields(entry, ['caller', 'enabled', 'pins', 'operations']);
    if (
      !callers.includes(entry.caller) ||
      services.has(entry.caller) ||
      typeof entry.enabled !== 'boolean' ||
      !Array.isArray(entry.operations) ||
      entry.operations.some(
        (op) =>
          entry.caller !== 'Review' ||
          !isReviewKey(op) ||
          !reviewKeys.includes(op),
      ) ||
      !Array.isArray(entry.pins) ||
      !entry.pins.length
    )
      invalid();
    for (const pin of entry.pins) {
      exactFields(pin, ['sha256', 'until']);
      if (
        typeof pin.sha256 !== 'string' ||
        !fingerprint.test(pin.sha256) ||
        !validDeadline(pin.until) ||
        pins.has(pin.sha256)
      )
        invalid();
      pins.add(pin.sha256);
    }
    services.set(entry.caller, entry);
  }
  return { services, validUntil: policy.validUntil, revoked: policy.revoked };
}

export class PeerTrust implements ServiceAuthentication {
  private current?: ReturnType<typeof compile>;
  private readonly revoked = new Set<string>();
  private readonly root: X509Certificate;
  constructor(private readonly config: Config) {
    if (process.env.NODE_ENV !== 'test') invalid();
    try {
      this.root = new X509Certificate(readFileSync(config.ca));
      if (!this.root.ca || !this.root.verify(this.root.publicKey)) invalid();
    } catch {
      invalid();
    }
    this.reload();
  }
  reload() {
    this.current = undefined;
    try {
      const loaded = compile(
        JSON.parse(readFileSync(this.config.policy, 'utf8')) as Policy,
      );
      for (const pin of loaded.revoked) this.revoked.add(pin);
      this.current = loaded;
    } catch {
      invalid();
    }
  }
  private state() {
    if (!this.current || Date.now() >= this.current.validUntil)
      throw new EvaluationFailure(503);
    return this.current;
  }
  async authenticate(socket: Socket): Promise<Caller | undefined> {
    if (
      !(socket instanceof TLSSocket) ||
      socket.authorized !== true ||
      socket.destroyed ||
      socket.isSessionReused()
    )
      return;
    const cert = socket.getPeerX509Certificate();
    if (
      !cert ||
      !leaf(cert, clientUsage) ||
      !(
        Date.parse(this.root.validFrom) <= Date.now() &&
        Date.now() < Date.parse(this.root.validTo)
      ) ||
      !cert.checkIssued(this.root) ||
      !cert.verify(this.root.publicKey) ||
      this.revoked.has(cert.fingerprint256)
    )
      return;
    const caller = callers.find(
      (k) => cert.subjectAltName === 'URI:' + identities[k],
    );
    if (!caller) return;
    const entry = this.state().services.get(caller);
    if (
      entry?.enabled &&
      entry.pins.some(
        (p) => p.sha256 === cert.fingerprint256 && Date.now() < p.until,
      )
    )
      return caller;
  }
  allows(caller: Caller, permission: string) {
    const entry = this.state().services.get(caller);
    return (
      entry?.enabled === true &&
      isReviewKey(permission) &&
      entry.operations.includes(permission)
    );
  }
}

// Local service policy may narrow, never expand, the shared evaluator.
export class RestrictedEvaluation extends CommonAuthorization {
  constructor(
    store: DecisionStore,
    workspace: WorkspaceAuthority,
    private readonly trust: PeerTrust,
  ) {
    super(store, workspace);
  }
  override async evaluate(caller: Caller, user: Delegation, query: Evaluation) {
    if (!this.trust.allows(caller, query.permission))
      throw new EvaluationFailure(403);
    return super.evaluate(caller, user, query);
  }
}
