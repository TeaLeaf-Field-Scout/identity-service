# Identity transactional delivery plan and approval request

## Observed boundaries

* Accounts.create normalizes through the controller and checks recipient policy before hashing. DrizzleAccountsRepository.create authorizes inside its transaction, allocates nextval, inserts the pending user, digest and create audit. Migration 0008 enforces normalized email uniqueness. Duplicate attempts can consume numbers because PostgreSQL sequences do not roll back.
* SMTP runs after commit. A crash before send leaves an unsent account. An IdentityDeliveryError invokes cancelPending in another authorized transaction. A lost acknowledgement can therefore invalidate a delivered link. Migration 0009 records activation_delivery_failed and allows narrowly verified Administrator recovery. The historical exception is never a future eligibility rule.
* Migration 0005 limits identity_outbox to account creation, authorization changes and session revocation. Keep these public integration events free of mail secrets. Reuse the transaction and indexing patterns with private delivery tables.
* Passwords.forgot reserves a rate limit, stores proof digests and returns an enumeration-resistant response even on send failure. The operator issues a five-minute grant after independent verification and revokes on send errors. Activation completion atomically replaces the placeholder, consumes proofs and records password_changed. Administrator login still requires MFA.
* The operator and Nest share SMTP. The local launcher validates both configurations and relay rules. The relay checks a single envelope and matching headers, then awaits Gmail's final response. Only local acceptance returns to the client. No durable per-message provider trace exists. The earlier non-receipt has no established cause.
* The frontend currently creates accounts, validates the activation link, submits a password and handles enrollment authorization at login. Keep those screens and the existing Create User form.

## Implementation order

1. Compatible work now covers internal typed results, sanitized instrumentation, accessible multipart templates, restricted synthetic delivery and isolated policy tests. No worker runs against live accounts. Keep the existing activation failure compensation until approved.
2. Approval A covers private schema 0010, grants, worker and encryption. Approval B covers the changed success and failure semantics and management contract below. Roll out A inert first. Require both approvals before any queued writes. No backfill, automatic recovery or resend for existing users.
3. Approval C covers provider, region, company domain, employee eligibility source, support contact, key ownership, retention, cost, DNS and infrastructure. Pilot synthetic recipients, verify delivery feedback and shutdown controls, then authorize production separately.

## Profiles

| Context | Transport | Eligibility and isolation |
| --- | --- | --- |
| Unconfigured | disabled | No email |
| Local operations | existing smtp on loopback with TLS | Preserve exact normalized list in backend, operator and relay, matching headers, authentication, certificate trust, DPAPI and launcher supervision |
| Synthetic development | isolated capture transport or loopback Mailpit | Exact approved .invalid mailboxes only. No Gmail credentials, routing or forwarding. Never point a real account at a sink |
| Automated integration | injected scripted in-memory sink | Test runtime rejects real SMTP. Use synthetic .invalid identities and disposable PostgreSQL. No production credentials, external network or real addresses |
| Production proposal | SES v2 API over TLS via a dedicated worker role | Verified company From and aligned return path, approved HTTPS origin and employee directory match. No per-person relay file. No development fallback |

### Isolated Mailpit setup

Use a separate development process and a disposable database. Do not edit the supervised development environment files. Bind the capture service only to loopback, disable forwarding and discard its messages after the test. Use the following non-secret values with SMTP user and password omitted.

```dotenv
NODE_ENV=development
IDENTITY_DELIVERY_PROVIDER=mailpit
IDENTITY_SMTP_HOST=127.0.0.1
IDENTITY_SMTP_PORT=1025
IDENTITY_SMTP_SECURE=false
IDENTITY_EMAIL_FROM=system@example.invalid
IDENTITY_DELIVERY_ALLOWED_RECIPIENTS=approved@example.invalid
WEB_APP_ORIGIN=http://localhost:5173
```

The profile restricts both sender and recipients to .invalid and checks the application origin for loopback. It cannot inspect the sink's forwarding configuration. Use npm test -- --runInBand for the injected transport suite and npm run test:postgres for disposable PostgreSQL with synthetic inboxes. No external mail service is required by either suite.

### What the compatible implementation records

The existing IdentityDelivery port returns a receipt. SMTP assigns a random attempt UUID as the local Message-ID local part. Structured log fields are attemptId, kind, transport, status and numeric responseCode when available. This identifier is generated locally and is not a provider queue ID. The relay can replace or omit upstream metadata. The logger is best effort and no history is persisted by this patch. Treat all SMTP successes as relay acceptance. Only explicit pre-DATA sender or recipient refusals are classified by SMTP code. Other exceptions default to uncertain. There are no automatic retries. The two security notice templates are callable internally with no new automatic triggers.

## Proposed transaction and state model

In one transaction lock and revalidate actor, permissions and authorization version. Normalize and validate an individual mailbox, validate directory eligibility, serialize requests by actor and idempotency key, and lock by normalized email before checking duplicates and allocating an ID. Retain the unique index as final protection. Never recycle sequence values. Insert pending identity and create audit, generate a random 256-bit proof, store only its digest in password_proofs and write its encrypted delivery intent. Any error rolls the transaction back. Keep Argon2id, session and MFA logic unchanged.

Use a fresh data key for each payload with managed envelope encryption and authenticated encryption. Bind intent UUID, target UUID, purpose, proof generation, address version and expiry as authenticated context. Store ciphertext, wrapped key, algorithm, nonce and tag in a private payload table. No plaintext outbox, URL, OTP, grant or provider payload in logs, traces, exceptions or dead letters. API can encrypt only. Only the worker can decrypt still-valid intents. Purge payload on acceptance, permanent failure, cancellation, consumption or expiry. Ambiguous results quarantine the payload, never replay it automatically. Rotate keys and test restore with sending disabled.

| Independent dimension | Values and evidence |
| --- | --- |
| Account | Pending, active, suspended or deactivated from users. Temporary delivery failures keep pending after approval |
| Proof | Outstanding, consumed by successful password transaction, cancelled with audit or expired by database time. Existing consumed_at alone cannot distinguish revocation from use |
| Dispatch | Queued, processing, temporary failure, exhausted, permanent failure, uncertain, relay accepted or provider accepted. Only a direct provider receipt or correlated trusted relay evidence supports provider acceptance |
| Feedback | Delayed, delivered to recipient server, bounced, complained or suppressed from authenticated provider events. No signal proves inbox placement or reading |

### Proposed 0010 objects and concurrency

* delivery_intent holds intent UUID, user FK, purpose, version, generation, opaque correlation ID, expiry, status, attempt count, available_at, lease ID, lease expiry and dispatch_started_at. Unique user/purpose/generation and partial unique live intent per user/purpose. Index status/available_at. Separate one-to-one delivery_payload with restricted grants.
* Append-only delivery_attempt and delivery_event store sanitized classifications, timestamps, provider, provider message ID, local ID and attempt UUID. Unique provider/account/region/event ID, plus semantic deduplication for redeliveries. Retain late evidence without regressing stronger states. Store suppression and management request deduplication separately. Link actor, target, reason, before/after, timestamp and correlation to new management and operator audit actions. No raw addresses in event logs.
* Only restricted functions can enqueue, claim, finalize, suppress or audit. No runtime access to payload reads or operator powers. Restrict function search paths and grants. A worker claims due rows with FOR UPDATE SKIP LOCKED and a short lease, commits, then rechecks account, generation, registered address, expiry, suppression and proof under lock. Fence all updates by lease ID. Commit a dispatch marker before network I/O. Never hold database locks across provider calls.
* A restart reclaims expired leases only before the marker. After the marker, an interrupted attempt becomes uncertain pending reconciliation. A late success must never resurrect a superseded proof. No exactly-once guarantee across provider and database. Use provider idempotency where supported. Correlation tags alone cannot prevent duplicates.
* At most four submissions with 30, 60 and 120 second delays plus bounded jitter for definitive transient nonacceptance only. Stop before expiry. Reject automatic retries for uncertain outcomes, hard bounces, complaints, rejection or suppression. Provider-managed delays do not trigger another send. Reconcile with event history before explicit resend.
* Resend under a target lock requires current management authorization, a pending account, verified address, no in-flight attempt, idempotency key, 60 second cooldown and a proposed maximum of three per hour per actor and target plus tenant limits. Revoke previous proofs and cancel intents atomically with the new generation. Cancel revokes proofs without activating or deleting the account. Activation consumption closes the intent in the same password transaction. Never change Company User ID. A delivered stale link remains unusable.
* Start with activation only. Retain the current synchronous OTP and operator grant paths until short TTL budgets, enumeration resistance and separate operator controls are tested. Never generate grants from delivery events.

## Contract proposal for review only

Changing POST /api/v1/accounts to mean pending plus durable enqueue on 201 removes the current synchronous delivery error guarantee even with the same DTO. Version or explicitly approve that semantic change. Require an idempotency key on the new write contract. Keep existing authentication endpoints unchanged.

Proposed management reads under /api/v1/accounts/{id}/invitation and /history return account status, dispatch, feedback, proof status, last attempt, expiry, safe reason enum, allowed actions, generation and paginated event times. Proposed POST /resend and /cancel under the invitation resource require idempotency and expected generation. Return 202 queued or 200 cancelled, with 401/403 for failed authentication or scope, 409 for stale or incompatible state and 429 with cooldown. Never return secrets, message bodies, provider diagnostics or links. Reauthorize on every read and write, including replay. Audit denied operations without revealing target existence.

Keep Create User styling. Add separate account and delivery badges on the management list and a detail panel with timestamps, accessible history, safe reasons and confirmation dialogs. Disable duplicate submissions and refresh after conflicts. Explain that acceptance does not confirm delivery. UI visibility never grants access.

## Provider and threat controls

Use SES configuration sets with opaque intent tags, provider message ID and verified domain. Publish to a restricted SNS topic and private SQS queue using scoped source ARN and account policies. Verify signed SNS envelopes using a maintained verifier, allowlist topic, region, account and certificate host, reject redirects, authenticate before parsing nested events and enforce timestamp windows and durable replay keys. Quarantine uncorrelated events. Do not expose public webhooks. Reject forged, stale, cross-tenant and replayed events. Do not let events update passwords, activate accounts or authorize sessions. Suppress hard bounces and complaints. Restrict access and retention for provider metadata.

Use separate accounts or credentials per environment, workload roles and managed secrets. Require verified DKIM signing, SPF on the custom MAIL FROM domain and DMARC alignment with the visible From domain. Monitor DMARC reports before increasing enforcement. Restrict allowed sender, template, audience and send quotas. No caller-supplied HTML, arbitrary destinations or bulk API. Alert on queue age, uncertain outcomes, bounces, complaints, throttles, suppression, expiry and missing feedback. Disable tracking and link rewriting for secrets. Keep the activation page free of third-party requests and redact query strings at every layer.

Before rollout verify migration and encrypted restore in isolation, exercise concurrent workers, forced crashes on both sides of dispatch, key failure, fake/replayed events, expiry and old-link rejection. Monitor canary traffic. On rollback stop intake and workers, preserve audit and pending intents and reconcile in-flight results before resuming. Never fall back to synchronous resend.

References for the proposed provider are [SES event fields](https://docs.aws.amazon.com/ses/latest/dg/event-publishing-retrieving-sns-contents.html), [SNS signature verification](https://docs.aws.amazon.com/sns/latest/dg/sns-verify-signature-of-message.html) and [DMARC alignment](https://docs.aws.amazon.com/ses/latest/dg/send-email-authentication-dmarc.html).
