# Identity registration and delivery modes

Create User is the only normal registration entry point. Authenticate with an active MFA Administrator session and identity.users.manage. Submit the name, email and role. Identity trims and lowercases the address and validates it. The database enforces normalized uniqueness. A new account stays pending until activation. Each request generates a single expiring invitation and keeps only its digest in the proof store. The response contains no proof. A duplicate email remains a conflict. Account-specific recovery, enrollment and security messages use the existing registered account workflows. There is no general mail API.

## Development configuration

- Disabled is the provider default. Tests reject real SMTP configuration.
- Restricted mode is the local default. Set IDENTITY_DELIVERY_RECIPIENT_MODE=restricted and IDENTITY_DELIVERY_ALLOWED_RECIPIENTS to exact normalized addresses. Mailpit requires isolated loopback on 1025 and synthetic .invalid addresses. Do not copy live relay secrets into fixtures.
- Normal registration uses IDENTITY_DELIVERY_PROVIDER=smtp and IDENTITY_DELIVERY_RECIPIENT_MODE=account with an empty recipient list. Use 127.0.0.1 port 2465, implicit TLS, authenticated identity user, verified sender, trusted relay certificate and the existing web origin. IDENTITY_DELIVERY_RELAY_KEY is a distinct random 32-byte base64url secret provisioned privately to the runtime and operator. Never use JWT, MFA, SMTP or Gmail secrets as the message key. No recipient configuration changes are required for account creation.
- The private relay reads mode, local SMTP credential and relayKey from its protected relay.json. For a separate restricted relay use mode restricted and an exact allowedRecipients array. The launcher compares both private environment files with the relay settings and verifies the deployed policy module matches scripts/identity-relay-policy.cjs. Use centralized startup after mode or key changes, never per recipient. The Gmail app password remains in DPAPI storage.
- These modes are local. Production uses its separate existing approval, provider, TLS and HTTPS requirements. Omit the development mode and relay key there. No deployment is implied.

## Security and operational behavior

Identity signs the MIME bytes, sender, recipient and timestamp with HMAC-SHA256. The private account-mode relay requires authenticated TLS, exact sender, one matching envelope recipient, matching headers, a recognized Identity subject and message ID, and a recent valid proof. The relay strips the private proof before forwarding. It rejects timestamps outside two minutes and remembers accepted signatures in process memory for four minutes. Restart clears replay memory. Keep clocks synchronized. The Gmail response remains the upstream acceptance check. SMTP acceptance does not prove inbox delivery.

Create User is throttled at 30 attempts per minute per client IP in the current Nest process, in addition to existing authentication and recovery controls. The relay caps validated messages at 120 per minute per process. Neither counter coordinates multiple hosts. Avoid automatic retries after an ambiguous provider response. Review existing management audit data and sanitized attempt IDs before any recovery. Never log MIME, credential values, tokens or private authorization headers.

## Verification

Run the backend build and normal regression commands. Run node --test tests/relay-policy.test.cjs after building. Its optional loopback integration uses ISOLATED_SMTP_DIR pointing to the local private relay installation and NODE_EXTRA_CA_CERTS pointing to its relay certificate. It starts a separate ephemeral TLS receiver with synthetic credentials and no forwarding transport. Never test by sending live employee messages.

Recipient eligibility does not provide remote connectivity. An invitation generated with a localhost origin requires access to both the frontend and Identity API on the recipient's machine. Verify that connectivity before inviting a remote colleague.
