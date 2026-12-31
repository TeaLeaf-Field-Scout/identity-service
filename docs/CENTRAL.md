# Central Identity integration

Build with npm ci --ignore-scripts and npm run build. Run node --test tests/central-identity.test.cjs after the build. The standard v1 service remains loopback-only with HS256 when CENTRAL_SERVICE is absent. For an isolated Central instance set CENTRAL_SERVICE=identity and JWT_ACCESS_TOKEN_TTL=3600. Use a separate database, issuer, audience and fresh credentials. Standard HS256 tokens do not transfer to Central. The startup validator still requires a random private JWT_SECRET.

Mount only the following files read-only under /run in the Identity container. Never include key material in the image or repository.

- sign.pem and verify.pem are a matching RSA PKCS8 private key and SPKI public key. Use RSA 3072 and set CENTRAL_KID to the hexadecimal SHA-256 digest of the public PEM bytes.
- ca.pem is the private network trust anchor. identity.pem and identity.key are the server certificate and key with DNS SAN identity. Keep the CA private key offline. Issue separate clientAuth certificates with unique CN values review, capture, cases and analytics. Only those services should hold their respective keys.

The public listener binds all container interfaces in Central mode. Publish PORT only on host loopback. Keep 3443 private. GET /.well-known/jwks.json exposes the public RS256 key. Verify kid, signature, issuer, audience, UUID subject and lifetime. The mobile audience adds -mobile. Use the delegated bearer over mutually authenticated HTTPS for GET /session and POST /api/v2/internal/authorization/evaluate on port 3443. GET /session checks live account state, session validity, version and Administrator assurance. Membership returned to Review is not a grant.

Send permission and scope with estateId and divisionId public codes for an exact check. Review queue collection checks use scopes with up to 16 distinct pairs per request. Split up to 100 memberships into batches. Use only ALLOW scopes before validUntil. DENY, transport errors and all non-success responses must deny access. Only review.queue.read_scoped and review.details.read are eligible. History and proposed business permissions remain unavailable. Keep the original v1 evaluator separate.
