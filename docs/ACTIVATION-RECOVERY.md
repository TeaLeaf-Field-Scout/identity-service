# Failed Administrator invitation recovery

Migration 0009 requires the existing identity_bootstrap NOLOGIN group. Deploy the
schema before starting the new account repository. Delivery failure during initial
creation now records activation_delivery_failed instead of generic deactivation.
This records an application delivery error. It does not certify SMTP rejection or
inbox status.

Verify the registered address and person independently. In an approved interactive
operator terminal, run the existing identity-operator.ts entry point with
recover-failed-activation and enter the UUID, Company User ID and registered email.
The function locks the account and requires an unused version-one proof revoked
in the cancellation transaction, matching creation and failure events by the same
actor, version two and no authentication, MFA or conflicting operator history.
PostgreSQL xmin correlation can be lost on logical restore or row rewrite. A
mismatch fails closed. Never edit history to make a record eligible.

The returned state must be inactive, pending and version three. Check the
activation_recovered management event linked to the operator audit by
operator_audit_id. Only then run reissue-admin-activation once. Stop on uncertain
delivery. Confirm receipt privately. After password establishment use the existing
independent issue-mfa-grant initial workflow following identity verification.
Never record passwords, links, codes, proof material or enrollment secrets.

## Eligibility and delivery

Historical exceptions require separate, time-bound owner approval tied to the original event and subject. The application cannot create an exception. A generic deactivation is insufficient. Do not relax version checks if a newer provisioning path has advanced the original account version. Escalate such cases for independent review.

See [registration delivery](REGISTRATION-DELIVERY.md) for restricted and account-based policies.
