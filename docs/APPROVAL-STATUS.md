# Identity and Capture approval status

16 December 2026

Identity Integration Package **v1.5.0** is the baseline. Capture API **Revision 7.3**,
P0 DTO draft 6 and state design draft 4 are the current design references.
State design draft 4 governs precedence. The v2 OpenAPI is proposed.

Conditional P0 contract-design concurrence is maintained for seven routes.
Operational implementation has no approval. The 66 Capture acceptance scenarios
are specified only. None has been implemented, executed or passed.

All four Capture permissions remain operationally disabled.

- `capture.observation.submit`
- `capture.observation.read_own`
- `capture.observation.read_scoped`
- `capture.quarantine.inspect`

Disease Expert access remains disabled. This repository contains no Phase 11G
integration, authorization evaluator, JWT or JWKS implementation, permission
seeds, storage configuration or event publisher.

## Outstanding blockers

1. Obtain the missing authorization denial and revocation test specification draft 2.
2. Correct restart concurrency scenario 11 in state draft 4. Distinguish a committed identical retry, a live reservation, competing keys and an obsolete generation.
3. Reconcile the provisional upload authorization retry budget with slow streaming and the required pre-attachment check. No timing values are configured here.
4. Obtain Mobile v0.9 concurrence on expired-submission conflicts, restart, receipt reconciliation and authentication recovery.
5. Obtain security acceptance for the residual authorization-to-commit window, staged upload exposure and previously issued signed links.
6. Obtain separate operational implementation approval before introducing schemas, endpoints, storage adoption, live integration or permission activation.

This record summarizes existing decisions. It grants no implementation authority.
