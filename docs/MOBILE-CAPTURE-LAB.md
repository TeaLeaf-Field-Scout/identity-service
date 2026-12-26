# Mobile and Capture lab • approval B

Request one synthetic Mobile Integration Worker, role FIELD_WORKER, owner-controlled unique sink mailbox, one estate EST-LAB-01 and its division DIV-LAB-01 with one active assignment in a dedicated development lab. Validate code constraints before insert. Use generated internal UUIDs and next generated Company User ID. No reserved ID, sequence reset, shared employee or direct SQL activation. field_worker@example.invalid belongs only to the disposable test harness. Shared development has no populated pair or general assignment API. Approval must cover the target database, mailbox/sink, creation through the normal Administrator flow, one invitation and an audited assignment path. Leave Gmail policies unchanged. No effective Capture permission until decision A and explicit grant approval.

POST /api/v1/auth/login with companyUserId, password and application mobile. See [response and token fields](IDENTITY-INTEGRATION.md). Secure the bearer using OS-protected storage. GET /api/v1/auth/authorization-context and check current user, session, expiry and grants. An empty grant set permits no scoped work. After 900 seconds or 401 clear the token and log in again. No refresh, device enrollment, device revocation API or device-bound access. Session revocation does not wipe the phone.

## Physical device checklist

Use an authorized debug phone on trusted USB with platform-tools installed. Approve the host fingerprint privately. On 24 December the ADB server listed no devices, adb was absent from PATH and only Identity was listening. Port 15433 had no detected listener, Docker mapping or Windows exclusion. Recheck immediately before Capture binds. Do not expose PostgreSQL to the phone.

    adb devices -l
    adb -s <serial> reverse tcp:3001 tcp:3001
    adb -s <serial> reverse tcp:3002 tcp:3002
    adb -s <serial> reverse --list

Replace the serial placeholder. Add 3002 only when Capture runs. Use debug-only loopback HTTP or approved HTTPS. From the phone open http://127.0.0.1:3001/api/v1/health and verify 200. Point the debug client to http://127.0.0.1:3001 and http://127.0.0.1:3002 and check Capture's owner-confirmed health route. Keep credentials out of adb, URLs and logs. An emulator can use reverse or 10.0.2.2 where supported. Remove only mappings created for this run with adb -s <serial> reverse --remove tcp:3001 and the corresponding 3002 command.

Verify mobile login succeeds, web login fails, wrong audience fails, context matches, Administrator termination invalidates the old token, fresh login works and logout-all invalidates that session. Repeat at real expiry. Once approved, test own pair allow, foreign pair deny and revoked device deny before sync. Record only status, time and sanitized decision. The isolated Nest/PostgreSQL run covers synthetic login, web restriction, context and revocations. Phone, device enforcement and Capture remain unverified.
