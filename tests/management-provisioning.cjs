const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');

module.exports = async function checkManagement(
  admin,
  operator,
  peer,
  runtime,
  connectRuntime,
) {
  const sql = 'SELECT public.grant_administrator_management($1,$2,$3,$4)';
  const create = async (name, role, active, enrolled) => {
    const args = [randomUUID(), name, name + '@example.invalid', 1];
    await admin.query(
      "INSERT INTO users(id,company_user_id,email,role,is_active,full_name,password_hash) VALUES($1,$2,$3,$4,$5,'Fixture','placeholder')",
      [...args.slice(0, 3), role, active],
    );
    if (enrolled)
      await admin.query(
        "INSERT INTO user_mfa_totp(user_id,version,encrypted_secret,last_step) VALUES($1,1,'synthetic',1)",
        [args[0]],
      );
    return args;
  };
  const args = await create('USR-99999888', 'ADMINISTRATOR', true, true);
  const id = args[0];
  const denied = [
    await create('NONADMIN', 'SUPERVISOR', true, true),
    await create('NOFACTOR', 'ADMINISTRATOR', true, false),
    await create('DISABLED', 'ADMINISTRATOR', false, true),
    [id, 'OTHER', args[2], 1],
    [id, args[1], 'other@example.invalid', 1],
    [id, args[1], args[2], 2],
  ];
  for (const input of denied)
    await assert.rejects(operator.query(sql, input), { code: 'P0001' });
  await assert.rejects(runtime.query(sql, args), { code: '42501' });
  await assert.rejects(admin.query(sql, args), { code: '42501' });
  await admin.query(
    "INSERT INTO identity_sessions(id,user_id,role,authorization_version,expires_at) VALUES($1,$2,'ADMINISTRATOR',1,now()+interval '15 minutes')",
    [randomUUID(), id],
  );
  await operator.query('BEGIN');
  await operator.query(sql, args);
  await operator.query('ROLLBACK');
  const results = await Promise.allSettled([
    operator.query(sql, args),
    peer.query(sql, args),
  ]);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
  await assert.rejects(peer.query(sql, [...args.slice(0, 3), 2]), {
    code: 'P0001',
  });
  const result = await admin.query(
    `
    SELECT a.id FROM identity_operator_audit a
    JOIN management_events m ON m.operator_audit_id=a.id AND m.event=a.action AND m.user_id=a.target_user_id
    JOIN users u ON u.id=m.user_id
    JOIN account_permissions p ON p.user_id=u.id AND p.id=(a.evidence::json->>'grantId')::uuid
    WHERE u.id=$1 AND a.action='administrator_management_granted' AND a.operator_login='identity_test_operator'
    AND u.authorization_version=2 AND p.permission='identity.users.manage' AND p.revoked_at IS NULL
    AND (SELECT count(*) FROM identity_sessions WHERE user_id=u.id AND revoked_at IS NOT NULL)=1
    AND EXISTS(SELECT FROM identity_outbox WHERE user_id=u.id AND event='identity.session.revoked')
    AND EXISTS(SELECT FROM identity_outbox WHERE user_id=u.id AND event='identity.authorization.changed' AND version=2)`,
    [id],
  );
  assert.equal(result.rowCount, 1);
  await assert.rejects(
    runtime.query(
      "INSERT INTO management_events(user_id,event,operator_audit_id) VALUES($1,'administrator_management_granted',$2)",
      [id, result.rows[0].id],
    ),
    { code: '42501' },
  );
  const createSql =
    "SELECT * FROM public.create_managing_administrator($1,$2,$3,'New Admin',$4,'$argon2id$fixture')";
  async function session(mode) {
    const sid = randomUUID();
    await admin.query(
      `INSERT INTO identity_sessions(id,user_id,role,authorization_version,created_at,expires_at,revoked_at)
      VALUES($1,$2,'ADMINISTRATOR',2,now()-interval '2 minutes',
      CASE WHEN $3='expired' THEN now()-interval '1 minute' ELSE now()+interval '15 minutes' END,
      CASE WHEN $3='revoked' THEN now() END)`,
      [sid, id, mode],
    );
    if (mode !== 'unverified')
      await admin.query(
        "INSERT INTO mfa_audit_events(id,user_id,event,occurred_at) VALUES($1,$2,'verified',now()-interval '3 minutes')",
        [sid, id],
      );
    return sid;
  }
  const params = [
    id,
    await session('valid'),
    'USR-70001',
    'newmgmt@example.invalid',
  ];
  for (const mode of ['unverified', 'expired', 'revoked'])
    await assert.rejects(
      runtime.query(createSql, [id, await session(mode), ...params.slice(2)]),
      { code: '42501' },
    );
  await assert.rejects(
    runtime.query(createSql, [randomUUID(), ...params.slice(1)]),
    { code: '42501' },
  );
  await assert.rejects(operator.query(createSql, params), { code: '42501' });
  for (const statement of [
    "INSERT INTO account_permissions(user_id,permission) VALUES($1,'identity.users.manage')",
    'UPDATE account_permissions SET revoked_at=now() WHERE user_id=$1',
    'DELETE FROM account_permissions WHERE user_id=$1',
    "INSERT INTO management_events(user_id,actor_id,event) VALUES($1,$1,'administrator_management_provisioned')",
  ])
    await assert.rejects(runtime.query(statement, [id]), { code: '42501' });
  await admin.query(
    "INSERT INTO users(company_user_id,role,is_active,inactive_reason,full_name,password_hash) VALUES('USR-70002','ADMINISTRATOR',false,'pending','Existing','placeholder'),('USR-70003','SUPERVISOR',false,'pending','Existing','placeholder')",
  );
  for (const number of ['USR-70002', 'USR-70003'])
    assert.equal(
      (await runtime.query(createSql, [id, params[1], number, params[3]]))
        .rowCount,
      0,
    );
  assert.equal(
    (
      await admin.query(
        "SELECT 1 FROM account_permissions p JOIN users u ON u.id=p.user_id WHERE u.company_user_id IN ('USR-70002','USR-70003')",
      )
    ).rowCount,
    0,
  );
  await admin.query(
    "ALTER TABLE management_events ADD CONSTRAINT test_audit_failure CHECK(event <> 'administrator_management_provisioned')",
  );
  try {
    await assert.rejects(runtime.query(createSql, params), { code: '23514' });
    assert.equal(
      (
        await admin.query('SELECT 1 FROM users WHERE company_user_id=$1', [
          params[2],
        ])
      ).rowCount,
      0,
    );
  } finally {
    await admin.query(
      'ALTER TABLE management_events DROP CONSTRAINT test_audit_failure',
    );
  }
  // Use a second independently authenticated runtime connection for races.
  const concurrent = await connectRuntime();
  try {
    const winners = await Promise.all([
      runtime.query(createSql, params),
      concurrent.query(createSql, params),
    ]);
    assert.equal(winners[0].rowCount + winners[1].rowCount, 1);
    assert.equal((await runtime.query(createSql, params)).rowCount, 0);
    const distinct = await Promise.all(
      [runtime, concurrent].map((db, i) =>
        db.query(createSql, [
          id,
          params[1],
          'USR-7001' + i,
          'parallel' + i + '@example.invalid',
        ]),
      ),
    );
    assert.ok(
      distinct.every((r) => r.rowCount === 1 && r.rows[0].version === 2),
    );
  } finally {
    await concurrent.end();
  }
  console.log(
    'Isolated automatic grants, session MFA, prior targets, direct writes, audit rollback and concurrent creation passed',
  );
  console.log(
    'Isolated management provisioning eligibility, privilege, rollback, race, replay, audit and session invalidation passed',
  );
  const change =
    'SELECT public.set_management_capability($1,$2,$3,$4,$5,$6,$7)';
  const cap = (v, key, enable = true) => [
    ...args.slice(0, 3),
    v,
    key,
    enable,
    'TEST-42',
  ];
  const keys = [
    'identity.organization.manage',
    'identity.audit.read',
    'identity.settings.manage',
    'identity.staff.manage',
    'identity.roles.manage',
  ];
  await assert.rejects(runtime.query(change, cap(2, keys[0])), {
    code: '42501',
  });
  await assert.rejects(
    operator.query(change, cap(2, 'identity.users.manage')),
    { code: '22023' },
  );
  const v = async () =>
    Number(
      (
        await admin.query(
          'SELECT authorization_version FROM users WHERE id=$1',
          [id],
        )
      ).rows[0].authorization_version,
    );
  let version = await v();
  for (const key of keys) {
    const request = cap(version, key);
    const race = await Promise.allSettled([
      operator.query(change, request),
      peer.query(change, request),
    ]);
    assert.equal(race.filter((r) => r.status === 'fulfilled').length, 1);
    assert.equal(await v(), ++version);
    await assert.rejects(operator.query(change, cap(version, key)));
    await operator.query(change, cap(version, key, false));
    assert.equal(await v(), ++version);
  }
  assert.equal(
    (
      await admin.query(
        "SELECT FROM identity_operator_audit WHERE target_user_id=$1 AND action LIKE 'capability_%'",
        [id],
      )
    ).rowCount,
    10,
  );
};
