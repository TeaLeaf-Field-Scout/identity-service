import type { SecurityNotice } from '../../application/ports/delivery.port';

export type IdentityEmail =
  | { kind: 'current' | 'proposed' | 'reminder'; value: string }
  | {
      kind: 'activation';
      invitation: string;
      expiresAt: Date;
      companyUserId?: string;
    }
  | { kind: 'recovery' | 'enrollment'; code: string; expiresAt: Date }
  | { kind: 'security'; notice: SecurityNotice };

const escape = (s: string) =>
  s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

export function renderIdentityEmail(message: IdentityEmail, origin: string) {
  const subject = {
    reminder: 'Your TeaLeaf Company User ID',
    current: 'Confirm your existing TeaLeaf email',
    proposed: 'Verify your new TeaLeaf email',
    activation: 'Activate your TeaLeaf Field Scout account',
    recovery: 'Your TeaLeaf Field Scout password recovery code',
    enrollment: 'Administrator MFA enrollment authorization',
    security: 'TeaLeaf Field Scout account security update',
  }[message.kind];
  let instruction: string;
  let textAction = '';
  let htmlAction = '';
  if ('value' in message) {
    instruction =
      message.kind === 'reminder'
        ? 'Your Company User ID is shown below.'
        : 'Enter this one-time proof in your signed-in profile within ten minutes. Never share it.';
    textAction = message.value;
    htmlAction = '<strong>' + escape(message.value) + '</strong>';
  } else if (message.kind === 'activation') {
    const url = new URL('/activate', origin);
    url.searchParams.set('token', message.invitation);
    const id = message.companyUserId;
    instruction =
      'Set your password using the one-time invitation below. Then sign in and follow any required authenticator setup steps.';
    if (id && /^USR-[0-9]+$/.test(id))
      instruction += ' Your Company User ID is ' + id + '.';
    textAction = 'Activate account: ' + url.href;
    htmlAction = `<a href="${escape(url.href)}" style="display:inline-block;padding:14px 22px;background:#10533e;color:white;border-radius:6px;font-weight:bold">Activate account</a>`;
  } else if (message.kind === 'security') {
    instruction =
      message.notice === 'account_activated'
        ? 'Your TeaLeaf account was activated.'
        : message.notice === 'password_changed'
          ? 'Your account password was changed.'
          : 'An authenticator was enrolled for your account.';
  } else {
    instruction =
      message.kind === 'recovery'
        ? 'Enter this one-time code on the password recovery screen.'
        : 'A verified operator authorized Administrator enrollment. Enter this one-time authorization only on the official login screen.';
    textAction = message.code;
    htmlAction = `<strong style="font: bold 19px monospace;overflow-wrap:anywhere;word-break:break-all">${escape(message.code)}</strong>`;
  }
  const expiry =
    'expiresAt' in message
      ? 'Expires ' +
        new Intl.DateTimeFormat('en-GB', {
          dateStyle: 'long',
          timeStyle: 'long',
          timeZone: 'UTC',
        }).format(message.expiresAt) +
        '.'
      : '';
  const notice =
    'Never share a link or code. If you did not expect this message, contact your company IT support team through a trusted channel.';
  const text = [
    'TeaLeaf Field Scout',
    subject,
    instruction,
    textAction,
    expiry,
    notice,
  ]
    .filter(Boolean)
    .join('\n\n');
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${subject}</title></head>
<body style="margin:0;background:#f1f6f2;color:#172e25;font:16px/1.55 Arial,sans-serif">
<div style="max-width:560px;margin:20px auto;background:white;border-top:5px solid #10533e;padding:24px">
<strong style="color:#10533e">TeaLeaf Field Scout</strong>
<h1 style="font-size:24px;line-height:1.25">${subject}</h1><p>${escape(instruction)}</p>
${htmlAction}${expiry ? '<p>' + escape(expiry) + '</p>' : ''}
<p style="border-top:1px solid #c7d9ce;padding-top:16px;color:#42564d">${notice}</p>
</div></body></html>`;
  return { subject, text, html };
}
