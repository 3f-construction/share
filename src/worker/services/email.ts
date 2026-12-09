import type { Env } from '../env';

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatUtcTimestamp(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toUTCString();
}

function sanitizeHeaderValue(raw: string): string {
  return raw.replace(/[\r\n\0]+/g, ' ').trim();
}

async function sendEmail(
  env: Pick<Env, 'SEND_EMAIL' | 'EMAIL_FROM_ADDRESS' | 'EMAIL_FROM_NAME' | 'APP_NAME'>,
  params: {
    to: string;
    subject: string;
    text: string;
    html: string;
  },
): Promise<boolean> {
  if (!env.SEND_EMAIL) {
    // Graceful local-dev fallback — never log OTP codes or share URLs
    console.warn('SEND_EMAIL binding not configured; skipping email dispatch');
    return false;
  }
  const fromEmail = env.EMAIL_FROM_ADDRESS || 'noreply@share.3fconstruction.net';
  const fromName = sanitizeHeaderValue(env.EMAIL_FROM_NAME || env.APP_NAME || '3F Secure Share');

  await env.SEND_EMAIL.send({
    from: { email: fromEmail, name: fromName },
    to: params.to,
    subject: sanitizeHeaderValue(params.subject),
    text: params.text,
    html: params.html,
  });
  return true;
}

function wrapEmailLayout(appName: string, bodyHtml: string): string {
  const safeApp = escapeHtml(appName);
  return `<!doctype html>
<html>
<body style="margin:0;padding:24px;background:#f6f5f2;font-family:'Public Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f1115;">
  <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;margin:0 auto;background:#ffffff;border:1px solid #e5e2dc;border-radius:12px;overflow:hidden;">
    <tr>
      <td style="height:4px;background:#f26122;line-height:4px;font-size:0;">&nbsp;</td>
    </tr>
    <tr>
      <td style="padding:20px 24px;background:#0f1115;">
        <div style="font-size:16px;font-weight:700;color:#ffffff;letter-spacing:0.01em;">${safeApp}</div>
        <div style="font-size:12px;color:#cbd5e1;margin-top:2px;">End-to-End Encrypted File Transfer &bull; 3F Construction</div>
      </td>
    </tr>
    <tr>
      <td style="padding:24px;">
        ${bodyHtml}
      </td>
    </tr>
    <tr>
      <td style="padding:14px 24px;border-top:1px solid #e5e2dc;background:#f6f5f2;font-size:11px;color:#525866;">
        Sent via ${safeApp} &bull; 202 N. Justine Street, Chicago, IL 60607. If you did not expect this message, you can safely ignore it.
      </td>
    </tr>
  </table>
</body>
</html>`;
}

export async function sendOtpEmail(
  env: Pick<Env, 'SEND_EMAIL' | 'EMAIL_FROM_ADDRESS' | 'EMAIL_FROM_NAME' | 'APP_NAME'>,
  params: {
    toEmail: string;
    code: string;
    shareId: string;
    expiresMinutes: number;
  },
): Promise<void> {
  const appName = env.APP_NAME || '3F Secure Share';
  const subject = `Your ${appName} verification code`;
  const text = [
    `Your ${appName} verification code is: ${params.code}`,
    '',
    `This code expires in ${params.expiresMinutes} minutes and can only be used once.`,
    `Share reference: ${params.shareId}`,
    '',
    'Never share this code with anyone.',
  ].join('\n');

  const html = wrapEmailLayout(
    appName,
    `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;">Use the verification code below to unlock the encrypted file shared with you:</p>
     <div style="margin:20px 0;padding:16px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;text-align:center;font-size:28px;font-weight:700;letter-spacing:0.25em;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#0f172a;">
       ${escapeHtml(params.code)}
     </div>
     <p style="margin:0 0 8px;font-size:13px;color:#475569;">This code expires in <strong>${params.expiresMinutes} minutes</strong> and can only be used once.</p>
     <p style="margin:0;font-size:12px;color:#94a3b8;">Share ID: ${escapeHtml(params.shareId)}</p>`,
  );

  await sendEmail(env, { to: params.toEmail, subject, text, html });
}

export async function sendShareInviteEmail(
  env: Pick<Env, 'SEND_EMAIL' | 'EMAIL_FROM_ADDRESS' | 'EMAIL_FROM_NAME' | 'APP_NAME'>,
  params: {
    toEmail: string;
    senderName: string;
    senderEmail: string;
    shareUrl: string;
    expiresAt: number;
    isOneClick: boolean;
    requiresEmailOtp: boolean;
    requiresPassword: boolean;
  },
): Promise<boolean> {
  const appName = env.APP_NAME || '3F Secure Share';
  const expiryText = formatUtcTimestamp(params.expiresAt);
  const accessNotes: string[] = [];
  if (params.requiresEmailOtp) {
    accessNotes.push('You will be asked to verify your email address with a one-time code.');
  }
  if (params.requiresPassword) {
    accessNotes.push('A separate password from the sender is required to decrypt this transfer.');
  }
  if (params.isOneClick) {
    accessNotes.push('One-Click Transfer: files will be permanently deleted after a single download.');
  }

  const subject = `${params.senderName} shared encrypted files with you via ${appName}`;
  const text = [
    `${params.senderName} (${params.senderEmail}) shared an end-to-end encrypted transfer with you.`,
    '',
    `Open secure link: ${params.shareUrl}`,
    `Expires: ${expiryText}`,
    ...accessNotes.map((n) => `- ${n}`),
  ].join('\n');

  const safeNotesHtml =
    accessNotes.length > 0
      ? `<ul style="margin:14px 0 0;padding-left:18px;font-size:13px;color:#475569;line-height:1.5;">${accessNotes
          .map((n) => `<li>${escapeHtml(n)}</li>`)
          .join('')}</ul>`
      : '';

  const html = wrapEmailLayout(
    appName,
    `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;"><strong>${escapeHtml(params.senderName)}</strong> (${escapeHtml(params.senderEmail)}) shared an end-to-end encrypted transfer with you.</p>
     <div style="margin:20px 0;">
       <a href="${escapeHtml(params.shareUrl)}" target="_blank" rel="noopener noreferrer" style="display:inline-block;padding:12px 22px;background:#c2410c;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;border-radius:8px;">
         Open Encrypted Transfer &rarr;
       </a>
     </div>
     <p style="margin:0;font-size:13px;color:#525866;">Expires: <strong>${escapeHtml(expiryText)}</strong></p>
     ${safeNotesHtml}`,
  );

  return sendEmail(env, { to: params.toEmail, subject, text, html });
}

export async function sendDownloadReceiptEmail(
  env: Pick<Env, 'SEND_EMAIL' | 'EMAIL_FROM_ADDRESS' | 'EMAIL_FROM_NAME' | 'APP_NAME'>,
  params: {
    toOwnerEmail: string;
    shareId: string;
    senderLabel: string | null;
    downloadsUsed: number;
    maxDownloads: number | null;
    recipientHint: string | null;
  },
): Promise<void> {
  const appName = env.APP_NAME || '3F Secure Share';
  const label = params.senderLabel ? `"${params.senderLabel}" (${params.shareId})` : params.shareId;
  const remaining =
    params.maxDownloads !== null
      ? `${Math.max(0, params.maxDownloads - params.downloadsUsed)} download(s) remaining`
      : `${params.downloadsUsed} total download(s)`;
  const subject = `[${appName}] Your secure share ${label} was downloaded`;
  const text = [
    `Your secure share ${label} was downloaded.`,
    params.recipientHint ? `Verified recipient: ${params.recipientHint}` : null,
    `Status: ${remaining}`,
  ]
    .filter(Boolean)
    .join('\n');

  const html = wrapEmailLayout(
    appName,
    `<p style="margin:0 0 10px;font-size:14px;">Your secure share <strong>${escapeHtml(label)}</strong> was downloaded.</p>
     ${params.recipientHint ? `<p style="margin:0 0 6px;font-size:13px;color:#475569;">Verified recipient: <strong>${escapeHtml(params.recipientHint)}</strong></p>` : ''}
     <p style="margin:0;font-size:13px;color:#475569;">Download status: <strong>${escapeHtml(remaining)}</strong></p>`,
  );

  await sendEmail(env, { to: params.toOwnerEmail, subject, text, html });
}

export async function sendLockoutAlertEmail(
  env: Pick<Env, 'SEND_EMAIL' | 'EMAIL_FROM_ADDRESS' | 'EMAIL_FROM_NAME' | 'APP_NAME'>,
  params: {
    toOwnerEmail: string;
    shareId: string;
    senderLabel: string | null;
  },
): Promise<void> {
  const appName = env.APP_NAME || '3F Secure Share';
  const label = params.senderLabel ? `"${params.senderLabel}" (${params.shareId})` : params.shareId;
  const subject = `[${appName}] Security Alert: Share ${label} was automatically locked`;
  const text = `Your password-protected share ${label} exceeded the maximum number of failed password attempts and has been automatically locked. Sign in to your dashboard to review activity or delete it.`;
  const html = wrapEmailLayout(
    appName,
    `<p style="margin:0 0 10px;font-size:14px;color:#b91c1c;font-weight:600;">Automatic Security Lockout</p>
     <p style="margin:0;font-size:14px;line-height:1.5;">Your password-protected share <strong>${escapeHtml(label)}</strong> exceeded the maximum number of failed password attempts and has been automatically locked.</p>`,
  );

  await sendEmail(env, { to: params.toOwnerEmail, subject, text, html });
}

export async function sendFileRequestInviteEmail(
  env: Pick<Env, 'SEND_EMAIL' | 'EMAIL_FROM_ADDRESS' | 'EMAIL_FROM_NAME' | 'APP_NAME'>,
  params: {
    toEmail: string;
    requesterName: string;
    requesterEmail: string;
    title: string;
    instructions: string | null;
    requestUrl: string;
    linkExpiresAt: number;
    isZeroKnowledge: boolean;
  },
): Promise<boolean> {
  const appName = env.APP_NAME || '3F Secure Share';
  const expiryText = formatUtcTimestamp(params.linkExpiresAt);
  const subject = `${params.requesterName} requested files from you via ${appName}: ${params.title}`;
  const securityLine = params.isZeroKnowledge
    ? 'Your files and metadata will be end-to-end encrypted inside your browser before upload.'
    : 'Your files are encrypted in transit and stored with per-request Cloudflare R2 SSE-C encryption.';

  const text = [
    `${params.requesterName} (${params.requesterEmail}) requested files from you via ${appName}.`,
    '',
    `Request: ${params.title}`,
    params.instructions ? `Instructions: ${params.instructions}` : null,
    '',
    `Upload securely (one-time link): ${params.requestUrl}`,
    `Link expires: ${expiryText}`,
    '',
    `- This link can only be used once. Once you submit your files, it automatically closes.`,
    `- ${securityLine}`,
  ]
    .filter((line): line is string => line !== null)
    .join('\n');

  const html = wrapEmailLayout(
    appName,
    `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;"><strong>${escapeHtml(params.requesterName)}</strong> (${escapeHtml(params.requesterEmail)}) has requested files from you.</p>
     <div style="margin:14px 0;padding:14px 16px;background:#f6f5f2;border:1px solid #e5e2dc;border-radius:8px;">
       <div style="font-size:14px;font-weight:700;color:#0f1115;">${escapeHtml(params.title)}</div>
       ${params.instructions ? `<p style="margin:6px 0 0;font-size:13px;color:#525866;white-space:pre-wrap;line-height:1.5;">${escapeHtml(params.instructions)}</p>` : ''}
     </div>
     <div style="margin:20px 0;">
       <a href="${escapeHtml(params.requestUrl)}" target="_blank" rel="noopener noreferrer" style="display:inline-block;padding:12px 22px;background:#c2410c;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;border-radius:8px;">
         Upload Files Securely &rarr;
       </a>
     </div>
     <p style="margin:0 0 8px;font-size:13px;color:#525866;">Link expires: <strong>${escapeHtml(expiryText)}</strong></p>
     <ul style="margin:10px 0 0;padding-left:18px;font-size:12px;color:#525866;line-height:1.5;">
       <li>Single-use link: automatically closes as soon as your upload finishes.</li>
       <li>${escapeHtml(securityLine)}</li>
     </ul>`,
  );

  return sendEmail(env, { to: params.toEmail, subject, text, html });
}

export async function sendFileRequestFulfilledEmail(
  env: Pick<Env, 'SEND_EMAIL' | 'EMAIL_FROM_ADDRESS' | 'EMAIL_FROM_NAME' | 'APP_NAME' | 'APP_URL'>,
  params: {
    toOwnerEmail: string;
    requestId: string;
    title: string;
    submitterName: string | null;
    fileDescription: string | null;
    fileCount: number;
    totalBytes: number;
    retentionExpiresAt: number;
    isZeroKnowledge: boolean;
  },
): Promise<boolean> {
  const appName = env.APP_NAME || '3F Secure Share';
  const dashboardUrl = `${(env.APP_URL || 'https://share.3fconstruction.net').replace(/\/$/, '')}/dashboard`;
  const retentionText = formatUtcTimestamp(params.retentionExpiresAt);
  const senderDisplay = params.submitterName || 'External sender';
  const sizeMb =
    params.totalBytes >= 1024 * 1024
      ? `${(params.totalBytes / (1024 * 1024)).toFixed(2)} MB`
      : `${Math.max(1, Math.round(params.totalBytes / 1024))} KB`;

  const subject = `[${appName}] Files received for "${params.title}"`;
  const text = [
    `${senderDisplay} uploaded ${params.fileCount} file(s) (${sizeMb}) for your request "${params.title}".`,
    params.fileDescription && !params.isZeroKnowledge
      ? `Description: ${params.fileDescription}`
      : null,
    params.isZeroKnowledge
      ? 'Zero-knowledge E2EE is enabled: sign in and enter your request passphrase to decrypt the files and details.'
      : null,
    '',
    `Open dashboard to download: ${dashboardUrl}`,
    `Files automatically expire: ${retentionText}`,
    `Request ID: ${params.requestId}`,
  ]
    .filter((line): line is string => line !== null)
    .join('\n');

  const html = wrapEmailLayout(
    appName,
    `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;"><strong>${escapeHtml(senderDisplay)}</strong> uploaded <strong>${params.fileCount} file${params.fileCount === 1 ? '' : 's'}</strong> (${escapeHtml(sizeMb)}) for your request:</p>
     <div style="margin:14px 0;padding:14px 16px;background:#f6f5f2;border:1px solid #e5e2dc;border-radius:8px;">
       <div style="font-size:14px;font-weight:700;color:#0f1115;">${escapeHtml(params.title)}</div>
       ${params.fileDescription && !params.isZeroKnowledge ? `<p style="margin:6px 0 0;font-size:13px;color:#525866;white-space:pre-wrap;">${escapeHtml(params.fileDescription)}</p>` : ''}
       ${params.isZeroKnowledge ? `<p style="margin:6px 0 0;font-size:12px;color:#047857;font-weight:600;">Zero-Knowledge E2EE enabled — enter your request passphrase in the dashboard to decrypt.</p>` : ''}
     </div>
     <div style="margin:20px 0;">
       <a href="${escapeHtml(dashboardUrl)}" target="_blank" rel="noopener noreferrer" style="display:inline-block;padding:12px 22px;background:#c2410c;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;border-radius:8px;">
         View &amp; Download in Dashboard &rarr;
       </a>
     </div>
     <p style="margin:0;font-size:12px;color:#525866;">Files auto-delete on <strong>${escapeHtml(retentionText)}</strong> &bull; Request ID: ${escapeHtml(params.requestId)}</p>`,
  );

  return sendEmail(env, { to: params.toOwnerEmail, subject, text, html });
}
