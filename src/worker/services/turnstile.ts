import { checkTurnstileConfig } from '../../shared/security-policy';
import type { Env } from '../env';

export async function verifyTurnstileToken(
  env: Pick<Env, 'TURNSTILE_SITE_KEY' | 'TURNSTILE_SECRET_KEY'>,
  token: string | undefined,
  remoteIp: string,
): Promise<boolean> {
  const siteKeyPresent = Boolean(env.TURNSTILE_SITE_KEY);
  const secretKeyPresent = Boolean(env.TURNSTILE_SECRET_KEY);

  if (!secretKeyPresent) {
    const allowed = checkTurnstileConfig({
      siteKeyPresent,
      secretKeyPresent: false,
      tokenVerified: false,
    });
    if (!allowed) {
      console.error('TURNSTILE_SITE_KEY is configured without TURNSTILE_SECRET_KEY; failing closed');
    }
    return allowed;
  }
  if (!token || token.length < 10 || token.length > 4096) {
    return false;
  }

  try {
    const formData = new URLSearchParams();
    formData.set('secret', env.TURNSTILE_SECRET_KEY!);
    formData.set('response', token);
    if (remoteIp && remoteIp !== 'unknown') {
      formData.set('remoteip', remoteIp);
    }
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) return false;
    const data = (await res.json()) as { success?: boolean };
    return checkTurnstileConfig({
      siteKeyPresent,
      secretKeyPresent: true,
      tokenVerified: data.success === true,
    });
  } catch {
    return false;
  }
}
