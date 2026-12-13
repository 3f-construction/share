import { checkTurnstileConfig } from '../../shared/security-policy';
import { getAppHostname, isHttpsOrigin, type Env } from '../env';

export async function verifyTurnstileToken(
  env: Pick<Env, 'TURNSTILE_SITE_KEY' | 'TURNSTILE_SECRET_KEY'> & Partial<Pick<Env, 'APP_URL'>>,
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

  const expectedHost = getAppHostname(env.APP_URL);
  if (!expectedHost) {
    console.error('APP_URL is missing or invalid during Turnstile verification; failing closed');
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
    const data = (await res.json()) as { success?: boolean; hostname?: string };
    const returnedHost = typeof data.hostname === 'string' ? data.hostname.trim().toLowerCase() : '';
    const isLocalDev = Boolean(env.APP_URL && !isHttpsOrigin(env.APP_URL));
    const hostnameMatches =
      returnedHost === expectedHost ||
      (isLocalDev &&
        (returnedHost === 'localhost' ||
          returnedHost === '127.0.0.1' ||
          returnedHost === 'example.com'));
    return checkTurnstileConfig({
      siteKeyPresent,
      secretKeyPresent: true,
      tokenVerified: data.success === true && hostnameMatches,
    });
  } catch {
    return false;
  }
}
