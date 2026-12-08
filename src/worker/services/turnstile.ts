import type { Env } from '../env';

export async function verifyTurnstileToken(
  env: Pick<Env, 'TURNSTILE_SECRET_KEY'>,
  token: string | undefined,
  remoteIp: string,
): Promise<boolean> {
  if (!env.TURNSTILE_SECRET_KEY) {
    return true;
  }
  if (!token || token.length < 10 || token.length > 4096) {
    return false;
  }

  try {
    const formData = new URLSearchParams();
    formData.set('secret', env.TURNSTILE_SECRET_KEY);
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
    return data.success === true;
  } catch {
    return false;
  }
}
