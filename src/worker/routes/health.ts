import { Hono } from 'hono';
import type { Env } from '../env';

export const healthRoutes = new Hono<{ Bindings: Env }>();

healthRoutes.get('/health', async (c) => {
  const checks: { d1: 'ok' | 'error'; r2: 'ok' | 'error' } = {
    d1: 'error',
    r2: 'error',
  };

  try {
    await c.env.DB.prepare('SELECT 1').first();
    checks.d1 = 'ok';
  } catch {
    checks.d1 = 'error';
  }

  try {
    await c.env.FILES_BUCKET.list({ limit: 1 });
    checks.r2 = 'ok';
  } catch {
    checks.r2 = 'error';
  }

  const healthy = checks.d1 === 'ok' && checks.r2 === 'ok';
  return c.json(
    {
      status: healthy ? 'ok' : 'degraded',
      checks,
      timestamp: new Date().toISOString(),
    },
    healthy ? 200 : 503,
  );
});
