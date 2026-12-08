import { Hono } from 'hono';
import { HTTPException } from 'hono/http-exception';
import type { Env } from './env';
import { securityHeadersMiddleware } from './middleware/security';
import { healthRoutes } from './routes/health';

export const app = new Hono<{ Bindings: Env }>();

app.use('*', securityHeadersMiddleware);

app.route('/api', healthRoutes);

app.notFound((c) => {
  if (c.req.path.startsWith('/api/')) {
    return c.json({ error: 'Not found' }, 404);
  }
  return c.text('Not found', 404);
});

app.onError((err, c) => {
  if (err instanceof HTTPException) {
    return err.getResponse();
  }
  console.error('Unhandled worker error:', err.message);
  return c.json({ error: 'Internal server error' }, 500);
});

export default {
  fetch: app.fetch,
  async scheduled(_controller: ScheduledController, _env: Env, _ctx: ExecutionContext): Promise<void> {
    // Cleanup handler implemented in Commit 4
  },
};
