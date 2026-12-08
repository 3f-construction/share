import { Hono } from 'hono';
import { HTTPException } from 'hono/http-exception';
import type { Env } from './env';
import type { AuthVariables } from './middleware/auth';
import { securityHeadersMiddleware } from './middleware/security';
import { createAuthRoutes } from './routes/auth';
import { healthRoutes } from './routes/health';
import { createPublicShareRoutes } from './routes/public';
import { createShareRoutes } from './routes/shares';
import { runScheduledCleanup } from './services/cleanup';
import type { WorkOSClient } from './services/workos';

export interface AppDependencies {
  workosFactory?: (env: Env) => WorkOSClient;
}

export function createApp(deps: AppDependencies = {}) {
  const app = new Hono<{ Bindings: Env; Variables: AuthVariables }>();

  app.use('*', securityHeadersMiddleware);

  app.route('/api', healthRoutes);
  app.route('/api/auth', createAuthRoutes(deps.workosFactory));
  app.route('/api/shares', createShareRoutes());
  app.route('/api/public/shares', createPublicShareRoutes());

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

  return app;
}

export const app = createApp();

export default {
  fetch: app.fetch,
  async scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    ctx.waitUntil(
      runScheduledCleanup(env).catch((err) => {
        console.error('Scheduled cleanup failed:', err);
      }),
    );
  },
};
