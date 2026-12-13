import { WorkOS } from '@workos-inc/node';
import type { Env } from '../env';

export interface WorkOSAuthUser {
  id: string;
  email: string;
  emailVerified: boolean;
  firstName: string | null;
  lastName: string | null;
}

export interface WorkOSClient {
  getAuthorizationUrl(params: {
    clientId: string;
    redirectUri: string;
    state: string;
    codeChallenge: string;
  }): string;
  authenticateWithCode(params: {
    clientId: string;
    code: string;
    codeVerifier: string;
  }): Promise<{ user: WorkOSAuthUser }>;
  getUser(userId: string): Promise<WorkOSAuthUser | null>;
}

export function createWorkOSClient(env: Pick<Env, 'WORKOS_API_KEY'>): WorkOSClient {
  if (!env.WORKOS_API_KEY) {
    throw new Error('WORKOS_API_KEY is not configured');
  }
  const workos = new WorkOS(env.WORKOS_API_KEY);
  return {
    getAuthorizationUrl({ clientId, redirectUri, state, codeChallenge }) {
      return workos.userManagement.getAuthorizationUrl({
        provider: 'authkit',
        clientId,
        redirectUri,
        state,
        codeChallenge,
        codeChallengeMethod: 'S256',
      });
    },
    async authenticateWithCode({ clientId, code, codeVerifier }) {
      const response = await workos.userManagement.authenticateWithCode({
        clientId,
        code,
        codeVerifier,
      });
      if (response.impersonator) {
        throw new Error('Impersonated WorkOS sessions are not permitted');
      }
      return {
        user: {
          id: response.user.id,
          email: response.user.email,
          emailVerified: response.user.emailVerified,
          firstName: response.user.firstName,
          lastName: response.user.lastName,
        },
      };
    },
    async getUser(userId) {
      try {
        const user = await workos.userManagement.getUser(userId);
        return {
          id: user.id,
          email: user.email,
          emailVerified: user.emailVerified,
          firstName: user.firstName,
          lastName: user.lastName,
        };
      } catch (err) {
        const maybe = err as { status?: unknown; code?: unknown; name?: unknown } | null;
        if (
          maybe &&
          (maybe.status === 404 ||
            maybe.code === 'entity_not_found' ||
            maybe.name === 'NotFoundException')
        ) {
          return null;
        }
        throw err;
      }
    },
  };
}
