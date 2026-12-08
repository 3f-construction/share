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
  };
}
