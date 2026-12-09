import { describe, expect, it } from 'vitest';
import {
  checkPlaintextMetadataAllowed,
  checkRequestAbortFence,
  checkRequestFinalizePostAction,
  checkRequestOwnerAccess,
  checkRequestUploadWindow,
  checkSessionAccess,
  checkShareGrant,
  checkShareNotifyAllowed,
  checkTurnstileConfig,
} from '../src/shared/security-policy';

const BOOLS = [false, true] as const;
const TRANSPORTS = ['cookie', 'bearer'] as const;
const CLIENTS = ['web', 'extension'] as const;
const SHARE_STATUSES = [
  'active',
  'uploading',
  'expired',
  'exhausted',
  'revoked',
  'locked',
  'abandoned',
] as const;
const ACCESS_MODES = [
  'unprotected',
  'password',
  'email_otp',
  'email_otp_and_password',
] as const;
const REQUEST_STATUSES = [
  'pending',
  'uploading',
  'fulfilled',
  'burned',
  'revoked',
  'expired',
] as const;

describe('Bend 2 formally verified security policy runtime conformance', () => {
  it('exhaustively enforces all Account & Session Integrity laws', () => {
    for (const transport of TRANSPORTS) {
      for (const clientType of CLIENTS) {
        for (const emailVerified of BOOLS) {
          for (const domainAllowed of BOOLS) {
            for (const sessionExpired of BOOLS) {
              for (const isMutating of BOOLS) {
                for (const csrfOriginValid of BOOLS) {
                  const ok = checkSessionAccess({
                    transport,
                    clientType,
                    emailVerified,
                    domainAllowed,
                    sessionExpired,
                    isMutating,
                    csrfOriginValid,
                  });

                  // Laws 1-6: fail closed on every violation
                  if (transport === 'cookie' && clientType === 'extension') expect(ok).toBe(false);
                  if (transport === 'bearer' && clientType === 'web') expect(ok).toBe(false);
                  if (!emailVerified) expect(ok).toBe(false);
                  if (!domainAllowed) expect(ok).toBe(false);
                  if (sessionExpired) expect(ok).toBe(false);
                  if (transport === 'cookie' && isMutating && !csrfOriginValid) expect(ok).toBe(false);

                  // Positive case: only allowed when every invariant holds
                  const expected =
                    emailVerified &&
                    domainAllowed &&
                    !sessionExpired &&
                    ((transport === 'cookie' && clientType === 'web') ||
                      (transport === 'bearer' && clientType === 'extension')) &&
                    !(transport === 'cookie' && isMutating && !csrfOriginValid);
                  expect(ok).toBe(expected);
                }
              }
            }
          }
        }
      }
    }
  });

  it('exhaustively enforces all Share Download Access Control laws', () => {
    for (const status of SHARE_STATUSES) {
      for (const accessMode of ACCESS_MODES) {
        for (const shareExpired of BOOLS) {
          for (const downloadsExhausted of BOOLS) {
            for (const turnstileOk of BOOLS) {
              for (const emailVerified of BOOLS) {
                for (const passwordOk of BOOLS) {
                  for (const softLocked of BOOLS) {
                    const ok = checkShareGrant({
                      status,
                      accessMode,
                      shareExpired,
                      downloadsExhausted,
                      turnstileOk,
                      emailVerified,
                      passwordOk,
                      softLocked,
                    });

                    if (status !== 'active') expect(ok).toBe(false);
                    if (shareExpired) expect(ok).toBe(false);
                    if (downloadsExhausted) expect(ok).toBe(false);
                    if (!turnstileOk) expect(ok).toBe(false);
                    if (
                      (accessMode === 'email_otp' || accessMode === 'email_otp_and_password') &&
                      !emailVerified
                    ) {
                      expect(ok).toBe(false);
                    }
                    if (
                      (accessMode === 'password' || accessMode === 'email_otp_and_password') &&
                      (!passwordOk || softLocked)
                    ) {
                      expect(ok).toBe(false);
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  });

  it('exhaustively enforces File Request Ownership, Upload Window & Concurrency Fencing laws', () => {
    for (const authenticated of BOOLS) {
      for (const isOwner of BOOLS) {
        expect(checkRequestOwnerAccess({ authenticated, isOwner })).toBe(
          authenticated && isOwner,
        );
      }
    }

    for (const status of REQUEST_STATUSES) {
      for (const tokenValid of BOOLS) {
        for (const linkExpired of BOOLS) {
          for (const claimStale of BOOLS) {
            const ok = checkRequestUploadWindow({
              status,
              tokenValid,
              linkExpired,
              claimStale,
            });
            expect(ok).toBe(status === 'uploading' && tokenValid && !linkExpired && !claimStale);
          }
        }
      }
    }

    for (const activatedByThisCall of BOOLS) {
      for (const currentStatus of REQUEST_STATUSES) {
        for (const tokenStillMatches of BOOLS) {
          for (const finalizeTsStillMatches of BOOLS) {
            const action = checkRequestFinalizePostAction({
              activatedByThisCall,
              currentStatus,
              tokenStillMatches,
              finalizeTsStillMatches,
            });
            if (activatedByThisCall) {
              expect(action).toBe('activated_ok');
            } else if (
              currentStatus === 'uploading' &&
              tokenStillMatches &&
              finalizeTsStillMatches
            ) {
              expect(action).toBe('release_own_claim');
            } else {
              expect(action).toBe('deny_no_cleanup');
            }
          }
        }
      }
    }

    for (const currentStatus of REQUEST_STATUSES) {
      for (const tokenValid of BOOLS) {
        for (const hasFreshFinalizeClaim of BOOLS) {
          for (const wonGuardedUpdate of BOOLS) {
            const decision = checkRequestAbortFence({
              currentStatus,
              tokenValid,
              hasFreshFinalizeClaim,
              wonGuardedUpdate,
            });
            expect(decision).toBe(
              currentStatus === 'uploading' &&
                tokenValid &&
                !hasFreshFinalizeClaim &&
                wonGuardedUpdate
                ? 'abort_and_clean'
                : 'deny_abort',
            );
          }
        }
      }
    }
  });

  it('enforces Zero-Knowledge & Anti-Abuse laws', () => {
    expect(checkShareNotifyAllowed('unprotected')).toBe(false);
    expect(checkShareNotifyAllowed('password')).toBe(false);
    expect(checkShareNotifyAllowed('email_otp')).toBe(true);
    expect(checkShareNotifyAllowed('email_otp_and_password')).toBe(true);
    // Unknown values fail closed
    expect(checkShareNotifyAllowed('unknown_mode')).toBe(false);
    expect(
      checkShareGrant({
        status: 'active',
        accessMode: 'unknown_mode',
        shareExpired: false,
        downloadsExhausted: false,
        turnstileOk: true,
        emailVerified: true,
        passwordOk: true,
        softLocked: false,
      }),
    ).toBe(false);

    // Turnstile fails closed whenever site key is present without secret key
    for (const tokenVerified of BOOLS) {
      expect(
        checkTurnstileConfig({
          siteKeyPresent: true,
          secretKeyPresent: false,
          tokenVerified,
        }),
      ).toBe(false);
    }
    expect(
      checkTurnstileConfig({
        siteKeyPresent: false,
        secretKeyPresent: false,
        tokenVerified: false,
      }),
    ).toBe(true);
    expect(
      checkTurnstileConfig({
        siteKeyPresent: true,
        secretKeyPresent: true,
        tokenVerified: true,
      }),
    ).toBe(true);
    expect(
      checkTurnstileConfig({
        siteKeyPresent: true,
        secretKeyPresent: true,
        tokenVerified: false,
      }),
    ).toBe(false);

    // Zero-knowledge mode forbids plaintext server metadata
    expect(checkPlaintextMetadataAllowed('e2ee_passphrase')).toBe(false);
    expect(checkPlaintextMetadataAllowed('r2_ssec')).toBe(true);
  });
});
