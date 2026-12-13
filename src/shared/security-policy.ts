/**
 * Typed bridge over the formally verified Bend 2 security policy kernel
 * compiled from security/policy.bend and proven against LAWS.bend in PROOF.bend.
 */
import bendPolicy, {
  type BendAccessMode,
  type BendAuthTransport,
  type BendRequestEncryptionMode,
  type BendRequestStatus,
  type BendSessionClientType,
  type BendShareStatus,
} from './security-policy.bend.mjs';

function toBendTransport(source: 'cookie' | 'bearer'): BendAuthTransport {
  return source === 'cookie' ? { $: 'Cookie' } : { $: 'Bearer' };
}

function toBendClientType(clientType: 'web' | 'extension'): BendSessionClientType {
  return clientType === 'web' ? { $: 'Web' } : { $: 'Extension' };
}

function toBendShareStatus(status: string): BendShareStatus {
  switch (status) {
    case 'active':
      return { $: 'ShareActive' };
    case 'uploading':
      return { $: 'ShareUploading' };
    case 'expired':
      return { $: 'ShareExpired' };
    case 'exhausted':
      return { $: 'ShareExhausted' };
    case 'revoked':
      return { $: 'ShareRevoked' };
    case 'locked':
      return { $: 'ShareLocked' };
    default:
      return { $: 'ShareAbandoned' };
  }
}

function toBendAccessMode(mode: string): BendAccessMode | null {
  switch (mode) {
    case 'unprotected':
      return { $: 'Unprotected' };
    case 'password':
      return { $: 'Password' };
    case 'email_otp':
      return { $: 'EmailOtp' };
    case 'email_otp_and_password':
      return { $: 'EmailOtpAndPassword' };
    default:
      return null;
  }
}

function toBendRequestStatus(status: string): BendRequestStatus {
  switch (status) {
    case 'pending':
      return { $: 'ReqPending' };
    case 'uploading':
      return { $: 'ReqUploading' };
    case 'fulfilled':
      return { $: 'ReqFulfilled' };
    case 'burned':
      return { $: 'ReqBurned' };
    case 'revoked':
      return { $: 'ReqRevoked' };
    default:
      return { $: 'ReqExpired' };
  }
}

function toBendRequestEncryptionMode(mode: string): BendRequestEncryptionMode {
  return mode === 'r2_ssec' ? { $: 'R2Ssec' } : { $: 'E2eePassphrase' };
}

export function checkSessionAccess(params: {
  transport: 'cookie' | 'bearer';
  clientType: 'web' | 'extension';
  emailVerified: boolean;
  domainAllowed: boolean;
  sessionExpired: boolean;
  isMutating: boolean;
  csrfOriginValid: boolean;
}): boolean {
  return bendPolicy.check_session_access(
    toBendTransport(params.transport),
    toBendClientType(params.clientType),
    params.emailVerified,
    params.domainAllowed,
    params.sessionExpired,
    params.isMutating,
    params.csrfOriginValid,
  );
}

export function checkShareGrant(params: {
  status: string;
  accessMode: string;
  shareExpired: boolean;
  downloadsExhausted: boolean;
  turnstileOk: boolean;
  emailVerified: boolean;
  passwordOk: boolean;
  softLocked: boolean;
}): boolean {
  const mode = toBendAccessMode(params.accessMode);
  if (!mode) return false;
  return bendPolicy.check_share_grant(
    toBendShareStatus(params.status),
    mode,
    params.shareExpired,
    params.downloadsExhausted,
    params.turnstileOk,
    params.emailVerified,
    params.passwordOk,
    params.softLocked,
  );
}

export function checkRequestOwnerAccess(params: {
  authenticated: boolean;
  isOwner: boolean;
}): boolean {
  return bendPolicy.check_request_owner_access(params.authenticated, params.isOwner);
}

export function checkRequestUploadWindow(params: {
  status: string;
  tokenValid: boolean;
  linkExpired: boolean;
  claimStale: boolean;
}): boolean {
  return bendPolicy.check_request_upload_window(
    toBendRequestStatus(params.status),
    params.tokenValid,
    params.linkExpired,
    params.claimStale,
  );
}

export function checkRequestFinalizePostAction(params: {
  activatedByThisCall: boolean;
  currentStatus: string;
  tokenStillMatches: boolean;
  finalizeTsStillMatches: boolean;
}): 'activated_ok' | 'release_own_claim' | 'deny_no_cleanup' {
  const res = bendPolicy.check_request_finalize_post_action(
    params.activatedByThisCall,
    toBendRequestStatus(params.currentStatus),
    params.tokenStillMatches,
    params.finalizeTsStillMatches,
  );
  if (res.$ === 'ActivatedOk') return 'activated_ok';
  if (res.$ === 'ReleaseOwnClaim') return 'release_own_claim';
  return 'deny_no_cleanup';
}

export function checkRequestAbortFence(params: {
  currentStatus: string;
  tokenValid: boolean;
  hasFreshFinalizeClaim: boolean;
  wonGuardedUpdate: boolean;
}): 'abort_and_clean' | 'deny_abort' {
  const res = bendPolicy.check_request_abort_fence(
    toBendRequestStatus(params.currentStatus),
    params.tokenValid,
    params.hasFreshFinalizeClaim,
    params.wonGuardedUpdate,
  );
  return res.$ === 'AbortAndClean' ? 'abort_and_clean' : 'deny_abort';
}

export function checkShareNotifyAllowed(accessMode: string): boolean {
  const mode = toBendAccessMode(accessMode);
  if (!mode) return false;
  return bendPolicy.check_share_notify_allowed(mode);
}

export function checkTurnstileConfig(params: {
  siteKeyPresent: boolean;
  secretKeyPresent: boolean;
  tokenVerified: boolean;
}): boolean {
  return bendPolicy.check_turnstile_config(
    params.siteKeyPresent,
    params.secretKeyPresent,
    params.tokenVerified,
  );
}

export function checkPlaintextMetadataAllowed(encryptionMode: string): boolean {
  return bendPolicy.check_plaintext_metadata_allowed(
    toBendRequestEncryptionMode(encryptionMode),
  );
}
