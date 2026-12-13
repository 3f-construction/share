import Base

# =============================================================================
# 3F Secure Share — Formally Verified Security Policy Kernel (Bend 2)
#
# All access-control, session-binding, download-grant, file-request fencing,
# and zero-knowledge policy invariants are defined here as total, terminating
# pure functions and mathematically proven against LAWS.bend in PROOF.bend.
#
# Compiled to src/shared/security-policy.mjs via:
#   bend security/policy.bend -o src/shared/security-policy.mjs
# =============================================================================

# --- Account & Session Types ---

type AuthTransport is Data:
  Cookie{}
  Bearer{}

type SessionClientType is Data:
  Web{}
  Extension{}

# --- Share Access Control Types ---

type ShareStatus is Data:
  ShareActive{}
  ShareUploading{}
  ShareExpired{}
  ShareExhausted{}
  ShareRevoked{}
  ShareLocked{}
  ShareAbandoned{}

type AccessMode is Data:
  Unprotected{}
  Password{}
  EmailOtp{}
  EmailOtpAndPassword{}

# --- File Request Lifecycle & Encryption Types ---

type RequestStatus is Data:
  ReqPending{}
  ReqUploading{}
  ReqFulfilled{}
  ReqBurned{}
  ReqRevoked{}
  ReqExpired{}

type RequestEncryptionMode is Data:
  R2Ssec{}
  E2eePassphrase{}

type FinalizePostCheckAction is Data:
  ActivatedOk{}
  ReleaseOwnClaim{}
  DenyNoCleanup{}

type AbortAction is Data:
  AbortAndClean{}
  DenyAbort{}

# =============================================================================
# 1. Account & Session Authorization Policy
# =============================================================================

def transport_matches_client(
  transport: AuthTransport,
  client_type: SessionClientType
) -> Bool:
  match transport client_type:
    case Cookie{} Web{}:
      True{}
    case Bearer{} Extension{}:
      True{}
    case _ _:
      False{}

def csrf_ok_for_request(
  transport: AuthTransport,
  is_mutating: Bool,
  csrf_origin_valid: Bool
) -> Bool:
  match transport is_mutating csrf_origin_valid:
    case Cookie{} True{} False{}:
      False{}
    case _ _ _:
      True{}

# Authorizes an authenticated API request.
# Fails closed on transport/client mismatch, unverified email, disallowed domain,
# expired session, or invalid CSRF origin on mutating cookie requests.
def check_session_access(
  +transport: AuthTransport,
  client_type: SessionClientType,
  email_verified: Bool,
  domain_allowed: Bool,
  session_expired: Bool,
  is_mutating: Bool,
  csrf_origin_valid: Bool
) -> Bool:
  match email_verified domain_allowed session_expired:
    case True{} True{} False{}:
      Bool.and(
        transport_matches_client(transport, client_type),
        csrf_ok_for_request(transport, is_mutating, csrf_origin_valid)
      )
    case _ _ _:
      False{}

# =============================================================================
# 2. Share Download Grant Policy
# =============================================================================

def check_mode_credentials(
  mode: AccessMode,
  email_verified: Bool,
  password_ok: Bool,
  soft_locked: Bool
) -> Bool:
  match mode email_verified password_ok soft_locked:
    case Unprotected{} _ _ _:
      True{}
    case EmailOtp{} True{} _ _:
      True{}
    case Password{} _ True{} False{}:
      True{}
    case EmailOtpAndPassword{} True{} True{} False{}:
      True{}
    case _ _ _ _:
      False{}

# Decides whether a recipient may receive a download grant for a share.
def check_share_grant(
  status: ShareStatus,
  mode: AccessMode,
  share_expired: Bool,
  downloads_exhausted: Bool,
  turnstile_ok: Bool,
  email_verified: Bool,
  password_ok: Bool,
  soft_locked: Bool
) -> Bool:
  match status share_expired downloads_exhausted turnstile_ok:
    case ShareActive{} False{} False{} True{}:
      check_mode_credentials(mode, email_verified, password_ok, soft_locked)
    case _ _ _ _:
      False{}

# =============================================================================
# 3. File Request Ownership, Upload Window & Concurrency Fencing
# =============================================================================

# Strictly requires owner identity match for fulfilled file request reads/downloads.
def check_request_owner_access(
  authenticated: Bool,
  is_owner: Bool
) -> Bool:
  match authenticated is_owner:
    case True{} True{}:
      True{}
    case _ _:
      False{}

# Determines whether a 3rd-party part upload or finalize call may proceed.
def check_request_upload_window(
  status: RequestStatus,
  token_valid: Bool,
  link_expired: Bool,
  claim_stale: Bool
) -> Bool:
  match status token_valid link_expired claim_stale:
    case ReqUploading{} True{} False{} False{}:
      True{}
    case _ _ _ _:
      False{}

# Determines post-batch action in POST /api/public/requests/:id/finalize.
# Prevents a superseded/slow finalize from ever deleting another claim's R2 objects.
def check_request_finalize_post_action(
  activated_by_this_call: Bool,
  current_status: RequestStatus,
  token_still_matches: Bool,
  finalize_ts_still_matches: Bool
) -> FinalizePostCheckAction:
  match activated_by_this_call:
    case True{}:
      ActivatedOk{}
    case False{}:
      match current_status token_still_matches finalize_ts_still_matches:
        case ReqUploading{} True{} True{}:
          ReleaseOwnClaim{}
        case _ _ _:
          DenyNoCleanup{}

# Determines whether POST /api/public/requests/:id/abort may transition to pending and clean R2.
def check_request_abort_fence(
  current_status: RequestStatus,
  token_valid: Bool,
  has_fresh_finalize_claim: Bool,
  won_guarded_update: Bool
) -> AbortAction:
  match current_status token_valid has_fresh_finalize_claim won_guarded_update:
    case ReqUploading{} True{} False{} True{}:
      AbortAndClean{}
    case _ _ _ _:
      DenyAbort{}

# =============================================================================
# 4. Zero-Knowledge Confidentiality & Anti-Abuse Policies
# =============================================================================

# Outbound recipient notification emails are strictly restricted to email-gated shares.
def check_share_notify_allowed(mode: AccessMode) -> Bool:
  match mode:
    case EmailOtp{}:
      True{}
    case EmailOtpAndPassword{}:
      True{}
    case Unprotected{}:
      False{}
    case Password{}:
      False{}

# Turnstile fails closed whenever a site key is configured without a secret key.
def check_turnstile_config(
  site_key_present: Bool,
  secret_key_present: Bool,
  token_verified: Bool
) -> Bool:
  match site_key_present secret_key_present token_verified:
    case False{} False{} _:
      True{}
    case True{} False{} _:
      False{}
    case _ True{} True{}:
      True{}
    case _ True{} False{}:
      False{}

# Zero-knowledge file requests MUST NEVER persist plaintext submitter metadata in D1.
def check_plaintext_metadata_allowed(mode: RequestEncryptionMode) -> Bool:
  match mode:
    case R2Ssec{}:
      True{}
    case E2eePassphrase{}:
      False{}
