import Base
import ./security/policy.bend as Policy

# =============================================================================
# 3F Secure Share — Formal Security Laws (LAWS.bend)
#
# CRITICAL: Treat this file as an immutable security specification.
# Do not weaken, relax, or delete any law to make a failing proof pass.
# Every law below must be mathematically proven in PROOF.bend and checked on CI.
# =============================================================================

# --- A. Account & Session Integrity (Prevent Account Compromise) ---

law cookie_cannot_replay_extension_session:
  for email_verified: Bool
  for domain_allowed: Bool
  for session_expired: Bool
  for is_mutating: Bool
  for csrf_origin_valid: Bool
  {Policy.check_session_access(Policy.Cookie{}, Policy.Extension{}, email_verified, domain_allowed, session_expired, is_mutating, csrf_origin_valid) == False{} : Bool}

law bearer_cannot_replay_web_session:
  for email_verified: Bool
  for domain_allowed: Bool
  for session_expired: Bool
  for is_mutating: Bool
  for csrf_origin_valid: Bool
  {Policy.check_session_access(Policy.Bearer{}, Policy.Web{}, email_verified, domain_allowed, session_expired, is_mutating, csrf_origin_valid) == False{} : Bool}

law unverified_email_always_denied:
  for transport: Policy.AuthTransport
  for client_type: Policy.SessionClientType
  for domain_allowed: Bool
  for session_expired: Bool
  for is_mutating: Bool
  for csrf_origin_valid: Bool
  {Policy.check_session_access(transport, client_type, False{}, domain_allowed, session_expired, is_mutating, csrf_origin_valid) == False{} : Bool}

law disallowed_domain_always_denied:
  for transport: Policy.AuthTransport
  for client_type: Policy.SessionClientType
  for email_verified: Bool
  for session_expired: Bool
  for is_mutating: Bool
  for csrf_origin_valid: Bool
  {Policy.check_session_access(transport, client_type, email_verified, False{}, session_expired, is_mutating, csrf_origin_valid) == False{} : Bool}

law expired_session_always_denied:
  for transport: Policy.AuthTransport
  for client_type: Policy.SessionClientType
  for email_verified: Bool
  for domain_allowed: Bool
  for is_mutating: Bool
  for csrf_origin_valid: Bool
  {Policy.check_session_access(transport, client_type, email_verified, domain_allowed, True{}, is_mutating, csrf_origin_valid) == False{} : Bool}

law cookie_mutation_requires_valid_csrf:
  for client_type: Policy.SessionClientType
  for email_verified: Bool
  for domain_allowed: Bool
  for session_expired: Bool
  {Policy.check_session_access(Policy.Cookie{}, client_type, email_verified, domain_allowed, session_expired, True{}, False{}) == False{} : Bool}

# --- B. Share Download Access Control (Prevent Unauthorized Data Access) ---

law uploading_share_never_grants:
  for mode: Policy.AccessMode
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(Policy.ShareUploading{}, mode, share_expired, downloads_exhausted, turnstile_ok, email_verified, password_ok, soft_locked) == False{} : Bool}

law expired_status_share_never_grants:
  for mode: Policy.AccessMode
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(Policy.ShareExpired{}, mode, share_expired, downloads_exhausted, turnstile_ok, email_verified, password_ok, soft_locked) == False{} : Bool}

law revoked_share_never_grants:
  for mode: Policy.AccessMode
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(Policy.ShareRevoked{}, mode, share_expired, downloads_exhausted, turnstile_ok, email_verified, password_ok, soft_locked) == False{} : Bool}

law locked_share_never_grants:
  for mode: Policy.AccessMode
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(Policy.ShareLocked{}, mode, share_expired, downloads_exhausted, turnstile_ok, email_verified, password_ok, soft_locked) == False{} : Bool}

law expired_timestamp_share_never_grants:
  for status: Policy.ShareStatus
  for mode: Policy.AccessMode
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(status, mode, True{}, downloads_exhausted, turnstile_ok, email_verified, password_ok, soft_locked) == False{} : Bool}

law exhausted_downloads_share_never_grants:
  for status: Policy.ShareStatus
  for mode: Policy.AccessMode
  for share_expired: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(status, mode, share_expired, True{}, turnstile_ok, email_verified, password_ok, soft_locked) == False{} : Bool}

law failed_turnstile_never_grants:
  for status: Policy.ShareStatus
  for mode: Policy.AccessMode
  for share_expired: Bool
  for downloads_exhausted: Bool
  for email_verified: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(status, mode, share_expired, downloads_exhausted, False{}, email_verified, password_ok, soft_locked) == False{} : Bool}

law email_otp_requires_verified_email:
  for status: Policy.ShareStatus
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(status, Policy.EmailOtp{}, share_expired, downloads_exhausted, turnstile_ok, False{}, password_ok, soft_locked) == False{} : Bool}

law email_and_password_requires_verified_email:
  for status: Policy.ShareStatus
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for password_ok: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(status, Policy.EmailOtpAndPassword{}, share_expired, downloads_exhausted, turnstile_ok, False{}, password_ok, soft_locked) == False{} : Bool}

law password_mode_requires_verified_password:
  for status: Policy.ShareStatus
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(status, Policy.Password{}, share_expired, downloads_exhausted, turnstile_ok, email_verified, False{}, soft_locked) == False{} : Bool}

law email_and_password_requires_verified_password:
  for status: Policy.ShareStatus
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for soft_locked: Bool
  {Policy.check_share_grant(status, Policy.EmailOtpAndPassword{}, share_expired, downloads_exhausted, turnstile_ok, email_verified, False{}, soft_locked) == False{} : Bool}

law soft_locked_password_never_grants:
  for status: Policy.ShareStatus
  for share_expired: Bool
  for downloads_exhausted: Bool
  for turnstile_ok: Bool
  for email_verified: Bool
  for password_ok: Bool
  {Policy.check_share_grant(status, Policy.Password{}, share_expired, downloads_exhausted, turnstile_ok, email_verified, password_ok, True{}) == False{} : Bool}

# --- C. File Request Ownership & Concurrency Fencing ---

law non_owner_cannot_access_request:
  for authenticated: Bool
  {Policy.check_request_owner_access(authenticated, False{}) == False{} : Bool}

law unauthenticated_cannot_access_request:
  for is_owner: Bool
  {Policy.check_request_owner_access(False{}, is_owner) == False{} : Bool}

law expired_request_never_accepts_upload:
  for status: Policy.RequestStatus
  for token_valid: Bool
  for claim_stale: Bool
  {Policy.check_request_upload_window(status, token_valid, True{}, claim_stale) == False{} : Bool}

law invalid_token_never_accepts_upload:
  for status: Policy.RequestStatus
  for link_expired: Bool
  for claim_stale: Bool
  {Policy.check_request_upload_window(status, False{}, link_expired, claim_stale) == False{} : Bool}

law superseded_finalize_never_cleans_another_claim:
  for current_status: Policy.RequestStatus
  for token_still_matches: Bool
  {Policy.check_request_finalize_post_action(False{}, current_status, token_still_matches, False{}) == Policy.DenyNoCleanup{} : Policy.FinalizePostCheckAction}

law fulfilled_request_never_cleaned_by_losing_finalize:
  for token_still_matches: Bool
  for finalize_ts_still_matches: Bool
  {Policy.check_request_finalize_post_action(False{}, Policy.ReqFulfilled{}, token_still_matches, finalize_ts_still_matches) == Policy.DenyNoCleanup{} : Policy.FinalizePostCheckAction}

law abort_never_mutates_fulfilled_request:
  for token_valid: Bool
  for has_fresh_finalize_claim: Bool
  for won_guarded_update: Bool
  {Policy.check_request_abort_fence(Policy.ReqFulfilled{}, token_valid, has_fresh_finalize_claim, won_guarded_update) == Policy.DenyAbort{} : Policy.AbortAction}

law abort_never_mutates_active_finalize:
  for current_status: Policy.RequestStatus
  for token_valid: Bool
  for won_guarded_update: Bool
  {Policy.check_request_abort_fence(current_status, token_valid, True{}, won_guarded_update) == Policy.DenyAbort{} : Policy.AbortAction}

law abort_without_winning_update_never_cleans:
  for current_status: Policy.RequestStatus
  for token_valid: Bool
  for has_fresh_finalize_claim: Bool
  {Policy.check_request_abort_fence(current_status, token_valid, has_fresh_finalize_claim, False{}) == Policy.DenyAbort{} : Policy.AbortAction}

# --- D. Zero-Knowledge & Anti-Abuse Policies ---

law unprotected_share_cannot_send_notify_email:
  {Policy.check_share_notify_allowed(Policy.Unprotected{}) == False{} : Bool}

law password_only_share_cannot_send_notify_email:
  {Policy.check_share_notify_allowed(Policy.Password{}) == False{} : Bool}

law turnstile_fails_closed_without_secret_key:
  for token_verified: Bool
  {Policy.check_turnstile_config(True{}, False{}, token_verified) == False{} : Bool}

law e2ee_request_forbids_plaintext_metadata:
  {Policy.check_plaintext_metadata_allowed(Policy.E2eePassphrase{}) == False{} : Bool}
