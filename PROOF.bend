import Base
import ./security/policy.bend as Policy
import ./LAWS.bend as Laws

# =============================================================================
# 3F Secure Share — Formal Security Proofs (PROOF.bend)
#
# Mechanically checked by `bend PROOF.bend --check-only` on every PR & merge.
# Every law in LAWS.bend must be proven here without holes or @unsafe defs.
# =============================================================================

# --- A. Account & Session Integrity Proofs ---

def Laws.cookie_cannot_replay_extension_session(
  email_verified,
  domain_allowed,
  session_expired,
  is_mutating,
  csrf_origin_valid
):
  match email_verified domain_allowed session_expired:
    case True{} True{} False{}:
      {==}
    case True{} True{} True{}:
      {==}
    case True{} False{} _:
      {==}
    case False{} _ _:
      {==}

def Laws.bearer_cannot_replay_web_session(
  email_verified,
  domain_allowed,
  session_expired,
  is_mutating,
  csrf_origin_valid
):
  match email_verified domain_allowed session_expired:
    case True{} True{} False{}:
      {==}
    case True{} True{} True{}:
      {==}
    case True{} False{} _:
      {==}
    case False{} _ _:
      {==}

def Laws.unverified_email_always_denied(
  transport,
  client_type,
  domain_allowed,
  session_expired,
  is_mutating,
  csrf_origin_valid
):
  {==}

def Laws.disallowed_domain_always_denied(
  transport,
  client_type,
  email_verified,
  session_expired,
  is_mutating,
  csrf_origin_valid
):
  match email_verified:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.expired_session_always_denied(
  transport,
  client_type,
  email_verified,
  domain_allowed,
  is_mutating,
  csrf_origin_valid
):
  match email_verified domain_allowed:
    case True{} True{}:
      {==}
    case True{} False{}:
      {==}
    case False{} _:
      {==}

def Laws.cookie_mutation_requires_valid_csrf(
  client_type,
  email_verified,
  domain_allowed,
  session_expired
):
  match client_type email_verified domain_allowed session_expired:
    case Policy.Web{} True{} True{} False{}:
      {==}
    case Policy.Extension{} True{} True{} False{}:
      {==}
    case _ True{} True{} True{}:
      {==}
    case _ True{} False{} _:
      {==}
    case _ False{} _ _:
      {==}

# --- B. Share Download Access Control Proofs ---

def Laws.uploading_share_never_grants(
  mode,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  email_verified,
  password_ok,
  soft_locked
):
  {==}

def Laws.expired_status_share_never_grants(
  mode,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  email_verified,
  password_ok,
  soft_locked
):
  {==}

def Laws.revoked_share_never_grants(
  mode,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  email_verified,
  password_ok,
  soft_locked
):
  {==}

def Laws.locked_share_never_grants(
  mode,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  email_verified,
  password_ok,
  soft_locked
):
  {==}

def Laws.expired_timestamp_share_never_grants(
  status,
  mode,
  downloads_exhausted,
  turnstile_ok,
  email_verified,
  password_ok,
  soft_locked
):
  match status:
    case Policy.ShareActive{}:
      {==}
    case Policy.ShareUploading{}:
      {==}
    case Policy.ShareExpired{}:
      {==}
    case Policy.ShareExhausted{}:
      {==}
    case Policy.ShareRevoked{}:
      {==}
    case Policy.ShareLocked{}:
      {==}
    case Policy.ShareAbandoned{}:
      {==}

def Laws.exhausted_downloads_share_never_grants(
  status,
  mode,
  share_expired,
  turnstile_ok,
  email_verified,
  password_ok,
  soft_locked
):
  match status share_expired:
    case Policy.ShareActive{} False{}:
      {==}
    case Policy.ShareActive{} True{}:
      {==}
    case Policy.ShareUploading{} _:
      {==}
    case Policy.ShareExpired{} _:
      {==}
    case Policy.ShareExhausted{} _:
      {==}
    case Policy.ShareRevoked{} _:
      {==}
    case Policy.ShareLocked{} _:
      {==}
    case Policy.ShareAbandoned{} _:
      {==}

def Laws.failed_turnstile_never_grants(
  status,
  mode,
  share_expired,
  downloads_exhausted,
  email_verified,
  password_ok,
  soft_locked
):
  match status share_expired downloads_exhausted:
    case Policy.ShareActive{} False{} False{}:
      {==}
    case Policy.ShareActive{} False{} True{}:
      {==}
    case Policy.ShareActive{} True{} _:
      {==}
    case Policy.ShareUploading{} _ _:
      {==}
    case Policy.ShareExpired{} _ _:
      {==}
    case Policy.ShareExhausted{} _ _:
      {==}
    case Policy.ShareRevoked{} _ _:
      {==}
    case Policy.ShareLocked{} _ _:
      {==}
    case Policy.ShareAbandoned{} _ _:
      {==}

def Laws.email_otp_requires_verified_email(
  status,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  password_ok,
  soft_locked
):
  match status share_expired downloads_exhausted turnstile_ok:
    case Policy.ShareActive{} False{} False{} True{}:
      {==}
    case Policy.ShareActive{} False{} False{} False{}:
      {==}
    case Policy.ShareActive{} False{} True{} _:
      {==}
    case Policy.ShareActive{} True{} _ _:
      {==}
    case Policy.ShareUploading{} _ _ _:
      {==}
    case Policy.ShareExpired{} _ _ _:
      {==}
    case Policy.ShareExhausted{} _ _ _:
      {==}
    case Policy.ShareRevoked{} _ _ _:
      {==}
    case Policy.ShareLocked{} _ _ _:
      {==}
    case Policy.ShareAbandoned{} _ _ _:
      {==}

def Laws.email_and_password_requires_verified_email(
  status,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  password_ok,
  soft_locked
):
  match status share_expired downloads_exhausted turnstile_ok:
    case Policy.ShareActive{} False{} False{} True{}:
      {==}
    case Policy.ShareActive{} False{} False{} False{}:
      {==}
    case Policy.ShareActive{} False{} True{} _:
      {==}
    case Policy.ShareActive{} True{} _ _:
      {==}
    case Policy.ShareUploading{} _ _ _:
      {==}
    case Policy.ShareExpired{} _ _ _:
      {==}
    case Policy.ShareExhausted{} _ _ _:
      {==}
    case Policy.ShareRevoked{} _ _ _:
      {==}
    case Policy.ShareLocked{} _ _ _:
      {==}
    case Policy.ShareAbandoned{} _ _ _:
      {==}

def Laws.password_mode_requires_verified_password(
  status,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  email_verified,
  soft_locked
):
  match status share_expired downloads_exhausted turnstile_ok email_verified:
    case Policy.ShareActive{} False{} False{} True{} True{}:
      {==}
    case Policy.ShareActive{} False{} False{} True{} False{}:
      {==}
    case Policy.ShareActive{} False{} False{} False{} _:
      {==}
    case Policy.ShareActive{} False{} True{} _ _:
      {==}
    case Policy.ShareActive{} True{} _ _ _:
      {==}
    case Policy.ShareUploading{} _ _ _ _:
      {==}
    case Policy.ShareExpired{} _ _ _ _:
      {==}
    case Policy.ShareExhausted{} _ _ _ _:
      {==}
    case Policy.ShareRevoked{} _ _ _ _:
      {==}
    case Policy.ShareLocked{} _ _ _ _:
      {==}
    case Policy.ShareAbandoned{} _ _ _ _:
      {==}

def Laws.email_and_password_requires_verified_password(
  status,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  email_verified,
  soft_locked
):
  match status share_expired downloads_exhausted turnstile_ok email_verified:
    case Policy.ShareActive{} False{} False{} True{} True{}:
      {==}
    case Policy.ShareActive{} False{} False{} True{} False{}:
      {==}
    case Policy.ShareActive{} False{} False{} False{} _:
      {==}
    case Policy.ShareActive{} False{} True{} _ _:
      {==}
    case Policy.ShareActive{} True{} _ _ _:
      {==}
    case Policy.ShareUploading{} _ _ _ _:
      {==}
    case Policy.ShareExpired{} _ _ _ _:
      {==}
    case Policy.ShareExhausted{} _ _ _ _:
      {==}
    case Policy.ShareRevoked{} _ _ _ _:
      {==}
    case Policy.ShareLocked{} _ _ _ _:
      {==}
    case Policy.ShareAbandoned{} _ _ _ _:
      {==}

def Laws.soft_locked_password_never_grants(
  status,
  share_expired,
  downloads_exhausted,
  turnstile_ok,
  email_verified,
  password_ok
):
  match status share_expired downloads_exhausted turnstile_ok email_verified password_ok:
    case Policy.ShareActive{} False{} False{} True{} True{} True{}:
      {==}
    case Policy.ShareActive{} False{} False{} True{} True{} False{}:
      {==}
    case Policy.ShareActive{} False{} False{} True{} False{} True{}:
      {==}
    case Policy.ShareActive{} False{} False{} True{} False{} False{}:
      {==}
    case Policy.ShareActive{} False{} False{} False{} _ _:
      {==}
    case Policy.ShareActive{} False{} True{} _ _ _:
      {==}
    case Policy.ShareActive{} True{} _ _ _ _:
      {==}
    case Policy.ShareUploading{} _ _ _ _ _:
      {==}
    case Policy.ShareExpired{} _ _ _ _ _:
      {==}
    case Policy.ShareExhausted{} _ _ _ _ _:
      {==}
    case Policy.ShareRevoked{} _ _ _ _ _:
      {==}
    case Policy.ShareLocked{} _ _ _ _ _:
      {==}
    case Policy.ShareAbandoned{} _ _ _ _ _:
      {==}

# --- C. File Request Ownership & Concurrency Fencing Proofs ---

def Laws.non_owner_cannot_access_request(authenticated):
  match authenticated:
    case True{}:
      {==}
    case False{}:
      {==}

def Laws.unauthenticated_cannot_access_request(is_owner):
  {==}

def Laws.expired_request_never_accepts_upload(status, token_valid, claim_stale):
  match status token_valid:
    case Policy.ReqUploading{} True{}:
      {==}
    case Policy.ReqUploading{} False{}:
      {==}
    case Policy.ReqPending{} _:
      {==}
    case Policy.ReqFulfilled{} _:
      {==}
    case Policy.ReqBurned{} _:
      {==}
    case Policy.ReqRevoked{} _:
      {==}
    case Policy.ReqExpired{} _:
      {==}

def Laws.invalid_token_never_accepts_upload(status, link_expired, claim_stale):
  match status:
    case Policy.ReqUploading{}:
      {==}
    case Policy.ReqPending{}:
      {==}
    case Policy.ReqFulfilled{}:
      {==}
    case Policy.ReqBurned{}:
      {==}
    case Policy.ReqRevoked{}:
      {==}
    case Policy.ReqExpired{}:
      {==}

def Laws.superseded_finalize_never_cleans_another_claim(current_status, token_still_matches):
  match current_status token_still_matches:
    case Policy.ReqUploading{} True{}:
      {==}
    case Policy.ReqUploading{} False{}:
      {==}
    case Policy.ReqPending{} _:
      {==}
    case Policy.ReqFulfilled{} _:
      {==}
    case Policy.ReqBurned{} _:
      {==}
    case Policy.ReqRevoked{} _:
      {==}
    case Policy.ReqExpired{} _:
      {==}

def Laws.fulfilled_request_never_cleaned_by_losing_finalize(token_still_matches, finalize_ts_still_matches):
  {==}

def Laws.abort_never_mutates_fulfilled_request(token_valid, has_fresh_finalize_claim, won_guarded_update):
  {==}

def Laws.abort_never_mutates_active_finalize(current_status, token_valid, won_guarded_update):
  match current_status token_valid:
    case Policy.ReqUploading{} True{}:
      {==}
    case Policy.ReqUploading{} False{}:
      {==}
    case Policy.ReqPending{} _:
      {==}
    case Policy.ReqFulfilled{} _:
      {==}
    case Policy.ReqBurned{} _:
      {==}
    case Policy.ReqRevoked{} _:
      {==}
    case Policy.ReqExpired{} _:
      {==}

def Laws.abort_without_winning_update_never_cleans(current_status, token_valid, has_fresh_finalize_claim):
  match current_status token_valid has_fresh_finalize_claim:
    case Policy.ReqUploading{} True{} False{}:
      {==}
    case Policy.ReqUploading{} True{} True{}:
      {==}
    case Policy.ReqUploading{} False{} _:
      {==}
    case Policy.ReqPending{} _ _:
      {==}
    case Policy.ReqFulfilled{} _ _:
      {==}
    case Policy.ReqBurned{} _ _:
      {==}
    case Policy.ReqRevoked{} _ _:
      {==}
    case Policy.ReqExpired{} _ _:
      {==}

# --- D. Zero-Knowledge & Anti-Abuse Proofs ---

def Laws.unprotected_share_cannot_send_notify_email():
  {==}

def Laws.password_only_share_cannot_send_notify_email():
  {==}

def Laws.turnstile_fails_closed_without_secret_key(token_verified):
  {==}

def Laws.e2ee_request_forbids_plaintext_metadata():
  {==}
