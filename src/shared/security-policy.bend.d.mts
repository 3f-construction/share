export type BendTag<T extends string> = { readonly $: T };

export type BendAuthTransport = BendTag<'Cookie'> | BendTag<'Bearer'>;
export type BendSessionClientType = BendTag<'Web'> | BendTag<'Extension'>;
export type BendShareStatus =
  | BendTag<'ShareActive'>
  | BendTag<'ShareUploading'>
  | BendTag<'ShareExpired'>
  | BendTag<'ShareExhausted'>
  | BendTag<'ShareRevoked'>
  | BendTag<'ShareLocked'>
  | BendTag<'ShareAbandoned'>;
export type BendAccessMode =
  | BendTag<'Unprotected'>
  | BendTag<'Password'>
  | BendTag<'EmailOtp'>
  | BendTag<'EmailOtpAndPassword'>;
export type BendRequestStatus =
  | BendTag<'ReqPending'>
  | BendTag<'ReqUploading'>
  | BendTag<'ReqFulfilled'>
  | BendTag<'ReqBurned'>
  | BendTag<'ReqRevoked'>
  | BendTag<'ReqExpired'>;
export type BendRequestEncryptionMode = BendTag<'R2Ssec'> | BendTag<'E2eePassphrase'>;
export type BendFinalizePostCheckAction =
  | BendTag<'ActivatedOk'>
  | BendTag<'ReleaseOwnClaim'>
  | BendTag<'DenyNoCleanup'>;
export type BendAbortAction = BendTag<'AbortAndClean'> | BendTag<'DenyAbort'>;

declare const policy: {
  transport_matches_client(
    transport: BendAuthTransport,
    client_type: BendSessionClientType,
  ): boolean;
  csrf_ok_for_request(
    transport: BendAuthTransport,
    is_mutating: boolean,
    csrf_origin_valid: boolean,
  ): boolean;
  check_session_access(
    transport: BendAuthTransport,
    client_type: BendSessionClientType,
    email_verified: boolean,
    domain_allowed: boolean,
    session_expired: boolean,
    is_mutating: boolean,
    csrf_origin_valid: boolean,
  ): boolean;
  check_mode_credentials(
    mode: BendAccessMode,
    email_verified: boolean,
    password_ok: boolean,
    soft_locked: boolean,
  ): boolean;
  check_share_grant(
    status: BendShareStatus,
    mode: BendAccessMode,
    share_expired: boolean,
    downloads_exhausted: boolean,
    turnstile_ok: boolean,
    email_verified: boolean,
    password_ok: boolean,
    soft_locked: boolean,
  ): boolean;
  check_request_owner_access(authenticated: boolean, is_owner: boolean): boolean;
  check_request_upload_window(
    status: BendRequestStatus,
    token_valid: boolean,
    link_expired: boolean,
    claim_stale: boolean,
  ): boolean;
  check_request_finalize_post_action(
    activated_by_this_call: boolean,
    current_status: BendRequestStatus,
    token_still_matches: boolean,
    finalize_ts_still_matches: boolean,
  ): BendFinalizePostCheckAction;
  check_request_abort_fence(
    current_status: BendRequestStatus,
    token_valid: boolean,
    has_fresh_finalize_claim: boolean,
    won_guarded_update: boolean,
  ): BendAbortAction;
  check_share_notify_allowed(mode: BendAccessMode): boolean;
  check_turnstile_config(
    site_key_present: boolean,
    secret_key_present: boolean,
    token_verified: boolean,
  ): boolean;
  check_plaintext_metadata_allowed(mode: BendRequestEncryptionMode): boolean;
};

export default policy;
