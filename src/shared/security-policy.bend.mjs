function word_to_u32(w) {
  let x = 0;
  for (let i = 0; w.$ === "WCon"; i++) {
    x |= Number(w.head) << i;
    w = w.tail;
  }
  return x >>> 0;
}

function u32_to_word(x) {
  let w = {$: "WNil"};
  for (let i = 31; i >= 0; i--) {
    w = {$: "WCon", head: ((x >>> i) & 1) === 1, tail: w};
  }
  return w;
}

function cmp_new(a, b) {
  return {$: a < b ? "LT" : a === b ? "EQ" : "GT"};
}

function tup_new(a, b) {
  return {$: "Tuple", fst: a, snd: b};
}

function nat_divmod(a, b) {
  return tup_new(b && Math.trunc(a / b), b ? a % b : a);
}

function nat_chk(n) {
  if (n > 281474976710655) {
    throw "bend: a Nat past the largest immediate 2^48-1";
  }
  return n;
}

function nat_in(n) {
  if (!Number.isInteger(n) || n < 0 || n > 2 ** 53) {
    throw "bend: expected a Nat host number: an integer from 0 to 2^53";
  }
  return n;
}

function f32_show(x) {
  let s = "nan";
  for (let p = 1; x === x && p <= 9 && f32_round(s) !== x; p += 1) {
    s = String(Number(x.toExponential(p - 1)));
  }
  return (Object.is(x, -0) ? "-0" : s).replace("Infinity", "inf");
}

function f32_bits(x) {
  return new Uint32Array(new Float32Array([x]).buffer)[0];
}

function f32_from_bits(u) {
  return new Float32Array(new Uint32Array([u]).buffer)[0];
}

function f32_read(s) {
  const re = /^[\t\n\v\f\r ]*[+-]?((\d+(?:\.\d*)?|\.\d+)(e[+-]?\d+)?|inf(inity)?|nan)$/i;
  return re.test(s) ? {$: "Some", value: f32_round(
    s.replace(/inf\w*/i, "Infinity"))} : {$: "None"};
}

const f32_round = function f32_round(s) {
  const d = Number(s);
  const a = Math.abs(d);
  const f = Math.fround(a);
  const g = 2 * a - Math.min(f, 2 ** 128);
  if (g === f || Math.fround(g) !== g || g === Infinity) {
    return Math.sign(d) * f;
  }
  let k = 0;
  while (a * 2 ** k % 1 !== 0) {
    k += 1;
  }
  const [, i, r, e] = /(\d*)\.?(\d*)(?:e([+-]?\d+))?$/i.exec(s);
  const n = Number(e ?? 0) - r.length;
  const x = BigInt(i + r) * 2n ** BigInt(k) * 10n ** BigInt(Math.max(n, 0));
  const y = BigInt(a * 2 ** k) * 10n ** BigInt(Math.max(-n, 0));
  return Math.sign(d) * (x === y || x > y !== g > f ? f : g);
};

const char_new = function char_new(c) {
  return c < 55296 || c >= 57344 && c <= 1114111 ? String.fromCodePoint(c) : String.fromCharCode(56320, c >>> 22, c >>> 11 & 2047, c & 2047);
};

function char_len(s, at = 0) {
  return s[at] === "\uDC00" ? 4 : s.codePointAt(at) > 0xFFFF ? 2 : 1;
}

function char_code(s) {
  return s.length < 4 ? s.codePointAt(0)
    : (s.charCodeAt(1) << 22 | s.charCodeAt(2) << 11 | s.charCodeAt(3)) >>> 0;
}

function string_contains(s, p) {
  // A match starts at a Char, not inside a packed U32 code.
  for (let at = 0; at <= s.length; at += char_len(s, at)) {
    if (s.startsWith(p, at)) {
      return true;
    }
  }
  return false;
}

function str_out(s) {
  return s.replace(/\uDC00[^]{3}/gu, "\uFFFD");
}

function str_in(s) {
  return s.replace(/\p{Cs}/gu, "\uFFFD");
}

// Array
// =====

function array_new(d, v, lgs) {
  if (d > 31 - lgs) {
    throw "bend: an array past the deepest block class 31 (depth + log2 words per cell)";
  }
  return Array(2 ** d).fill(v);
}

function array_node(a, b) {
  if (a.length !== b.length) {
    throw "bend: runtime fail-stop";
  }
  return a.concat(b);
}

function array_rmw(a, i, f) {
  const old = a[i %= a.length];
  a[i] = f(old);
  return tup_new(a, old);
}

// Run
// ===

function run_tail(f, x) {
  return {$: "$JMP", f: f.j?.f === f ? f.j : f, x};
}

function run_clo(j) {
  const f = (x) => run_loop(j(x));
  f.j = j;
  j.f = f;
  return f;
}

function run_loop(r) {
  while (r !== null && typeof r === "object" && r.$ === "$JMP") {
    r = r.f(r.x);
  }
  return r;
}

function run_lib(f, n) {
  return (...a) => a.length < n ? run_lib((...b) => f(...a, ...b), n - a.length)
    : run_loop(f(...a));
}

// Effect
// ======

const $0eff = Object.create(null);
const io_file_append = new Set();

function io_eff(k, run) {
  if (arguments.length > 2) {
    throw new Error("bend: " + k + " takes no need: an effect that waits parks itself");
  }
  if (k in $0eff) {
    throw new Error("bend: two effects register " + k);
  }
  $0eff[k] = run;
}
// Program
// =======

function $transport_matches_client(_transport_0, _client_type_0) {
  if (_transport_0.$ === "Cookie") {
    if (_client_type_0.$ === "Web") {
      return true;
    } else {
      return false;
    }
  } else {
    if (_client_type_0.$ === "Extension") {
      return true;
    } else {
      return false;
    }
  }
}

function $csrf_ok_for_request(_transport_0, _is_mutating_0, _csrf_origin_valid_0) {
  if (_transport_0.$ === "Cookie") {
    if (_is_mutating_0) {
      if (!_csrf_origin_valid_0) {
        return false;
      } else {
        return true;
      }
    } else {
      return true;
    }
  } else {
    return true;
  }
}

function $check_session_access(_transport_0, _client_type_0, _email_verified_0, _domain_allowed_0, _session_expired_0, _is_mutating_0, _csrf_origin_valid_0) {
  if (_email_verified_0) {
    if (_domain_allowed_0) {
      if (!_session_expired_0) {
        return $Bool_and($$transport_matches_client(_transport_0, _client_type_0), $$csrf_ok_for_request(_transport_0, _is_mutating_0, _csrf_origin_valid_0));
      } else {
        return false;
      }
    } else {
      return false;
    }
  } else {
    return false;
  }
}

function $check_mode_credentials(_mode_0, _email_verified_0, _password_ok_0, _soft_locked_0) {
  if (_mode_0.$ === "Unprotected") {
    return true;
  } else if (_mode_0.$ === "EmailOtp") {
    if (_email_verified_0) {
      return true;
    } else {
      return false;
    }
  } else if (_mode_0.$ === "Password") {
    if (_password_ok_0) {
      if (!_soft_locked_0) {
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  } else {
    if (_email_verified_0) {
      if (_password_ok_0) {
        if (!_soft_locked_0) {
          return true;
        } else {
          return false;
        }
      } else {
        return false;
      }
    } else {
      return false;
    }
  }
}

function $check_share_grant(_status_0, _mode_0, _share_expired_0, _downloads_exhausted_0, _turnstile_ok_0, _email_verified_0, _password_ok_0, _soft_locked_0) {
  if (_status_0.$ === "ShareActive") {
    if (!_share_expired_0) {
      if (!_downloads_exhausted_0) {
        if (_turnstile_ok_0) {
          return $check_mode_credentials(_mode_0, _email_verified_0, _password_ok_0, _soft_locked_0);
        } else {
          return false;
        }
      } else {
        return false;
      }
    } else {
      return false;
    }
  } else {
    return false;
  }
}

function $check_request_owner_access(_authenticated_0, _is_owner_0) {
  if (_authenticated_0) {
    if (_is_owner_0) {
      return true;
    } else {
      return false;
    }
  } else {
    return false;
  }
}

function $check_request_upload_window(_status_0, _token_valid_0, _link_expired_0, _claim_stale_0) {
  if (_status_0.$ === "ReqUploading") {
    if (_token_valid_0) {
      if (!_link_expired_0) {
        if (!_claim_stale_0) {
          return true;
        } else {
          return false;
        }
      } else {
        return false;
      }
    } else {
      return false;
    }
  } else {
    return false;
  }
}

function $check_request_finalize_post_action(_activated_by_this_call_0, _current_status_0, _token_still_matches_0, _finalize_ts_still_matches_0) {
  if (_activated_by_this_call_0) {
    return {$: "ActivatedOk"};
  } else {
    if (_current_status_0.$ === "ReqUploading") {
      if (_token_still_matches_0) {
        if (_finalize_ts_still_matches_0) {
          return {$: "ReleaseOwnClaim"};
        } else {
          return {$: "DenyNoCleanup"};
        }
      } else {
        return {$: "DenyNoCleanup"};
      }
    } else {
      return {$: "DenyNoCleanup"};
    }
  }
}

function $check_request_abort_fence(_current_status_0, _token_valid_0, _has_fresh_finalize_claim_0, _won_guarded_update_0) {
  if (_current_status_0.$ === "ReqUploading") {
    if (_token_valid_0) {
      if (!_has_fresh_finalize_claim_0) {
        if (_won_guarded_update_0) {
          return {$: "AbortAndClean"};
        } else {
          return {$: "DenyAbort"};
        }
      } else {
        return {$: "DenyAbort"};
      }
    } else {
      return {$: "DenyAbort"};
    }
  } else {
    return {$: "DenyAbort"};
  }
}

function $check_share_notify_allowed(_mode_0) {
  if (_mode_0.$ === "EmailOtp") {
    return true;
  } else if (_mode_0.$ === "EmailOtpAndPassword") {
    return true;
  } else if (_mode_0.$ === "Unprotected") {
    return false;
  } else {
    return false;
  }
}

function $check_turnstile_config(_site_key_present_0, _secret_key_present_0, _token_verified_0) {
  if (!_site_key_present_0) {
    if (!_secret_key_present_0) {
      return true;
    } else {
      if (_token_verified_0) {
        return true;
      } else {
        return false;
      }
    }
  } else {
    if (!_secret_key_present_0) {
      return false;
    } else {
      if (_token_verified_0) {
        return true;
      } else {
        return false;
      }
    }
  }
}

function $check_plaintext_metadata_allowed(_mode_0) {
  if (_mode_0.$ === "R2Ssec") {
    return true;
  } else {
    return false;
  }
}

function $Bool_and(_a_0, _b_0) {
  if (!_a_0) {
    return false;
  } else {
    return _b_0;
  }
}

const $$transport_matches_client = $transport_matches_client;
const $$csrf_ok_for_request = $csrf_ok_for_request;export default {
  "transport_matches_client": run_lib((a0,a1) => run_loop($transport_matches_client(a0,a1)), 2),
  "csrf_ok_for_request": run_lib((a0,a1,a2) => run_loop($csrf_ok_for_request(a0,a1,a2)), 3),
  "check_session_access": run_lib((a0,a1,a2,a3,a4,a5,a6) => run_loop($check_session_access(a0,a1,a2,a3,a4,a5,a6)), 7),
  "check_mode_credentials": run_lib((a0,a1,a2,a3) => run_loop($check_mode_credentials(a0,a1,a2,a3)), 4),
  "check_share_grant": run_lib((a0,a1,a2,a3,a4,a5,a6,a7) => run_loop($check_share_grant(a0,a1,a2,a3,a4,a5,a6,a7)), 8),
  "check_request_owner_access": run_lib((a0,a1) => run_loop($check_request_owner_access(a0,a1)), 2),
  "check_request_upload_window": run_lib((a0,a1,a2,a3) => run_loop($check_request_upload_window(a0,a1,a2,a3)), 4),
  "check_request_finalize_post_action": run_lib((a0,a1,a2,a3) => run_loop($check_request_finalize_post_action(a0,a1,a2,a3)), 4),
  "check_request_abort_fence": run_lib((a0,a1,a2,a3) => run_loop($check_request_abort_fence(a0,a1,a2,a3)), 4),
  "check_share_notify_allowed": run_lib((a0) => run_loop($check_share_notify_allowed(a0)), 1),
  "check_turnstile_config": run_lib((a0,a1,a2) => run_loop($check_turnstile_config(a0,a1,a2)), 3),
  "check_plaintext_metadata_allowed": run_lib((a0) => run_loop($check_plaintext_metadata_allowed(a0)), 1),
};
