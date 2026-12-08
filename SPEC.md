# Technical Specification: 3F Secure Share (`share.3fconstruction.net`)

- **Repository:** `share` (GitHub)
- **Production Domain:** `https://share.3fconstruction.net`
- **Hosting Platform:** 100% Cloudflare (Workers + Static Assets, R2, D1, Email Service, Cron Triggers, Rate Limiting, optional Turnstile)
- **Sender Authentication:** WorkOS AuthKit — restricted to `@3fconstruction.net` and `@monroeresidential.com`
- **Status:** Draft v1.0 — Ready for Review Prior to Implementation

---

## 1. Executive Overview & Goals

**3F Secure Share** is a fast, zero-knowledge, end-to-end encrypted (E2EE) file sharing web application built for teams at **3F Construction** (`3fconstruction.net`) and **Monroe Residential** (`monroeresidential.com`) to securely exchange large files (blueprints, CAD exports, contracts, inspection videos, financial packages) up to **1 GiB** with internal colleagues and external partners.

### Core Requirements
1. **100% Cloudflare-Native:** Single-Worker full-stack deployment serving both the React SPA (Workers Static Assets) and the Hono REST API, backed by R2 (object storage), D1 (metadata/audit database), Cloudflare Email Service (`send_email` binding), and Cron Triggers. Zero third-party storage or email SaaS dependencies.
2. **True End-to-End Encryption (Zero-Knowledge):** Files and sensitive metadata (filenames, MIME types, notes) are encrypted in the sender's browser before upload and decrypted only in the recipient's browser. The decryption key lives in the URL `#fragment` and is never sent to or stored by the server.
3. **Defense-in-Depth Encryption at Rest:** Stored objects are protected by three layers: client-side AES-256-GCM E2EE, Cloudflare R2's per-object SSE-C (Customer-Provided Key derived per share), and Cloudflare R2's underlying AES-256-GCM disk encryption.
4. **Large File Support (Up to 1 GiB):** Streamed, chunked client-side encryption paired with R2 Multipart Uploads and memory-safe streaming decryption downloads so 1 GiB transfers never exhaust Cloudflare's 100 MiB request cap, 128 MiB Worker RAM limit, or recipient browser RAM.
5. **Flexible Access Controls:**
   - **Unprotected Link:** Anyone with the link (`#key`) can download.
   - **Password-Protected:** Dual-layer cryptographic binding (server-verifiable auth verifier for brute-force lockout + client-side key derivation so the server still cannot decrypt).
   - **Email-Authenticated:** Restricted to specific recipient email address(es), verified via single-use OTP sent over **Cloudflare Email Service**.
6. **Flexible Expiration & Revocation:**
   - **One-Click (Burn After Reading):** Automatically expires and purges after a single successful download (with Safe-Links / bot-scanner immunity and a short download-lease window for flaky connections).
   - **Time-Limited:** Preset or custom TTL (e.g., 1 hour to 30 days), optionally combined with a max download count.
   - **Instant Manual Revocation:** Senders can delete any active share immediately from their dashboard.
7. **Easy Cloudflare Launch:** Includes a one-click **"Deploy to Cloudflare"** button in `README.md` backed by `wrangler.jsonc`, automated D1 schema migrations, and `.dev.vars.example` secret prompting.
8. **Enterprise-Grade Sender Auth:** Senders authenticate via **WorkOS AuthKit** (supporting SSO/Entra ID/Google Workspace/Magic Auth) with strict server-side domain allowlist enforcement (`3fconstruction.net` and `monroeresidential.com`). External recipients require no WorkOS account.

### Non-Goals (v1)
- Persistent cloud drive / folder syncing (this is ephemeral, link-based secure transfer).
- Server-side antivirus scanning or server-side thumbnail/PDF preview generation (incompatible with strict zero-knowledge E2EE; client-side image/PDF preview *after* decryption can be added in v1.1).
- Public anonymous uploads (only authenticated allowlisted domain users may upload).

---

## 2. System Architecture (100% Cloudflare)

```mermaid
flowchart TB
    subgraph Senders["Authenticated Senders (@3fconstruction.net, @monroeresidential.com)"]
        SB["Browser SPA + Web Worker<br/>(Client-side AES-256-GCM STREAM Encrypt)"]
    end

    subgraph Recipients["External or Internal Recipients"]
        RB["Browser SPA + Service Worker / FS Access API<br/>(Client-side Streaming Decrypt)"]
    end

    subgraph Cloudflare["Cloudflare Edge (share.3fconstruction.net)"]
        WAF["Cloudflare WAF / Turnstile / TLS 1.3"]
        Worker["Single Cloudflare Worker<br/>• Static Assets (React + Vite SPA)<br/>• Hono API (/api/*)<br/>• Cron Cleanup Handler"]
        RL["Workers Rate Limiting Binding"]
        D1[("Cloudflare D1 (SQLite)<br/>• Shares & Encrypted Manifests<br/>• Hashed Passwords & Email Allowlists<br/>• OTP Challenges & Download Grants<br/>• Audit Logs")]
        R2[("Cloudflare R2 Bucket<br/>• E2EE Ciphertext Blobs<br/>• Per-Object SSE-C + Native AES-256<br/>• Lifecycle Rules (Safety Net)")]
        Email["Cloudflare Email Service<br/>(send_email Worker Binding)<br/>• Recipient OTPs<br/>• Optional Notifications & Receipts"]
    end

    WorkOS["WorkOS AuthKit<br/>(OAuth2 / OIDC + SSO)"]

    SB -->|"1. AuthKit OIDC"| WorkOS
    SB -->|"2. HTTPS + 16 MiB Encrypted Chunks"| WAF
    RB -->|"3. HTTPS Download + OTP / Password"| WAF
    WAF --> Worker
    Worker --> RL
    Worker <--> D1
    Worker <-->|"Multipart Stream + SSE-C"| R2
    Worker -->|"Native Binding"| Email
    Worker <-->|"Code Exchange / JWKS"| WorkOS
    Email -->|"OTP / Invite Email"| RB
```

### Why This Stack?
| Component | Choice | Rationale |
|---|---|---|
| **Runtime & API** | Cloudflare Workers + Hono (TypeScript) | Sub-50ms edge routing, native bindings to R2/D1/Email/Rate Limits, zero cold starts, streaming `ReadableStream` bodies. |
| **Frontend** | React 19 + Vite + Tailwind CSS + Workers Static Assets | Served from the exact same origin as `/api/*` — eliminates CORS preflights and enables strict `__Host-` HTTP-only cookies. |
| **Object Storage** | Cloudflare R2 | Zero egress fees (critical for 1 GiB downloads), native multipart upload API, native SSE-C support, S3-compatible lifecycle rules. |
| **Database** | Cloudflare D1 | Serverless SQLite with transactional consistency for atomic one-click download counters, OTP verification, and audit logs. |
| **Email** | Cloudflare Email Service (`send_email` binding) | Native Worker binding, automatic SPF/DKIM/DMARC DNS provisioning on Cloudflare DNS, zero external API keys or SMTP servers. |
| **Auth** | WorkOS AuthKit (`@workos-inc/node`) | Enterprise SSO (Microsoft Entra ID / Google Workspace) + Magic Auth out of the box; official Workers edge compatibility. |
| **Abuse Protection** | Workers Rate Limiting Binding + optional Cloudflare Turnstile | Edge-native throttling for password guessing, OTP flooding, and automated link scanners. |

### Cloudflare Account Prerequisites
- **Workers Paid Plan ($5/month):** Required to send emails via Cloudflare Email Service to arbitrary external recipient addresses (Workers Free restricts email sending to account-verified destination addresses) and for comfortable Worker CPU limits during streaming/SSE-C key derivation.
- **DNS on Cloudflare:** `3fconstruction.net` hosted on Cloudflare DNS so `share.3fconstruction.net` custom domain routing and Email Service DNS records (SPF, DKIM, DMARC, bounce MX) provision automatically.
- **R2 Enabled:** First 10 GB/month storage and Class A/B free tier included; $0 egress fees.

---

## 3. Authentication & Authorization (WorkOS)

### 3.1 Sender Authentication (BFF Pattern)
To prevent exposing tokens to `localStorage` (mitigating XSS token theft), the Worker implements a **Backend-for-Frontend (BFF)** OAuth2 Authorization Code + PKCE flow with WorkOS AuthKit:

1. Unauthenticated user clicks **Sign In** → `GET /api/auth/login` generates a `state`, `nonce`, and PKCE `code_verifier`, stores them in a short-lived signed HTTP-only cookie (`__Host-oauth_state`, 10-min TTL), and redirects to WorkOS AuthKit.
2. User authenticates via WorkOS (SSO for Entra ID / Google Workspace, password, or Magic Auth).
3. WorkOS redirects to `GET /api/auth/callback?code=...&state=...`.
4. Worker validates `state`, exchanges `code` via `workos.userManagement.authenticateWithCode(...)`, and performs **strict domain authorization**:
   - Require `user.emailVerified === true`.
   - Extract normalized email domain (`email.trim().toLowerCase().split('@')[1]`).
   - Verify exact membership in `ALLOWED_SENDER_DOMAINS` (default: `3fconstruction.net,monroeresidential.com`).
   - If not allowed: write a `login_denied` audit log, do **not** issue a session, and redirect to `/unauthorized` with a clear message.
5. Worker upserts the user into D1 (`users` table) and creates a server-side session record (or signed encrypted session cookie `__Host-session` containing `{ sessionId, userId, email, domain, exp }`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, 12-hour sliding / 7-day absolute lifetime).
6. Logout (`POST /api/auth/logout`) revokes the session in D1, clears `__Host-session`, and optionally redirects to WorkOS logout URL.

### 3.2 Domain Enforcement (Defense in Depth)
1. **WorkOS Dashboard Layer:** Configure WorkOS Organizations / AuthKit allowed domains for `3fconstruction.net` and `monroeresidential.com`.
2. **Worker Callback Layer:** Hardcoded/env-configured allowlist check on verified email domain during login.
3. **API Middleware Layer:** Every authenticated `/api/manage/*` and `/api/shares` (create) route re-validates session expiry and checks that the user's domain is still in `ALLOWED_SENDER_DOMAINS` (allows instant offboarding if a domain is removed).

### 3.3 Recipients (Zero-Friction External Access)
- Recipients **never** need a WorkOS account.
- Public download routes (`/s/:shareId` and `/api/public/shares/:shareId/*`) authenticate recipients solely via the share's configured access policy (Unprotected, Password, or Email OTP).

---

## 4. Cryptographic Design (E2EE + Encryption at Rest)

### 4.1 Threat Model & Trust Boundaries
| Threat | Mitigation |
|---|---|
| **R2 bucket compromise / leaked R2 credentials** | Data is client-side AES-256-GCM encrypted *and* R2 SSE-C encrypted with a Worker-derived per-object key. Attacker gets unreadable double-encrypted ciphertext. |
| **D1 database dump** | Filenames, MIME types, sizes, and notes are stored only inside the client-side encrypted manifest. Passwords are stored as double-hashed verifiers (`SHA-256(K_auth)`). Allowed emails are HMAC-hashed (unless sender opts into displaying them encrypted to themselves). No decryption keys exist in D1. |
| **Compromised Cloudflare Worker / Server Admin** | In Zero-Knowledge mode, `K_master` exists only in the URL `#fragment`, which is never transmitted over HTTP. Server cannot decrypt any file or filename. |
| **Chunk tampering, reordering, or truncation** | STREAM AEAD construction binds `version || shareId || fileIndex || chunkIndex || isLast` into AES-256-GCM AAD + deterministic monotonic nonces. |
| **Offline password brute-force against stolen server data** | Password is stretched with PBKDF2-SHA256 (600,000 iterations) combined with a 256-bit per-share random salt *and* the 256-bit URL `#fragment` key. |
| **Online password / OTP brute-force** | Cloudflare Workers Rate Limiting binding + D1 per-share attempt counters with exponential backoff and lockout. |
| **URL `#fragment` leakage via Referer / Logs** | `Referrer-Policy: no-referrer`, strict CSP, no third-party scripts/analytics, and browsers never send `#fragment` in HTTP requests. |

### 4.2 Key Hierarchy & Derivation

All client-side crypto uses the browser's native **Web Crypto API** (`crypto.subtle`) — zero unverified third-party JS crypto libraries, hardware AES-NI acceleration, and sub-second 1 GiB throughput.

```mermaid
flowchart TD
    Root["K_url (256-bit random)<br/>Lives ONLY in URL #fragment"]
    Salt["shareSalt (128-bit random)<br/>Stored in D1 (public per-share)"]
    Pwd["User Password (Optional)"]

    Root --> Mode{"Password<br/>Enabled?"}

    Mode -- "No (Unprotected or Email OTP)" --> IKM1["IKM = K_url"]
    Mode -- "Yes (Password Protected)" --> PBKDF["PBKDF2-SHA256 (600,000 iters)<br/>password + salt = K_pwd (256-bit)"]
    PBKDF --> IKM2["IKM = K_url || K_pwd"]
    Root --> IKM2

    IKM1 --> HKDF["HKDF-SHA256(IKM, shareSalt)"]
    IKM2 --> HKDF

    HKDF -->|"info: '3f-share-v1-meta'"| KMeta["K_meta (256-bit AES-GCM)<br/>Encrypts Share Manifest"]
    HKDF -->|"info: '3f-share-v1-file-' + fileIdx"| KFile["K_file_n (256-bit AES-GCM)<br/>Encrypts File n Chunks"]
    HKDF -->|"info: '3f-share-v1-auth'"| KAuth["K_auth (256-bit)<br/>Sent to server ONLY in Password Mode;<br/>Server stores SHA-256(K_auth)"]
```

**Why combine `K_url || K_pwd` in Password Mode?**
- If someone intercepts the link without the password, they cannot derive `K_auth` or `K_file`.
- If someone guesses a weak password without the link `#fragment`, they still cannot derive `K_file` (256 bits of entropy from `K_url` prevents offline cracking of a breached R2 object!).
- The server verifies `SHA-256(K_auth)` using constant-time comparison **before** issuing a download grant or returning the encrypted manifest — preventing unauthenticated ciphertext harvesting and enforcing strict brute-force lockouts!

### 4.3 STREAM AEAD Chunked File Format (v1)

To encrypt/decrypt 1 GiB files in constant memory (~20 MiB RAM) while preventing reordering, truncation, and cross-file splicing, we use the **STREAM AEAD** construction (standardized in `age`, Google Tink, and Firefox Send):

- **Cipher:** `AES-256-GCM` (128-bit authentication tag = 16 bytes)
- **Plaintext Frame Size:** `4 MiB` (`4,194,304` bytes) — small enough for smooth progress updates and low RAM, large enough for maximum Web Crypto AES-NI throughput.
- **Ciphertext Frame Size:** `4 MiB + 16 bytes` (`4,194,320` bytes) for every full frame; final frame is `remainder + 16 bytes` (may be 0 plaintext bytes + 16-byte tag for empty files).
- **Nonce Construction (12 bytes = 96 bits):**
  - Bytes `0..6` (7 bytes): Random per-file `noncePrefix` (stored in the encrypted manifest).
  - Bytes `7..10` (4 bytes): Unsigned big-endian `uint32` `chunkIndex` (`0, 1, 2, ...` — supports up to $2^{32} \times 4\text{ MiB} = 16\text{ PiB}$).
  - Byte `11` (1 byte): `isLast` flag (`0x00` for non-final frames, `0x01` for the final frame).
- **Associated Data (`AAD`):** UTF-8 / binary structured tuple with `:` delimiters:
  `AAD = UTF8("3FSHARE-V1:" + shareId + ":") || uint16_be(fileIndex) || uint32_be(chunkIndex) || uint8(isLast)`
  *(Manifest AAD: `UTF8("3FSHARE-V1-MANIFEST:" + shareId)`.)*
- **Integrity Guarantee:**
  - Dropping the last chunk(s) fails because the stream never sees a frame authenticated with `isLast = 0x01`.
  - Swapping or duplicating chunks fails because `chunkIndex` is bound to both the nonce and AAD.
  - Splicing chunks from another file or share fails because `shareId` and `fileIndex` are bound to AAD and each file derives its own `K_file_n`.

### 4.4 Encrypted Manifest Schema
Before completing upload, the browser encrypts a JSON manifest using `K_meta` (random 12-byte IV, `AAD = "3FSHARE-V1-MANIFEST" || shareId`) and sends `{ manifestIv, manifestCiphertext }` to D1:

```json
{
  "version": 1,
  "title": "Project Oakridge — Structural Rev 3",
  "note": "Updated foundation drawings for permit review.",
  "createdAt": "2026-12-08T15:00:00Z",
  "frameSize": 4194304,
  "files": [
    {
      "index": 0,
      "id": "f_01J...",
      "name": "Oakridge-Structural-Rev3.pdf",
      "mimeType": "application/pdf",
      "plaintextSize": 412876544,
      "ciphertextSize": 412878128,
      "chunkCount": 99,
      "noncePrefixB64": "9aK3pL2mXQ=="
    }
  ]
}
```
Notice that D1 **never** stores plaintext filenames, notes, or MIME types!

### 4.5 Triple-Layer Encryption at Rest
1. **Layer 1 (Client E2EE):** AES-256-GCM ciphertext created in browser before upload.
2. **Layer 2 (R2 SSE-C — Customer-Provided Key):** When the Worker calls `env.FILES_BUCKET.createMultipartUpload(key, { ssecKey })`, `uploadPart(part, body, ssecKey)`, `complete(parts)`, and `get(key, { ssecKey })`, it passes a deterministic 32-byte per-share key:
   ```
   ssecKey = HKDF-SHA256(env.R2_SSEC_MASTER_KEY, salt = shareId, info = "3f-share-r2-ssec-v1")
   ```
   Cloudflare R2 encrypts the stored object with `ssecKey` and never stores `ssecKey`. Even direct access to the R2 bucket without the Worker's `R2_SSEC_MASTER_KEY` secret yields `403 Access Denied`.
   *(Fallback: If a self-hoster leaves `R2_SSEC_MASTER_KEY` unset during quick dev testing, the Worker logs a startup warning and falls back to Layer 1 + Layer 3; production deployments require `R2_SSEC_MASTER_KEY`.)*
3. **Layer 3 (Cloudflare R2 Default):** Cloudflare encrypts all R2 objects at rest on physical storage using AES-256-GCM.

### 4.6 Email-Authenticated Mode & Zero-Knowledge Clarity
When a sender chooses **Email Authentication ("Only X email can open")**, we protect both **confidentiality** (E2EE) and **access authorization** (email identity):

- **Default: Strict Zero-Knowledge Delivery**
  - The browser generates `K_url` and displays the share link `https://share.3fconstruction.net/s/<shareId>#<K_url>` for the sender to copy and share via Outlook, Teams, or SMS.
  - The server **never** sees `K_url`.
  - When the recipient visits the link, Cloudflare Email Service sends them a **6-digit verification code (OTP)** to prove they control the authorized email address.
  - Result: Even a fully compromised server + Cloudflare Email Service cannot decrypt the file (they lack `#<K_url>`), and someone who intercepts the link cannot download the ciphertext (they cannot receive the OTP at `X@domain.com`).
- **Optional Toggle: "Send Notification Email from 3F Share"**
  - **Option A (Zero-Knowledge Notify — Recommended):** App emails `X@domain.com` saying *"[Sender Name] shared secure file(s) with you — click to open"* containing the link **without** `#<K_url>`? Wait: without `#<K_url>`, the recipient still needs the key from the sender. That's awkward unless they share a passphrase.
  - **Option B (Direct Email Delivery — Explicit Opt-In):** If the sender checks *"Email the ready-to-open link directly to the recipient(s)"*, the UI displays a clear security note: *"The unlock link will be emailed via Cloudflare Email Service (never stored in our database or logs). For maximum zero-knowledge security, copy and send the link yourself."* When opted in, the browser posts the invite request to the Worker, which sends the link via `env.SEND_EMAIL.send()` and discards it immediately from memory (never written to D1, R2, or logs). When the recipient opens that link, they **still** verify via a separate OTP (or magic verification step) if desired, OR since they already received it in `X`'s inbox, wait — requiring OTP on open still protects against forwarded links! Keeping OTP verification required even if notified ensures forwarded links cannot be opened by unauthorized third parties.

---

## 5. Access Control Modes & Expiration Engine

### 5.1 Access Control Matrix

| Mode | Who Can Fetch Ciphertext | Decryption Key Material | Anti-Brute-Force / Anti-Enumeration |
|---|---|---|---|
| **Unprotected** | Anyone with `shareId` | URL `#fragment` (`K_url`) | Rate limit by IP; optional Turnstile on download initiation. |
| **Password-Protected** | Anyone who submits valid `K_auth` | `K_url` + Password (`PBKDF2 600k`) | Max 5 failed tries per IP/share per 15 min; permanent share lock after 20 total failed attempts (sender notified optionally). |
| **Email-Authenticated** | Only verified email(s) on allowlist (up to 20 emails per share, or optional `@domain.com` rule) | URL `#fragment` (`K_url`) + optional Password! *(Yes — allow stacking Email Auth + Password if sender wants belt-and-suspenders!)* | Uniform response on OTP request (no email enumeration); 6-digit OTP expires in 10 min; max 3 OTP sends per email per 15 min; max 5 wrong OTP guesses invalidates challenge. |

*(Best practice bonus: Allowing **Email Auth + Optional Password** is almost zero extra complexity since they compose orthogonally — server checks Email OTP grant AND `K_auth`, client derives key from `K_url + Password`!)*

### 5.2 Expiration & Burn-After-Reading Rules

1. **One-Click (Burn After Reading):**
   - `max_downloads = 1`
   - Mandatory safety expiry ceiling (default **7 days**, configurable up to 30 days) so abandoned one-click links don't persist indefinitely.
   - **Multi-file one-click UX:** If a sender uploads multiple files with One-Click enabled, the browser offers two clear choices (defaulting to the cleanest):
     - **Default:** All files are packaged client-side into a single streaming `.zip` (Store/uncompressed mode — zero CPU overhead, instant streaming) before encryption so **1 click downloads 1 complete archive**, then burns immediately.
     - Alternatively, if individual files are kept separate, a single **15-minute download lease** lets the recipient download the files in that one session before the share burns. *(Packaging multi-file one-click shares as a single streaming `.zip` is simpler, cleaner, and matches Bitwarden/Wormhole/WeTransfer UX — recommended default!)*
2. **Time-Limited:**
   - Quick presets: `1 hour`, `24 hours`, `3 days`, `7 days` (default), `14 days`, `30 days`.
   - Optional custom expiration date/time up to `MAX_EXPIRY_DAYS` (default `30`).
   - Optional download cap: `1 (One-Click)`, `5`, `10`, `25`, or `Unlimited until expiry`.
   - Whichever limit is hit first (time OR download count) expires the share.
3. **Manual Revocation ("Kill Switch"):**
   - Authenticated owner clicks **Revoke & Delete** in their Dashboard → Worker immediately sets `status = 'revoked'`, revokes active download grants, and deletes all R2 objects synchronously (with Cron fallback if R2 delete fails transiently).

### 5.3 Anti-Email-Scanner & Download Lease Protocol (Critical Best Practice)

Enterprise email gateways (Microsoft Defender Safe Links, Proofpoint, Mimecast) and chat apps (Teams, Slack, iMessage) automatically fetch shared URLs via `HEAD`/`GET` to scan for malware or render previews.

**How we prevent false burns:**
1. `GET /s/:shareId` serves only the static React SPA HTML with neutral `<meta>` tags and `X-Robots-Tag: noindex, nofollow`. It **never** touches the download counter.
2. `GET /api/public/shares/:shareId/info` is read-only and returns only non-sensitive metadata: `{ status, accessMode, requiresPassword, requiresEmailOtp, expiresAt, downloadsRemaining (boolean or count), fileCount, totalCiphertextBytes, shareSalt }`. It **never** consumes a download.
3. A download is **only** counted when the human clicks **"Decrypt & Download"**, triggering `POST /api/public/shares/:shareId/grant` (protected by Turnstile if enabled + access checks):
   - Atomically checks & increments in D1:
     ```sql
     UPDATE shares
     SET downloads_used = downloads_used + 1,
         last_downloaded_at = unixepoch()
     WHERE id = ?
       AND status = 'active'
       AND expires_at > unixepoch()
       AND (max_downloads IS NULL OR downloads_used < max_downloads)
     RETURNING id, downloads_used, max_downloads;
     ```
   - Mints a short-lived **Download Grant** (`grantId`, TTL **15 minutes**, bound to a signed HTTP-only cookie `__Host-dl_grant` + optional recipient email) in `download_grants`.
   - The browser uses this grant to stream-fetch the ciphertext chunks (allowing HTTP Range retries if Wi-Fi drops mid-1 GiB download!).
   - Upon full client-side decryption & save completion, the browser sends `POST /api/public/shares/:shareId/complete` with the grant.
   - If `downloads_used >= max_downloads`, the Worker immediately transitions `status = 'exhausted'`, revokes the grant, and deletes the R2 objects!
   - If the client closes the tab without calling `/complete`, the Cron job deletes the R2 objects as soon as the 15-minute grant expires.

### 5.4 Automated Cleanup (Two-Layer Garbage Collection)
1. **Cloudflare Workers Cron Trigger (`*/15 * * * *` — every 15 minutes):**
   - Queries D1 for shares that are:
     - `status = 'active'` AND `expires_at <= unixepoch()` → mark `expired`, delete R2 objects.
     - `status = 'exhausted'` OR `status = 'revoked'` AND `r2_deleted_at IS NULL` AND no active unexpired `download_grants` → delete R2 objects, set `r2_deleted_at`.
     - `status = 'uploading'` AND `created_at <= unixepoch() - 86400` (abandoned uploads > 24h) → abort R2 multipart upload (`abort()`), mark `abandoned`.
   - Purges expired `otp_challenges` and `download_grants` older than 24 hours.
   - Purges `audit_logs` older than retention window (default 90 days).
2. **R2 Bucket Lifecycle Rules (Infrastructure Safety Net):**
   - Rule 1: Abort incomplete multipart uploads after **1 day**.
   - Rule 2: Hard-delete any object older than **35 days** (5 days beyond `MAX_EXPIRY_DAYS = 30`).

---

## 6. Large File (Up to 1 GiB) Upload & Download Pipeline

### 6.1 Upload Pipeline (Zero Worker Buffering, Under 100 MiB Request Cap)

Cloudflare Free/Pro zones enforce a **100 MiB** max HTTP request body, and Workers enforce a **128 MiB** RAM limit. Meanwhile, R2 multipart uploads require parts to be **≥ 5 MiB** (except the final part).

**Optimal Part Sizing:**
- **Crypto Frame:** `4 MiB` plaintext (`4,194,304` bytes) → `4 MiB + 16 B` ciphertext.
- **R2 Multipart Part:** `4` consecutive crypto frames = **`16 MiB + 64 B`** (`16,777,280` bytes) per HTTP `PUT`.
- For a **1 GiB** file: `64` parts total (well below R2's 10,000 part max, well above R2's 5 MiB min, and 6× below Cloudflare's 100 MiB zone limit!).

**Step-by-Step Flow:**
1. **Init (`POST /api/shares`):** Authenticated sender sends share settings (access mode, expiration, password verifier if any, allowed recipient email(s), file count, total estimated bytes, `shareSalt`). Worker validates quotas (`totalBytes <= 1 GiB`), creates `shares` row (`status = 'uploading'`), initiates R2 multipart upload(s) (`env.FILES_BUCKET.createMultipartUpload(objectKey, { ssecKey })`), and returns `{ shareId, files: [{ fileId, uploadId }] }`.
2. **Encrypt & Upload Parts (`PUT /api/shares/:shareId/files/:fileId/parts/:partNumber`):**
   - A dedicated **Browser Web Worker** slices `16 MiB` from the `File` object (using `file.slice()`), splits it into 4 × `4 MiB` plaintext frames, encrypts each with AES-256-GCM using `K_file_n`, and concatenates them into a `16 MiB + 64 B` `Uint8Array`.
   - Browser uploads up to **3 parts concurrently** using raw binary body (`Content-Type: application/octet-stream`, `X-Upload-Id: ...`) with automatic exponential backoff retry (up to 3 attempts per part).
   - Cloudflare Worker pipes `request.body` (`ReadableStream`) directly into `multipartUpload.uploadPart(partNumber, request.body, ssecKey)` — **zero in-memory buffering**, keeping Worker memory near ~5 MiB.
   - Worker returns `{ partNumber, etag }`.
3. **Finalize (`POST /api/shares/:shareId/finalize`):**
   - Browser encrypts the share manifest with `K_meta` and submits `{ manifestIv, manifestCiphertext, files: [{ fileId, uploadId, parts: [{ partNumber, etag }], ciphertextSize, chunkCount }] }`.
   - Worker calls `multipartUpload.complete(parts)` on R2, updates D1 (`status = 'active'`, stores encrypted manifest), logs `share_created`, and optionally sends invite emails if requested.
4. **Cancel / Abort (`DELETE /api/shares/:shareId` while uploading):**
   - Immediately aborts in-flight browser `AbortController` requests and calls `multipartUpload.abort()` on R2 so no orphaned storage remains.

### 6.2 Download Pipeline (Zero Browser OOM for 1 GiB)

Loading a 1 GiB decrypted `ArrayBuffer` or `Blob` into browser RAM crashes mobile browsers and Safari tabs. We implement a **progressive three-tier streaming downloader**:

1. **Tier 1 — File System Access API (Chrome / Edge / Brave Desktop):**
   - Prompts native OS Save dialog (`window.showSaveFilePicker({ suggestedName: decryptedFilename })`).
   - Streams `fetch('/api/public/shares/:id/files/:fileId/stream')` → custom `TransformStream` that buffers exactly 1 crypto frame (`4 MiB + 16 B`), verifies & decrypts with `crypto.subtle.decrypt`, and writes plaintext directly to disk via `FileSystemWritableFileStream`.
   - Peak browser RAM: **< 25 MiB** even for a 1 GiB file!
2. **Tier 2 — Service Worker Streaming Download (Firefox / Safari / Mobile):**
   - Registers a lightweight same-origin Service Worker (`/sw-download.js`).
   - Main thread creates a `MessageChannel` / `ReadableStream` fed by the chunked AES-GCM `TransformStream` decryptor, registers a temporary one-time download token with the SW, and navigates a hidden `<iframe>` / anchor to `/sw-download/<token>`.
   - The Service Worker responds with the decrypted `ReadableStream` and `Content-Disposition: attachment; filename="..."` — the browser's native download manager streams it straight to the user's Downloads folder!
3. **Tier 3 — In-Memory Blob Fallback (Small Files < 100 MiB or Private Browsing without SW):**
   - For files under 100 MiB (or if Service Workers are blocked), decrypts frames sequentially into a `Blob` and triggers `<a download>`. For files > 250 MiB in a browser lacking both FS Access API and Service Workers, displays a clear recommendation to open in a normal (non-private) tab.

**Worker Download Streaming (`GET /api/public/shares/:id/files/:fileId/stream`):**
- Validates `__Host-dl_grant` cookie against D1 (`download_grants`).
- Supports HTTP `Range` headers (aligned to crypto frame boundaries if resuming after a dropped connection!).
- Calls `env.FILES_BUCKET.get(objectKey, { ssecKey, range })` and returns `new Response(object.body, { headers })` — zero Worker RAM buffering, full Cloudflare edge bandwidth!

---

## 7. Cloudflare Email Service Integration

### 7.1 Configuration & Onboarding
1. Domain `3fconstruction.net` (or subdomain `share.3fconstruction.net`) is onboarded in **Cloudflare Dashboard → Compute → Email Service → Email Sending**.
2. Cloudflare automatically provisions SPF, DKIM, DMARC, and bounce MX records in Cloudflare DNS.
3. Declared natively in `wrangler.jsonc`:
   ```jsonc
   "send_email": [
     {
       "name": "SEND_EMAIL"
     }
   ]
   ```
4. Sender address configured via env var `EMAIL_FROM_ADDRESS` (e.g., `noreply@share.3fconstruction.net`) and `EMAIL_FROM_NAME` (e.g., `3F Construction Secure Share`).

### 7.2 Transactional Email Types

| Email Type | Trigger | Contents | Security Notes |
|---|---|---|---|
| **Recipient OTP Code** | Recipient requests access to an Email-Authenticated share | 6-digit numeric code, 10-minute expiry notice, share ID (no filename!), sender organization name | Never contains the decryption key or filenames; strict rate limiting (3/15 min per recipient/share). |
| **Share Notification (Optional)** | Sender explicitly enables "Notify recipient(s) by email" | Sender name/email, expiry time, link (with explicit zero-knowledge vs direct-link consent), security instructions | Never logged; plain text + clean responsive HTML. |
| **Download Receipt (Optional)** | Sender enables "Notify me when downloaded" | Timestamp, share ID (or sender's encrypted/local label), download count remaining, recipient email (if email-gated) | Sent only to the authenticated WorkOS sender email. |
| **Lockout Alert (Optional)** | Password share hits max failed attempts (20) | Alert that share was auto-locked due to repeated failed password attempts | Allows sender to investigate or revoke. |

---

## 8. Data Model (Cloudflare D1 & R2)

### 8.1 Cloudflare D1 SQL Schema (`migrations/0001_init.sql`)

```sql
-- Authenticated internal senders (synced from WorkOS on login)
CREATE TABLE users (
  id TEXT PRIMARY KEY,                 -- WorkOS user_id
  email TEXT NOT NULL UNIQUE,
  domain TEXT NOT NULL,                -- '3fconstruction.net' | 'monroeresidential.com'
  first_name TEXT,
  last_name TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  last_login_at INTEGER NOT NULL DEFAULT (unixepoch())
);

-- Server-side sessions for instant logout/revocation
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,                 -- 256-bit random token hash
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  user_agent TEXT
);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

-- Core share records (ZERO plaintext filenames or notes!)
CREATE TABLE shares (
  id TEXT PRIMARY KEY,                 -- 16-char URL-safe random ID (96 bits entropy)
  owner_id TEXT NOT NULL REFERENCES users(id),
  owner_email TEXT NOT NULL,

  -- Lifecycle
  status TEXT NOT NULL DEFAULT 'uploading', -- 'uploading' | 'active' | 'exhausted' | 'expired' | 'revoked' | 'locked' | 'abandoned'
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  finalized_at INTEGER,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  r2_deleted_at INTEGER,

  -- Download limits
  max_downloads INTEGER,               -- 1 for One-Click, NULL for unlimited until expires_at
  downloads_used INTEGER NOT NULL DEFAULT 0,
  last_downloaded_at INTEGER,

  -- Access control
  access_mode TEXT NOT NULL,           -- 'unprotected' | 'password' | 'email_otp' | 'email_otp_and_password'
  password_verifier_hash TEXT,         -- hex(SHA-256(K_auth)) when password enabled
  failed_auth_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER,

  -- Crypto metadata (public parameters only; never keys!)
  crypto_version INTEGER NOT NULL DEFAULT 1,
  share_salt_b64 TEXT NOT NULL,        -- 128-bit random salt
  manifest_iv_b64 TEXT,                -- 96-bit AES-GCM IV for encrypted manifest
  manifest_ciphertext_b64 TEXT,        -- Encrypted JSON manifest (filenames, sizes, note)
  sender_label TEXT,                   -- Optional non-sensitive short label visible only in owner dashboard (or omit for max privacy)

  -- Aggregate stats
  file_count INTEGER NOT NULL DEFAULT 0,
  total_ciphertext_bytes INTEGER NOT NULL DEFAULT 0,
  notify_on_download INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_shares_owner ON shares(owner_id, created_at DESC);
CREATE INDEX idx_shares_cleanup ON shares(status, expires_at, r2_deleted_at);

-- Individual encrypted R2 objects belonging to a share
CREATE TABLE share_files (
  id TEXT PRIMARY KEY,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  file_index INTEGER NOT NULL,
  r2_object_key TEXT NOT NULL UNIQUE,  -- e.g. 'v1/<shareId>/<fileId>.enc'
  r2_upload_id TEXT,                   -- Active multipart upload ID while uploading
  ciphertext_size INTEGER NOT NULL DEFAULT 0,
  chunk_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'uploading', -- 'uploading' | 'ready' | 'deleted'
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX idx_share_files_share ON share_files(share_id, file_index);

-- Email allowlist for email-authenticated shares
CREATE TABLE share_recipients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  match_type TEXT NOT NULL DEFAULT 'exact', -- 'exact' | 'domain'
  email_hmac TEXT NOT NULL,                 -- HMAC-SHA256(EMAIL_HMAC_SECRET, shareId || ':' || normalizedEmailOrDomain)
  masked_hint TEXT,                         -- Optional e.g. 'j***@partner.com' shown ONLY to share owner in dashboard
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE(share_id, email_hmac)
);
CREATE INDEX idx_share_recipients_lookup ON share_recipients(share_id, email_hmac);

-- Short-lived Email OTP challenges
CREATE TABLE otp_challenges (
  id TEXT PRIMARY KEY,
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  email_hmac TEXT NOT NULL,
  code_hmac TEXT NOT NULL,             -- hex(HMAC-SHA256(EMAIL_HMAC_SECRET, id || ':' || code_salt || ':' || otp))
  code_salt TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  expires_at INTEGER NOT NULL,         -- 10 minutes
  consumed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX idx_otp_share_email ON otp_challenges(share_id, email_hmac, created_at DESC);

-- Short-lived download grants (supports 15-min streaming & retries for one-click 1 GiB files)
CREATE TABLE download_grants (
  id TEXT PRIMARY KEY,                 -- Token hash stored in __Host-dl_grant cookie
  share_id TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  recipient_email_hmac TEXT,
  expires_at INTEGER NOT NULL,         -- 15 minutes
  completed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX idx_grants_share_exp ON download_grants(share_id, expires_at);

-- Privacy-preserving security & activity audit logs
CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  share_id TEXT,
  actor_type TEXT NOT NULL,            -- 'sender' | 'recipient' | 'system'
  actor_id TEXT,                       -- WorkOS user_id or masked email/hmac prefix
  event TEXT NOT NULL,                 -- 'share_created' | 'otp_sent' | 'otp_failed' | 'pwd_failed' | 'download_started' | 'download_completed' | 'share_revoked' | 'share_purged' | 'login_denied'
  ip_hash TEXT,                        -- Truncated HMAC-SHA256(IP) for abuse correlation without storing raw PII
  meta_json TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX idx_audit_share ON audit_logs(share_id, created_at DESC);
CREATE INDEX idx_audit_created ON audit_logs(created_at);
```

### 8.2 R2 Object Key Layout
```
v1/<shareId>/<fileId>.enc
```
- No user IDs, no filenames, no timestamps in object keys.
- All objects uploaded with `Content-Type: application/octet-stream` and per-share `ssecKey`.

---

## 9. API Specification (Hono on Cloudflare Workers)

All API routes live under `/api/*` on `https://share.3fconstruction.net`. All responses set `Cache-Control: no-store`.

### 9.1 Authentication (`/api/auth/*`)
| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/auth/login` | Public | Initiates WorkOS AuthKit PKCE OAuth flow. |
| `GET` | `/api/auth/callback` | Public | Exchanges WorkOS code, enforces domain allowlist, sets `__Host-session`. |
| `POST` | `/api/auth/logout` | Sender | Deletes D1 session, clears `__Host-session`. |
| `GET` | `/api/auth/me` | Sender | Returns current authenticated user profile + quota/config limits (`maxShareBytes`, `maxExpiryDays`). |

### 9.2 Share Creation & Management (`/api/shares/*` — Authenticated Senders Only)
| Method | Path | Description |
|---|---|---|
| `POST` | `/api/shares` | Creates a new share (`status='uploading'`), validates size ≤ 1 GiB & recipient list, initializes R2 multipart uploads, returns `{ shareId, shareSalt, files: [{ fileId, uploadId }] }`. |
| `PUT` | `/api/shares/:id/files/:fileId/parts/:partNumber` | Streams raw binary encrypted chunk (`≤ 20 MiB`) directly to R2 `uploadPart()` with SSE-C. Returns `{ partNumber, etag }`. |
| `POST` | `/api/shares/:id/finalize` | Completes R2 multipart uploads, saves encrypted manifest, flips status to `active`, optionally sends notification emails via Cloudflare Email Service. |
| `GET` | `/api/shares` | Lists authenticated sender's shares (paginated, filterable by active/expired/revoked) with download counts and expiry status. |
| `GET` | `/api/shares/:id` | Returns owner details + recent audit activity for a specific share. |
| `PATCH` | `/api/shares/:id` | Allows owner to extend expiration (within max cap) or toggle `notify_on_download`. |
| `DELETE` | `/api/shares/:id` | Immediately revokes active share (or aborts in-progress upload) and deletes R2 objects. |

### 9.3 Public Recipient Endpoints (`/api/public/shares/:id/*`)
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/public/shares/:id/info` | Read-only status check (does **not** burn one-click shares!). Returns access requirements, expiry, `shareSalt`, and total size. Returns uniform `404` for nonexistent, expired, or exhausted shares (or explicit `410 Gone` for expired/burned — configurable, recommend `410` with clean "This link has expired or been used" UX). |
| `POST` | `/api/public/shares/:id/otp/request` | Accepts `{ email, turnstileToken? }`. Rate-limited. If email matches allowlist HMAC, generates 6-digit OTP and sends via `env.SEND_EMAIL`. Always returns `200 { sent: true }` to prevent enumeration. |
| `POST` | `/api/public/shares/:id/otp/verify` | Accepts `{ email, code }`. Verifies OTP hash in constant time, marks challenge consumed, sets short-lived `__Host-email_verified` cookie scoped to `shareId`. |
| `POST` | `/api/public/shares/:id/grant` | Accepts `{ authKeyB64? (password mode), turnstileToken? }`. Verifies email cookie (if email-gated) and `SHA-256(K_auth)` (if password-gated). Atomically increments `downloads_used` and mints 15-min `__Host-dl_grant` cookie. Returns `{ manifestIv, manifestCiphertext, files: [{ id, index, ciphertextSize, chunkCount }] }`. |
| `GET` | `/api/public/shares/:id/files/:fileId/stream` | Requires valid `__Host-dl_grant`. Streams encrypted bytes from R2 (with SSE-C) directly to client; supports `Range` header for resilient downloads. |
| `POST` | `/api/public/shares/:id/complete` | Requires valid `__Host-dl_grant`. Marks download completed; if `downloads_used >= max_downloads`, immediately deletes R2 objects and marks share `exhausted`; triggers optional sender download receipt email. |

### 9.4 Operations
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Verifies Worker runtime, D1 connectivity, and R2 binding availability. |

---

## 10. Frontend UX & User Journeys

### 10.1 Visual Design & Branding
- Clean, modern, high-trust industrial/enterprise aesthetic tailored for **3F Construction** (crisp slate/charcoal surfaces, high-contrast typography, subtle construction-grade amber/emerald security indicators, dark & light mode support, zero clutter).
- Zero external trackers, analytics scripts, or CDN fonts (self-hosted fonts via Workers Static Assets to preserve strict CSP and zero-leak privacy).

### 10.2 Key Screens
1. **Sign-In Landing (`/` when logged out):**
   - Brand header (`share.3fconstruction.net`), clear explanation ("End-to-End Encrypted File Transfer for 3F Construction & Monroe Residential"), single **Sign in with WorkOS** button.
   - Note for external recipients: *"Received a file link? Open the link directly — no account required."*
2. **Upload & Share Studio (`/` when logged in):**
   - Drag-and-drop zone supporting single or multiple files up to **1 GiB** total with instant client-side size validation.
   - Optional encrypted **Title / Note to Recipient**.
   - **Security Mode Selector:**
     - `Anyone with the link` (Unprotected — still E2EE in transit & at rest)
     - `Password Protected` (password field + one-click strong passphrase generator + strength meter)
     - `Email Verified` (chip input for 1–20 recipient email addresses + optional toggle to also require a password + optional toggle to email the recipient via Cloudflare Email Service with clear Zero-Knowledge explanation)
   - **Expiration Controls:**
     - Toggle: **One-Click (Burn After Reading)** vs **Time-Limited**
     - Expiry dropdown (`1 hour`, `24 hours`, `3 days`, `7 days`, `14 days`, `30 days`)
     - Max downloads selector (for time-limited mode)
     - Optional checkbox: **Email me when downloaded**
   - **Upload Progress Panel:** Real-time progress bar (encrypting + uploading bytes, MB/s speed, ETA, part progress) + **Cancel Upload** button.
3. **Share Ready Confirmation Modal:**
   - Displays the generated E2EE link (`https://share.3fconstruction.net/s/<id>#<key>`).
   - **Copy Link** button + **Copy Link & Password** button (when password enabled) + client-generated **QR Code**.
   - Prominent zero-knowledge banner: *"For your security, the decryption key is only in this link and is never stored on our servers. Copy it now before closing."*
4. **My Shares Dashboard (`/dashboard`):**
   - Table/cards of active, expired, exhausted, and revoked shares.
   - Shows creation date, expiry countdown, access mode badge, download count (`0 / 1`, `3 / ∞`), file count, total size, and **Activity Log** drawer.
   - Quick actions: **Revoke & Delete Now**, **Extend Expiry** (for active shares).
5. **Recipient Download Page (`/s/:shareId`):**
   - Parses `#<key>` from `window.location.hash` immediately and validates key length (if `#<key>` is missing, displays a helpful "Incomplete link — decryption key missing" error without hitting the server for files).
   - **Email OTP Gate (if required):** Clean email input → "Send Verification Code" → 6-digit OTP input with resend cooldown timer.
   - **Password Gate (if required):** Password input with show/hide toggle and clear remaining-attempts warning on error.
   - **Download Card:** Shows encrypted file metadata (decrypted *after* auth grant for protected shares, or after clicking "Decrypt & Download" for unprotected shares), note from sender, file size, one-click warning ("This file will be permanently deleted after you download it"), and primary **Decrypt & Download** button.
   - **Streaming Decrypt Progress:** Shows live decryption & save progress (`MB / total MB`, speed) with integrity verification checkmark on completion.

---

## 11. Security Hardening & Best Practices Checklist

Drawing from Firefox Send, Bitwarden Send, Wormhole, Tresorit Send, and OWASP ASVS Level 2:

- **HTTP Security Headers (applied globally via Hono middleware):**
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`
  - `Referrer-Policy: no-referrer` (prevents leaking share URLs to external sites)
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://challenges.cloudflare.com; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`
  - `X-Robots-Tag: noindex, nofollow, noarchive`
- **Safe File Downloads:** Decrypted files are ALWAYS saved as attachments (`Content-Disposition: attachment` or `showSaveFilePicker`), never rendered inline on `share.3fconstruction.net`, eliminating stored-XSS attacks via malicious HTML/SVG uploads.
- **Constant-Time Verification:** All password verifier comparisons (`SHA-256(K_auth)`) and OTP hash comparisons use `crypto.subtle.timingSafeEqual`.
- **Rate Limiting (Cloudflare Native Bindings):**
  - `RL_AUTH`: 10 req / 60s per IP on `/api/auth/*`
  - `RL_OTP`: 5 req / 60s per IP on `/api/public/shares/*/otp/*`
  - `RL_GRANT`: 10 req / 60s per IP on `/api/public/shares/*/grant`
- **Optional Cloudflare Turnstile:** Configurable via `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` (gracefully bypassed if unset in dev/quick deploy, recommended ON in production) on OTP requests and download grants.
- **Storage & Quota Guardrails:**
  - Hard per-share cap: `1 GiB` (`1,073,741,824` bytes plaintext, ~`1,073,745,920` bytes ciphertext).
  - Configurable per-user active storage cap (default `10 GiB` across active shares) and max active shares (default `50`) to prevent runaway R2 costs or accidental abuse.
  - Strictly validate part numbers, part sizes (`≤ 20 MiB`), and total uploaded bytes server-side during multipart upload so a malicious client cannot bypass the 1 GiB cap!
- **Zero Sensitive Logging:** Worker logs never print URLs with hashes, passwords, OTP codes, plaintext emails, or SSE-C keys.

---

## 12. Easy Cloudflare Launch & Repository Layout

### 12.1 Repository Structure (`share`)
```text
share/
├── README.md                    # Includes "Deploy to Cloudflare" button + setup guide
├── SPEC.md                      # This specification
├── package.json                 # Unified scripts: dev, build, test, deploy, db:migrate
├── wrangler.jsonc               # Cloudflare Workers + Assets + R2 + D1 + Email + Crons + RateLimits
├── .dev.vars.example            # Template prompting required secrets in Cloudflare Deploy wizard
├── migrations/
│   └── 0001_init.sql            # D1 database schema
├── public/
│   ├── robots.txt               # Disallow: /
│   └── sw-download.js           # Service Worker for zero-OOM streaming downloads
├── src/
│   ├── shared/
│   │   ├── constants.ts         # Frame size (4 MiB), part size (16 MiB), max share size (1 GiB)
│   │   ├── types.ts             # Shared API request/response schemas (Zod)
│   │   └── crypto-format.ts     # Shared STREAM AEAD AAD & nonce framing helpers
│   ├── client/                  # React + Vite SPA
│   │   ├── main.tsx
│   │   ├── App.tsx
│   │   ├── crypto/
│   │   │   ├── engine.ts        # Web Crypto HKDF, PBKDF2, STREAM AES-256-GCM
│   │   │   ├── worker.ts        # Dedicated Web Worker for non-blocking encryption/decryption
│   │   │   ├── zip-stream.ts    # Lightweight streaming Store-ZIP packer for multi-file 1-click
│   │   │   └── downloader.ts    # 3-tier streaming downloader (FS Access -> SW -> Blob)
│   │   ├── pages/
│   │   │   ├── LoginPage.tsx
│   │   │   ├── UploadPage.tsx
│   │   │   ├── DashboardPage.tsx
│   │   │   └── DownloadPage.tsx
│   │   └── components/
│   └── worker/                  # Cloudflare Worker (Hono API + Cron)
│       ├── index.ts             # Hono app + scheduled() cron export
│       ├── env.ts               # Typed Cloudflare Env bindings
│       ├── middleware/
│       │   ├── security.ts      # CSP, HSTS, Referrer-Policy, rate limits
│       │   └── auth.ts          # WorkOS BFF session + domain allowlist check
│       ├── routes/
│       │   ├── auth.ts
│       │   ├── shares.ts
│       │   ├── public.ts
│       │   └── health.ts
│       ├── services/
│       │   ├── crypto.ts        # HKDF SSE-C key derivation, HMAC email hashing, timingSafeEqual
│       │   ├── email.ts         # Cloudflare Email Service templates & sender
│       │   ├── turnstile.ts     # Optional Turnstile verifier
│       │   └── cleanup.ts       # Cron garbage collection for expired/revoked shares
│       └── db/
│           └── queries.ts       # Parameterized D1 SQL queries
└── test/
    ├── crypto.test.ts           # STREAM AEAD, tamper detection, PBKDF2, key hierarchy
    ├── worker.test.ts           # Vitest Cloudflare Workers pool integration tests
    └── e2e/                     # Playwright E2E tests
```

### 12.2 One-Click "Deploy to Cloudflare" Support
`README.md` will feature the official Cloudflare one-click launch button:
```markdown
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/<ORG>/share)
```

**How we make the one-click deploy seamless:**
1. `wrangler.jsonc` declares all bindings (`d1_databases`, `r2_buckets`, `send_email`, `assets`, `ratelimits`, `triggers.crons`, and sensible `vars` defaults like `ALLOWED_SENDER_DOMAINS`, `MAX_SHARE_BYTES`, `MAX_EXPIRY_DAYS`). Cloudflare's provisioner automatically creates fresh D1 and R2 resources on the deployer's account.
2. `.dev.vars.example` lists ONLY the required production secrets so the Cloudflare Deploy wizard prompts for them cleanly:
   - `WORKOS_API_KEY`
   - `WORKOS_CLIENT_ID`
   - `SESSION_SECRET` (32+ byte random hex)
   - `EMAIL_HMAC_SECRET` (32+ byte random hex)
   - `R2_SSEC_MASTER_KEY` (32-byte random hex for per-object R2 SSE-C)
   - *(Optional commented out: `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY`)*
3. Build/deploy command in `package.json`:
   ```json
   "deploy": "vite build && wrangler d1 migrations apply share-db --remote && wrangler deploy"
   ```
4. Post-deploy 3-step checklist in `README.md`:
   - Attach custom domain `share.3fconstruction.net` in Workers Settings → Domains & Routes.
   - Onboard `3fconstruction.net` (or `share.3fconstruction.net`) under **Cloudflare Dashboard → Compute → Email Service → Email Sending**.
   - Add `https://share.3fconstruction.net/api/auth/callback` to WorkOS AuthKit Redirect URIs.
   - *(Optional)* Enable R2 Bucket Lifecycle Rule (1-day abort incomplete multipart, 35-day hard expiry).

### 12.3 Estimated Monthly Cost on Cloudflare
Assuming 50–100 internal/external shares/month averaging 100 MB–1 GiB (7-day average retention):
- **Workers Paid Plan:** $5.00/mo (includes 10M requests/mo)
- **Cloudflare R2 Storage:** ~$0.00–$0.50/mo (first 10 GB free, $0.015/GB-mo after, **$0.00 egress!**)
- **Cloudflare D1:** $0.00/mo (covered easily by included 5 GB / 25B reads / 50M writes)
- **Cloudflare Email Service:** Included / negligible for transactional OTPs & notifications
- **Total Estimated Cost:** **~$5–$6 / month**

---

## 13. Testing & Phased Build Plan

### Verification Strategy
1. **Crypto Unit Tests (Vitest):**
   - Round-trip encryption/decryption of 0-byte, 1-byte, exact 4 MiB boundary, multi-frame, and simulated multi-part payloads.
   - Negative security tests: bit-flip tampering, chunk reordering, final-chunk truncation, wrong password, wrong `shareId` AAD, wrong `fileIndex` AAD — all MUST reject cleanly.
2. **Worker Integration Tests (`@cloudflare/vitest-pool-workers`):**
   - WorkOS callback domain allowlist enforcement (`3fconstruction.net` ✅, `monroeresidential.com` ✅, `gmail.com` ❌, unverified email ❌).
   - Multipart upload with SSE-C verification + size cap enforcement (> 1 GiB rejected).
   - One-click share: `GET /info` 10× does NOT burn share; 1st `POST /grant` succeeds; 2nd `POST /grant` returns `410 Gone`; `/complete` deletes R2 object.
   - Password brute-force lockout after threshold.
   - Email OTP anti-enumeration (identical responses for valid vs invalid emails), expiry, max attempts, and grant issuance.
   - Cron cleanup purges expired shares and aborts stale uploads.
3. **Browser E2E Tests (Playwright):**
   - End-to-end upload, link copy, password/OTP unlock, and streaming download verification (comparing SHA-256 of uploaded vs downloaded file).

### Phased Build Roadmap (For Implementation)
- **Phase 1 — Project Scaffold & Infrastructure:** Vite + React + Tailwind + Hono + `wrangler.jsonc`, D1 migrations, security headers middleware, `.dev.vars.example`, health endpoint.
- **Phase 2 — WorkOS AuthKit & Domain Allowlist:** BFF OAuth2 PKCE flow, D1 sessions, strict `3fconstruction.net` + `monroeresidential.com` enforcement, login/unauthorized UI.
- **Phase 3 — E2EE Crypto Engine & Streaming Pipeline:** Web Crypto HKDF/PBKDF2/STREAM AES-256-GCM, Web Worker encryptor, streaming Store-ZIP for multi-file one-click, 16 MiB R2 multipart upload with SSE-C, 3-tier streaming downloader + Service Worker.
- **Phase 4 — Access Controls, Cloudflare Email Service & Expiration:** Password verifier + lockouts, Email OTP flow + `SEND_EMAIL` templates, One-Click download lease + immediate purge, Cron cleanup worker.
- **Phase 5 — Sender Dashboard, Polish & One-Click Deploy:** Dashboard UI, audit log viewer, QR codes, comprehensive test suite, README with Deploy to Cloudflare button and setup guide.

---

## 14. Open Decisions to Confirm Before Building

Please confirm or adjust these defaults before we start coding:

1. **GitHub Organization / Username:** What is the exact GitHub URL (`https://github.com/<org-or-user>/share`) so we can wire up the **Deploy to Cloudflare** button in `README.md`?
2. **Email Sending Domain:** Should transactional emails come from `noreply@share.3fconstruction.net` (clean subdomain isolation) or `share@3fconstruction.net`?
3. **Optional "Email Link Directly" Toggle:** Are you happy with **Zero-Knowledge Copy Link** as the default, plus an opt-in *"Email link to recipient"* toggle (with a clear note that the link briefly passes through Cloudflare Email Service without being stored), OR do you prefer strictly never sending decryption keys by email?
4. **Cloudflare Turnstile:** Should we include Turnstile support (enabled automatically when `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` are configured, skipped when omitted) on the public download & OTP screens?
5. **Sender Dashboard Privacy:** Should the sender dashboard allow an optional short unencrypted **label** (e.g., `"Permit drawings for Bob"`) so senders can tell shares apart in their dashboard, or keep *everything* zero-knowledge (showing only share ID, date, size, expiry, and access mode)?
