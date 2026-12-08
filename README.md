# 3F Secure Share (`share.3fconstruction.net`)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/3f-construction/share)

Zero-knowledge, end-to-end encrypted (E2EE) large file sharing hosted **100% on Cloudflare** for **3F Construction** (`3fconstruction.net`) and **Monroe Residential** (`monroeresidential.com`), styled to match `3fconstruction.net`.

---

## Features

- **100% Cloudflare-Native:** Single Cloudflare Worker serving React + Vite SPA (**Workers Static Assets**) and **Hono** REST API, backed by **Cloudflare R2** (zero egress fees), **Cloudflare D1** (SQLite), **Cloudflare Email Service** (`send_email` binding), **Workers Rate Limiting**, and **Cron Triggers**.
- **Zero-Knowledge E2EE Default:** Files and sensitive metadata (filenames, MIME types, titles, notes) are encrypted client-side in a dedicated Web Worker using **Web Crypto AES-256-GCM (STREAM AEAD, 4 MiB authenticated frames)** before upload. The 256-bit root key lives exclusively in the URL `#fragment` (never stored in D1, R2, or logs). *(If a sender explicitly opts into the convenience "Email share link via Cloudflare Email Service" checkbox, the link briefly passes through the Worker in memory only to send the email and is never persisted or logged.)*
- **Triple-Layer Encryption at Rest:** Client-side E2EE ciphertext + per-share **R2 SSE-C** (`HKDF-SHA256(R2_SSEC_MASTER_KEY, shareId)`) + R2's native AES-256 disk encryption.
- **Large Files up to 1 GiB:** 16 MiB multipart uploads streamed via `FixedLengthStream` straight into R2 (zero Worker RAM buffering), paired with a 3-tier streaming decryptor (**File System Access API** → pull-driven **Service Worker** → Blob fallback) so 1 GiB downloads never OOM recipient browsers.
- **Flexible Access Controls:**
  - **Email-Authenticated:** Restrict access to specific recipient email addresses or `@domain.com` rules via single-use 6-digit OTPs sent with **Cloudflare Email Service** (with strict anti-enumeration).
  - **Password-Protected:** `PBKDF2-SHA256` (600,000 iterations) splitting into a server-verifiable auth verifier (enforcing atomic lockouts) and a client-only decryption key. Can also be stacked with Email Verification!
  - **Unprotected Link:** Anyone with the full E2EE link can download until expiry.
- **One-Click Burn & Time-Limited Expiration:**
  - **One-Click (Burn After Reading):** Safe-Links / email-scanner immune (`GET` never burns a link; multi-file one-click shares auto-bundle into a pull-driven streaming `.zip`), with a 60-minute streaming download window and immediate R2 deletion upon completion.
  - **Time-Limited:** 1 hour to 30 days, optional download count caps, instant owner **Kill Switch** revocation, and 15-minute Cron garbage collection.
- **WorkOS AuthKit Sender Authentication:** BFF OAuth2 + PKCE flow with strict verified-email domain allowlist enforcement (`3fconstruction.net` and `monroeresidential.com`). External recipients never need an account.
- **SEO & LLM Ready:** Full OpenGraph/Twitter/JSON-LD structured data, `sitemap.xml`, `llms.txt`, and `llms-full.txt` for public pages while strictly enforcing `Disallow` + `X-Robots-Tag: noindex, nofollow, noarchive` on all private `/s/*` share URLs and `/api/*`.

---

## One-Click Cloudflare Launch

Click **Deploy to Cloudflare** above to clone the repo, auto-provision the Worker, D1 database, and R2 bucket, and configure production secrets.

### Required Secrets
Generate 32-byte hex keys using `openssl rand -hex 32`:

| Secret | Description |
|---|---|
| `WORKOS_API_KEY` | WorkOS API key (`sk_live_...`) |
| `WORKOS_CLIENT_ID` | WorkOS AuthKit Client ID (`client_...`) |
| `SESSION_SECRET` | 64-char hex key for signing/sealing HTTP-only cookies |
| `EMAIL_HMAC_SECRET` | 64-char hex key for HMAC-hashing recipient allowlists, OTPs, and audit IPs |
| `R2_SSEC_MASTER_KEY` | 64-char hex master key for per-share R2 SSE-C encryption at rest |

*(Optional: set `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY` to enable Cloudflare Turnstile on public OTP and download unlock endpoints.)*

### Post-Deploy Setup Checklist
1. **Attach Custom Domain:** In **Cloudflare Dashboard → Workers & Pages → `3f-secure-share` → Settings → Domains & Routes**, add `share.3fconstruction.net`.
2. **Enable Cloudflare Email Service:** In **Cloudflare Dashboard → Compute → Email Service → Email Sending**, onboard `share.3fconstruction.net` (or `3fconstruction.net`) so SPF, DKIM, DMARC, and bounce records provision automatically. *(Requires Workers Paid plan to email arbitrary external recipients.)*
3. **Configure WorkOS Redirect URI:** In **WorkOS Dashboard → Redirects**, add `https://share.3fconstruction.net/api/auth/callback` and configure your allowed organizations/domains (`3fconstruction.net`, `monroeresidential.com`).
4. **R2 Bucket Lifecycle Safety Net (Recommended):** Add lifecycle rules on `share-encrypted-files` to abort incomplete multipart uploads after 1 day and hard-expire objects after 35 days.

---

## Local Development

```bash
npm install
cp .dev.vars.example .dev.vars
# Fill in WorkOS keys, 64-char hex secrets, AND uncomment:
#   APP_URL=http://localhost:5173
#   WORKOS_REDIRECT_URI=http://localhost:5173/api/auth/callback
npm run db:migrate:local         # Apply migrations/0001_init.sql to local D1
npm run dev                      # Starts Vite (:5173) + Wrangler Worker (:8787)
```

### Manual CLI First-Time Deployment
If deploying manually via Wrangler CLI instead of the one-click **Deploy to Cloudflare** button, create the D1 database and R2 bucket once first:

```bash
npx wrangler d1 create share-db
npx wrangler r2 bucket create share-encrypted-files
# Add the returned database_id to wrangler.jsonc (or use the Deploy button which binds it automatically)
npx wrangler secret put WORKOS_API_KEY
npx wrangler secret put WORKOS_CLIENT_ID
npx wrangler secret put SESSION_SECRET
npx wrangler secret put EMAIL_HMAC_SECRET
npx wrangler secret put R2_SSEC_MASTER_KEY
npm run deploy
```

### Verification Commands

```bash
npm run typecheck                # Checks client, worker, and test tsconfigs
npm test                         # Runs crypto, auth, health, and API tests
npm run build                    # Builds production client bundle to dist/client
```

---

## Documentation
- [Technical Specification (SPEC.md)](./SPEC.md)
- [Companion Browser Extension Specification (EXTENSION_SPEC.md)](./EXTENSION_SPEC.md)
- [Cross-Repo Crypto Protocol v1 Test Vectors (crypto-vectors-v1.json)](./crypto-vectors-v1.json)
