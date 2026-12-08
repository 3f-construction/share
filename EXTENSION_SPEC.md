# Browser Extension Specification: 3F Secure Share Mail Connector

- **Target Repository:** Separate repo (suggested name: `share-extension` or `3f-share-extension`)
- **Backend Service:** `https://share.3fconstruction.net` (see [SPEC.md](./SPEC.md))
- **Browser Targets:** Chrome, Microsoft Edge, Brave (Chromium Manifest V3) & Firefox (Manifest V3)
- **Primary Integrations:** Gmail (`mail.google.com`) first-class + Microsoft Outlook Web / OWA (`outlook.office.com`, `outlook.office365.com`, `outlook.live.com`) + Universal Browser Side Panel / Popup
- **Status:** Draft v1.0 — Ready for Review

---

## 1. Executive Overview & Goals

The **3F Secure Share Browser Extension** lets employees at **3F Construction** (`3fconstruction.net`) and **Monroe Residential** (`monroeresidential.com`) encrypt and attach files up to **1 GiB** directly inside **Gmail** (and Outlook Web) with two clicks—without switching tabs, fighting Gmail's 25 MB attachment limit, or manually copying recipients and links.

### Core User Experience Goals
1. **Native Compose Toolbar Button:** Adds a clean **3F Secure Share** button right beside Gmail's paperclip attach icon in every compose and reply window.
2. **Smart Recipient Auto-Fill:** Reads the `To:` and `Cc:` email addresses from the active email draft and pre-populates the **Email-Authenticated** allowlist automatically—preventing typos and making email-locked sharing effortless.
3. **Zero-Knowledge Client-Side E2EE:** Runs the exact same **3F Share Crypto Protocol v1** (Web Crypto AES-256-GCM STREAM AEAD) locally inside the browser before any bytes leave the user's machine.
4. **Resilient 1 GiB Background Uploads:** Handles large files without blocking typing in Gmail and without dying when a popup closes or Chrome's MV3 Service Worker idles out.
5. **Polished Email Attachment Card:** Inserts an email-client-safe HTML card (compatible with Gmail, Outlook Desktop, Apple Mail, and mobile clients) directly into the compose body with the encrypted link, security badge, and expiration info.
6. **Smart Large-File Assist (Optional):** Detects when a user tries to drop a file > 20 MB into Gmail (which Gmail would reject or force into Google Drive) and offers a one-click prompt to encrypt & attach via 3F Secure Share instead.
7. **Universal Side Panel / Popup:** Lets users upload files or manage/revoke active shares from *any* browser tab—even outside webmail.
8. **Enterprise-Ready Deployment:** Minimal permissions, zero remote code, ready for private Chrome Web Store / Edge Add-ons publishing and **Google Workspace / Microsoft Intune** policy force-install across company devices.

---

## 2. Architecture & MV3 Design

### 2.1 Why MV3 Architecture Matters for 1 GiB Uploads
Chrome Manifest V3 terminates idle background Service Workers after ~30 seconds and closes extension popups immediately when the user clicks elsewhere. To keep 1 GiB client-side encryption and multipart uploads rock-solid, responsibilities are strictly separated across extension contexts:

```mermaid
flowchart TB
    subgraph Webmail["Webmail Tab (e.g., mail.google.com)"]
        DOM["Gmail / OWA Compose DOM"]
        CS["Content Script (Isolated World)<br/>• WebmailAdapter (Toolbar + Recipient Reader)<br/>• Shadow DOM UI (Button, Modal, Progress Pill)<br/>• Inserts HTML Card into Compose Body"]
        WW["Dedicated Web Worker (Crypto)<br/>• 4 MiB AES-256-GCM STREAM Encrypt<br/>• 16 MiB Part Batching & Streaming Store-ZIP"]
    end

    subgraph Extension["Extension Trusted Origin (chrome-extension://<id>)"]
        BG["Background Service Worker<br/>• Holds WorkOS Extension Bearer Token<br/>• Proxies Authenticated Fetch to share.3fconstruction.net<br/>• Manages OAuth PKCE Login & Token Refresh<br/>• Coordinates Active Uploads & Notifications"]
        SP["Side Panel / Popup UI<br/>• Universal Drag-Drop Upload (Any Tab)<br/>• Active Shares Manager & Revoke<br/>• Settings & Account Status"]
    end

    API["share.3fconstruction.net<br/>(Cloudflare Worker API + R2)"]

    DOM <-->|"ARIA Selectors + execCommand/Selection"| CS
    CS <-->|"Transferable ArrayBuffers (16 MiB chunks)"| WW
    CS <-->|"Port / Binary Stream Messaging"| BG
    SP <-->|"chrome.runtime Messaging"| BG
    BG <-->|"HTTPS + Authorization: Bearer <token>"| API
```

### 2.2 Key Architectural Security Boundaries
1. **Token Isolation:** The user's `share.3fconstruction.net` bearer token lives **only** inside the extension's trusted origin (`chrome.storage.session` / background service worker). Content scripts injected into `mail.google.com` **never** receive the bearer token—they ask the background script to initialize uploads, upload encrypted ciphertext parts, and finalize shares.
2. **Ciphertext-Only Transit Between Contexts:** Files are sliced and encrypted in the content script's Web Worker (or Side Panel's Web Worker) into 16 MiB ciphertext parts, which are streamed to the background worker for authenticated `PUT` to `share.3fconstruction.net`. Neither the background worker nor the server ever needs the plaintext file or `K_url`!
3. **Shadow DOM UI Isolation:** All injected modals, buttons, and progress pills render inside a **Shadow DOM** container (`<threef-share-root>`) with scoped Tailwind CSS so Gmail's styles never break the extension and extension styles never break Gmail.
4. **Keep-Alive During Large Uploads:** While a multipart upload is active, the content script (or Side Panel) maintains an open `chrome.runtime.connect()` port and sends 16 MiB encrypted parts sequentially/in parallel (3 concurrent). Each part upload completes in 1–5 seconds, naturally keeping the MV3 Service Worker alive throughout the entire 1 GiB transfer. *(If Chrome MV3 ever pauses a port on an ultra-slow connection, parts are idempotent and automatically resumed by part number!)*

---

## 3. Authentication (WorkOS Integration with `share.3fconstruction.net`)

### 3.1 Why Extension PKCE Bearer Auth (Instead of Third-Party Cookies)
Relying on browser cookies from `mail.google.com` to `share.3fconstruction.net` breaks under Brave Shields, Firefox Enhanced Tracking Protection, and Safari/Chrome third-party cookie restrictions. Instead, the extension uses **OAuth 2.0 Authorization Code + PKCE** against `share.3fconstruction.net`:

1. User clicks **Sign in with WorkOS** in the extension popup, side panel, or Gmail modal.
2. Background Worker generates PKCE `code_verifier` + `code_challenge` (S256) and `state`, and calls `chrome.identity.launchWebAuthFlow` (standard across Chrome, Edge, and Firefox) pointing to:
   ```
   https://share.3fconstruction.net/api/auth/extension/login
     ?code_challenge=<S256>
     &state=<random>
     &redirect_uri=<https://<ext-id>.chromiumapp.org/callback>
   ```
3. `share.3fconstruction.net` runs the normal WorkOS AuthKit flow (if the user is already signed into `share.3fconstruction.net` or their Microsoft Entra ID / Google Workspace SSO session, authentication is near-instant!), verifies `user.emailVerified === true` and `domain ∈ {3fconstruction.net, monroeresidential.com}`, and redirects back to `redirect_uri?code=<one_time_ext_code>&state=<state>`.
4. Background Worker exchanges `<one_time_ext_code>` + `code_verifier` via `POST https://share.3fconstruction.net/api/auth/extension/token` and receives:
   - `accessToken` (opaque 256-bit token stored hashed in D1 `sessions` with `client_type = 'extension'`, 12-hour TTL)
   - `refreshToken` (rotates on use, 14-day TTL, revocable instantly from `share.3fconstruction.net` dashboard or WorkOS offboarding)
   - `user` (`email`, `firstName`, `lastName`, `domain`)
5. Background Worker sends `Authorization: Bearer <accessToken>` on all API calls to `share.3fconstruction.net`.

### 3.2 Small Backend Contract Additions Needed in Main `share` Repo
To support the extension cleanly, `share.3fconstruction.net` only needs three small additions (zero changes to the core crypto or R2 pipeline):
- `GET /api/auth/extension/login` — Initiates WorkOS flow and redirects to allowlisted extension redirect URI (`https://<ext-id>.chromiumapp.org/callback` or Firefox `allizom.org` redirect URL, allowlisted via env var `ALLOWED_EXTENSION_REDIRECT_ORIGINS`).
- `POST /api/auth/extension/token` — Exchanges one-time PKCE code (or refresh token) for an extension Bearer token stored in D1 `sessions`.
- Auth middleware update: Accept **either** `__Host-session` cookie (web app) **or** `Authorization: Bearer <token>` (extension) on `/api/auth/me`, `/api/auth/logout`, and `/api/shares/*`.

---

## 4. Webmail Integration & Adapter Architecture

Webmail providers frequently change obfuscated class names. Rather than hardcoding fragile selectors throughout the app, the extension uses a clean **`WebmailAdapter`** interface so Gmail is rock-solid on day one and Outlook Web / other clients plug in cleanly.

### 4.1 `WebmailAdapter` Interface
```typescript
export interface ComposeContext {
  id: string;                             // Stable ID assigned to this compose DOM node
  rootElement: HTMLElement;               // Dialog or inline reply container
  bodyElement: HTMLElement;               // contenteditable message body
  toolbarElement: HTMLElement;            // Formatting / attach toolbar
  getRecipients(): {
    to: string[];
    cc: string[];
    bcc: string[];
  };
  getSubject(): string;
  insertAttachmentCard(html: string, plainTextFallback: string): void;
  onDestroy(cb: () => void): void;
}

export interface WebmailAdapter {
  readonly name: 'gmail' | 'outlook-web' | 'yahoo' | 'fastmail';
  matches(url: URL): boolean;
  observeComposeWindows(onCompose: (ctx: ComposeContext) => void): () => void;
  observeLargeFileDrops?(
    ctx: ComposeContext,
    thresholdBytes: number,
    onLargeFiles: (files: File[]) => void
  ): () => void;
}
```

### 4.2 Gmail Adapter (`mail.google.com`) — First-Class Implementation
Gmail supports multiple simultaneous compose states: floating bottom-right compose popups, full-screen compose dialogs, and inline thread replies/forwards.

- **Detection Strategy (ARIA-First, Class-Fallback):**
  - Uses a throttled `MutationObserver` watching `document.body` for compose containers containing a message body (`div[role="textbox"][contenteditable="true"][aria-label*="Message Body"]` or `g_editable="true"`).
  - Locates the bottom action toolbar relative to the compose container using ARIA landmarks (`[aria-label*="Attach files"]` / `[command="Files"]` parent toolbar row) rather than brittle obfuscated class names alone.
  - Supports **localized Gmail UIs** by pairing ARIA/attribute heuristics (`[data-tooltip]`, `[name="to"]`, `[data-hovercard-id]`) with fallback structural traversal.
- **Recipient Extraction (Smart Auto-Fill):**
  - Reads Gmail recipient chips via `[data-hovercard-id]` / `[email]` attributes scoped to the `To`, `Cc`, and `Bcc` fields inside the *same* compose container (so two open drafts never mix recipients!).
  - Deduplicates and normalizes emails (lowercase, trimmed, RFC-valid).
  - **Bcc Privacy Guard:** Never includes `Bcc:` addresses in the visible inserted card; if `Bcc:` recipients exist when Email-Authenticated mode is active, displays a clear checkbox: *"Also authorize 2 Bcc recipient(s) to unlock this file (kept hidden from email body)"*.
- **Clean HTML Insertion:**
  - Restores the user's last cursor selection inside `bodyElement` (saved when clicking the 3F button) or appends cleanly above Gmail's signature block (`div.gmail_signature`) / quoted reply (`div.gmail_quote`).
  - Dispatches native `input` event so Gmail immediately marks the draft dirty and triggers autosave.
- **Graceful Fallback:** If Gmail pushes a surprise DOM change that prevents automatic insertion, the modal smoothly falls back to a **"Copy Secure Card / Link to Clipboard"** button so the user is never stuck!

### 4.3 Outlook Web / Microsoft 365 Adapter (`outlook.office.com`, `outlook.office365.com`, `outlook.live.com`)
- Phase 2 (optional host permission requested when user enables Outlook Web in Settings, or enabled out-of-the-box if both 3F Construction / Monroe Residential use M365 alongside Gmail).
- Targets `[role="textbox"][aria-label*="Message body"]`, recipient pills (`[data-testid="recipient-pill"]` / `span[title*="@"]`), and the Outlook compose toolbar.

---

## 5. User Flows & UI Specification

### 5.1 Flow 1: Attaching Files Inside Gmail (Primary Flow)
1. User clicks **Compose** (or **Reply**) in Gmail and types `To: bob@subcontractor.com`.
2. User clicks the **3F Secure Share** lock-paperclip icon in the compose toolbar (tooltip: *"Attach encrypted file up to 1 GiB (3F Share)"*).
3. A sleek Shadow DOM popover/modal opens anchored to that compose window:
   - **Step A — Pick Files:** Drag-and-drop or file picker (single or multiple files up to **1 GiB** total).
   - **Step B — Quick Security Settings (Smart Defaults):**
     - **Access Mode:**
       - If `To:`/`Cc:` already has recipients: defaults to **Email Verified** with chips pre-filled (`bob@subcontractor.com` ✓ — editable, add/remove freely, or switch to Password / Anyone with link).
       - If no recipients typed yet: defaults to **Password Protected** or user's saved preferred default.
       - Optional checkbox: **Also require a password** (stacks Password + Email OTP for true end-to-end protection even against email-account compromise!).
     - **Expiration:** Quick pills — `One-Click (Burn)` | `24 Hours` | `7 Days` (default) | `30 Days`.
     - **Options:**
       - `[x] Include filename & size in email card` (uncheck for ultra-sensitive filenames!)
       - `[ ] Notify me by email when downloaded`
   - **Step C — Encrypt & Upload:**
     - User clicks **"Encrypt & Attach"**.
     - Modal collapses into an unobtrusive **floating progress pill** pinned to the bottom of the compose window (`Encrypting & uploading Oakridge-Rev3.pdf — 42% • 38 MB/s • Cancel`) so the user can keep writing their email!
   - **Step D — Auto-Insert Card:**
     - When upload finalizes, the secure attachment card is inserted into the email body!
     - If a **Password** was used, a small non-blocking banner stays visible with **"Copy Password (send via SMS/Teams)"** — the password is **never** inserted into the email body.

### 5.2 Inserted Email Attachment Card (HTML Design)
Email clients strip `<style>` tags, Flexbox, Grid, and SVGs. The inserted card MUST use **table-based layout with 100% inline CSS**, `max-width: 520px`, and zero external images (works offline & never triggers "Load remote images" warnings in Outlook/Gmail!):

```html
<table role="presentation" cellpadding="0" cellspacing="0" border="0"
       style="border:1px solid #e2e8f0;border-radius:10px;background:#f8fafc;max-width:520px;width:100%;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;margin:12px 0;">
  <tr>
    <td style="padding:16px 18px;">
      <div style="font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#0f766e;margin-bottom:6px;">
        &#128274; End-to-End Encrypted Transfer &bull; 3F Secure Share
      </div>
      <div style="font-size:15px;font-weight:600;color:#0f172a;margin-bottom:4px;">
        Oakridge-Structural-Rev3.pdf <span style="font-weight:400;color:#64748b;">(412.8 MB)</span>
      </div>
      <div style="font-size:12px;color:#475569;margin-bottom:14px;">
        Access: <strong>Verified Email Only</strong> &nbsp;&bull;&nbsp; Expires: <strong>Dec 15, 2026</strong> &nbsp;&bull;&nbsp; One-Click Burn
      </div>
      <a href="https://share.3fconstruction.net/s/AbC123xYz789#base64urlKey"
         target="_blank" rel="noopener noreferrer"
         style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;font-size:13px;font-weight:600;padding:10px 18px;border-radius:6px;">
        Decrypt &amp; Download File &rarr;
      </a>
      <div style="font-size:11px;color:#94a3b8;margin-top:10px;">
        Hosted securely on share.3fconstruction.net. Link unlocks only for authorized recipients.
      </div>
    </td>
  </tr>
</table>
```

### 5.3 Flow 2: Large-File Drag-and-Drop Intercept (Optional Assist)
- Controlled by setting: **"Prompt to use 3F Share when dropping files over 20 MB in webmail"** (enabled by default, easy 1-click toggle off).
- Listens in capture phase on the compose dropzone for `drop` events containing files with total size > `20 MiB`.
- Does **not** silently swallow the user's file without telling them; instead intercepts before Gmail shows its "Files larger than 25 MB will be uploaded to Google Drive" dialog and opens the 3F Secure Share modal pre-loaded with those dropped files (plus a button *"Use Gmail / Drive instead"* if they prefer).

### 5.4 Flow 3: Universal Side Panel & Quick Popup
- Clicking the browser toolbar icon opens the **Popup** (quick status, recent active shares, one-click copy/revoke, and **"Open Upload Panel"**).
- For uploading files outside Gmail (e.g., to paste into Slack, Teams, Procore, Buildertrend, or SMS), opens the **Browser Side Panel** (`chrome.sidePanel` / Firefox Sidebar) so users can drag files from Finder/Explorer and keep browsing without losing upload progress.
- **Settings Tab** in Popup/Side Panel:
  - Default Access Mode (`Email Verified in webmail`, `Password`, `Anyone with link`)
  - Default Expiration (`One-Click`, `24h`, `7d`, `30d`)
  - Default `Hide filenames in email card` toggle
  - Toggle `Large-file (> 20 MB) Gmail drop assist`
  - Optional site permissions toggle (enable/disable Outlook Web)
  - Sign Out / Account status (`user@3fconstruction.net`)

---

## 6. Security, Privacy & Threat Model

### 6.1 Extension-Specific Security Rules
| Risk | Mitigation |
|---|---|
| **Email provider / recipient inbox compromise** | Clearly surfaced in UX: inserting the link into Gmail stores the URL (including `#key`) in Sent Mail. Using **Email Verification** blocks forwarded links; adding a **Password** (never inserted into the email) guarantees even Gmail / inbox compromise cannot decrypt the file! |
| **Compromised webmail page / XSS reading auth tokens** | Bearer token is stored strictly in the extension background context—never passed to content scripts or page DOM. |
| **Excessive browser permissions** | Strict least-privilege manifest: NO `<all_urls>`, NO `tabs` reading arbitrary browsing history, NO `webRequest`, NO remote scripts. Only `mail.google.com` + `share.3fconstruction.net` (+ optional Outlook Web). |
| **Malicious HTML / XSS in filenames** | All filenames and user inputs injected into the email card HTML are strictly HTML-entity escaped (`&`, `<`, `>`, `"`, `'`) before insertion. |
| **Cross-draft recipient leak** | Each compose window gets an isolated `ComposeContext` ID; recipient extraction and card insertion are strictly scoped to that compose DOM subtree. |
| **Safe Links / Gmail link scanning** | Because `share.3fconstruction.net` never burns one-click shares on `GET`/`HEAD` requests, Gmail's link scanner and Microsoft Defender Safe Links cannot accidentally consume a recipient's one-click download! |
| **Crypto compatibility drift** | Both `share` and `share-extension` validate against identical **Crypto Protocol v1 JSON Test Vectors** in CI (HKDF, PBKDF2-600k, STREAM AES-256-GCM 4 MiB frames, AAD layout, manifest JSON schema). |

### 6.2 Minimal Manifest V3 Permissions (`manifest.json`)
```json
{
  "manifest_version": 3,
  "name": "3F Secure Share for Gmail & Webmail",
  "version": "1.0.0",
  "description": "End-to-end encrypted large file sharing (up to 1 GiB) directly in Gmail for 3F Construction & Monroe Residential.",
  "permissions": [
    "storage",
    "identity",
    "sidePanel"
  ],
  "host_permissions": [
    "https://share.3fconstruction.net/*",
    "https://mail.google.com/*"
  ],
  "optional_host_permissions": [
    "https://outlook.office.com/*",
    "https://outlook.office365.com/*",
    "https://outlook.live.com/*"
  ],
  "content_security_policy": {
    "extension_pages": "script-src 'self'; object-src 'none'; connect-src https://share.3fconstruction.net;"
  }
}
```
*(No `activeTab` broad scraping, no `<all_urls>`, no `cookies`, no `history` — passes Chrome Web Store, Edge Add-ons, and Firefox AMO automated & manual reviews smoothly.)*

---

## 7. Tech Stack & Repository Layout (`share-extension`)

### Recommended Stack
- **Extension Framework:** **WXT** (`wxt.dev`) — modern Vite-based MV3 framework with first-class TypeScript, React, Shadow DOM content script UI helpers (`createShadowRootUi`), and one-command builds for both Chrome/Edge (`wxt build`) and Firefox (`wxt build -b firefox`).
- **UI:** React 19 + Tailwind CSS v4 (scoped inside Shadow DOM for content scripts + standard pages for Popup/Side Panel).
- **Crypto:** Pure browser **Web Crypto API** (`crypto.subtle`) inside a dedicated Web Worker — zero heavy dependencies, identical protocol to `share.3fconstruction.net`.
- **Testing:** Vitest (unit tests + protocol test vectors + Gmail DOM adapter JSDOM tests) + Playwright (real Chromium extension loading & compose integration tests).

### Suggested Repository Structure
```text
share-extension/
├── README.md
├── EXTENSION_SPEC.md
├── package.json
├── wxt.config.ts                # Manifest V3 config, permissions, Chrome + Firefox targets
├── entrypoints/
│   ├── background.ts            # Auth PKCE, Bearer token store, authenticated API proxy
│   ├── gmail.content.tsx        # Gmail content script (Shadow DOM toolbar button + modal + drop assist)
│   ├── outlook.content.tsx      # Outlook Web content script (optional permission)
│   ├── popup/                   # Quick status, active shares list, sign-in, settings
│   └── sidepanel/               # Full drag-drop uploader & share manager for any tab
├── src/
│   ├── adapters/
│   │   ├── types.ts             # WebmailAdapter & ComposeContext interfaces
│   │   ├── gmail.ts             # ARIA-first Gmail compose observer, recipient reader, card inserter
│   │   └── outlook.ts           # Outlook Web adapter
│   ├── crypto/
│   │   ├── protocol-v1.ts       # Identical STREAM AEAD / HKDF / PBKDF2 engine as share repo
│   │   ├── encrypt.worker.ts    # Web Worker for non-blocking 4 MiB framing & 16 MiB batching
│   │   └── zip-stream.ts        # Streaming Store-ZIP packer for multi-file one-click shares
│   ├── api/
│   │   ├── client.ts            # Typed message bridge (UI -> Background -> share.3fconstruction.net)
│   │   └── auth.ts              # PKCE flow & refresh token manager
│   ├── card/
│   │   └── render-card.ts       # Escaped, inline-CSS email card generator (HTML + plain text)
│   └── components/
│       ├── AttachModal.tsx      # Shared upload & security picker UI
│       ├── UploadPill.tsx       # Non-blocking docked upload progress indicator
│       └── ShareList.tsx        # Active shares & instant revoke UI
└── test/
    ├── protocol-vectors.test.ts # Cross-repo crypto compatibility verification
    ├── gmail-adapter.test.ts    # Recipient parsing, Bcc guard, card insertion & escaping
    └── e2e/                     # Playwright Chromium extension tests
```

---

## 8. Distribution & Enterprise Rollout

Because the extension is built specifically for `@3fconstruction.net` and `@monroeresidential.com`, you have two clean distribution options:

1. **Private Enterprise Distribution (Recommended for Internal Teams):**
   - Publish as **Private (Domain-Restricted)** on the **Chrome Web Store** (visible only to Google Workspace users on `3fconstruction.net` / `monroeresidential.com`) and/or **Unlisted** on Chrome Web Store & Microsoft Edge Add-ons.
   - Auto-install across all employee browsers via:
     - **Google Workspace Admin Console** → Devices → Chrome → Apps & Extensions → Force install by Extension ID.
     - **Microsoft Intune** → Edge / Chrome ExtensionInstallForcelist policy.
2. **Unlisted / Public Store Listing:**
   - Works for personal devices or BYOD laptops without MDM; WorkOS domain enforcement on `share.3fconstruction.net` still guarantees only verified `@3fconstruction.net` and `@monroeresidential.com` users can sign in or upload.

### Store Review Checklist
- Host a clean privacy policy page at `https://share.3fconstruction.net/privacy` (explaining zero-knowledge E2EE, no browsing history collection, and minimal permissions).
- Single-purpose declaration: *"Encrypt and attach files via 3F Secure Share inside webmail and browser side panel."*
- Provide a reviewer note / test account or demo instructions if publishing publicly/unlisted.

---

## 9. Phased Implementation Plan (For Separate Repo)

1. **Phase 1 — Backend Extension Auth Hook (in `share` repo):** Add `/api/auth/extension/login`, `/api/auth/extension/token`, Bearer auth support in middleware, and publish `crypto-vectors-v1.json`.
2. **Phase 2 — Extension Scaffold & Auth (in `share-extension` repo):** WXT setup (Chrome + Firefox), WorkOS PKCE login flow, token refresh, Side Panel universal uploader + Active Shares manager.
3. **Phase 3 — Crypto Worker & 1 GiB Multipart Bridge:** Port/verify Protocol v1 Web Worker, binary chunk streaming to background script, retries, cancel/abort, and test against `crypto-vectors-v1.json`.
4. **Phase 4 — Gmail Integration:** ARIA-first `GmailAdapter`, Shadow DOM compose toolbar icon, recipient auto-fill + Bcc guard, docked progress pill, inline HTML card insertion, and optional > 20 MB drop assist.
5. **Phase 5 — Outlook Web Adapter, QA & Store Packaging:** Add optional Outlook Web adapter, Playwright E2E tests, icons/screenshots, and automated GitHub Actions build zip for Chrome Web Store, Edge Add-ons, and Firefox AMO.
