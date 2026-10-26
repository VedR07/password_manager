# Secure Password Vault

An iPhone Passwords-inspired password manager enhanced with discrete-mathematics-based password analysis and privacy-preserving Have I Been Pwned (HIBP) breach detection.

Most password managers stop at storage. This one also tells you, while you save a password, whether it is **mathematically weak**, **reused** across your accounts, or **already in public breach data**, and it shows the maths behind every verdict instead of a black-box score.

---

## Features

**Password manager**
- PIN-protected vault (4–12 digits) with first-run onboarding
- Add, view, edit and delete credentials (title, website, username, email, password, notes, category, favourite)
- Real-time, case-insensitive search across name, website, username, email, notes and category
- Categories: Passwords, Wi-Fi, Security, Other, plus All, Favourites and Needs Attention views. Passkeys are shown as a clearly marked unsupported category (see [Limitations](#security-notes-limitations-and-assumptions)).
- Copy username or password (the clipboard is cleared automatically after a configurable timeout); reveal/hide password; safe "open website"
- Password generator using `crypto.getRandomValues` with rejection sampling (no `Math.random`)
- Encrypted export and import of the vault; "clear vault"; clearly labelled demo data

**Security analysis (runs in the browser)**
- Character-class detection → character space **N**
- Keyspace **K = Nᴸ**, exact via `BigInt`, plus scientific and human-readable formats
- Entropy **H = L·log₂N**
- Birthday-collision probability **P ≈ 1 − e^(−n(n−1)/2N)**, numerically stable, with a configurable n and space
- Hash-collision explainer **H(x₁) = H(x₂), x₁ ≠ x₂** (SHA-1's broken collision resistance is stated explicitly)
- Local SHA-1 and an HIBP k-anonymity lookup (only the 5-character prefix is sent)
- Human-pattern detection: common passwords (including leet variants), dictionary words, keyboard walks, sequences, repeats, repeated blocks, years, and username/email/site tokens
- Password-reuse detection and a **reuse graph G = (V, E)**
- Transparent classification (Critical / High Risk / Moderate / Strong / Very Strong) with specific recommendations
- Security dashboard with charts: levels, entropy per password, mathematical overview, reuse graph, issue lists
- HTML security reports (per credential and for the whole vault) that never include passwords
- A "Math & Security" page with a live 10-step pipeline demo (weak, reused, breached and strong examples), classification rules and an architecture diagram

**Vault security**
- AES-256-GCM authenticated encryption with a unique random nonce per record, bound to the row id
- PBKDF2-HMAC-SHA256 (600,000 iterations, random 128-bit salt) → key-encryption key → wrapped random vault key
- Server-enforced PIN attempt limit (configurable 3–10) with progressive lockout (30 s, doubling, capped at 1 h)
- Auto-lock (Immediately / 1 / 5 / 15 / 30 min), optional lock-when-hidden, and a server-side idle session expiry
- Light, dark and system themes; responsive layout (phone, tablet, desktop); keyboard and screen-reader support

---

## Architecture

```
Browser (React + Chart.js + Web Crypto)            Local service (Flask, 127.0.0.1 only)
──────────────────────────────────────             ─────────────────────────────────────
password entry                                     /api/auth     PIN setup / unlock / lock / change / reset
  → charset, N, L, K, H, collision  (local)        /api/vault    encrypted CRUD, export, import
  → pattern checks                  (local)        /api/hibp     5-char prefix proxy → api.pwnedpasswords.com
  → SHA-1                           (local)        /api/settings preferences
  → 5-char prefix ────────────────────────────────▶ HIBP range API
  ← suffix list ◀──────────────────────────────────
  → suffix match, reuse graph       (local)        services: kdf.py (PBKDF2) · encryption.py (AES-GCM)
  → dashboard / reports             (local)                  vault_service.py · hibp_service.py
save → credential JSON over loopback ────────────▶ AES-256-GCM → SQLite (ciphertext only)
```

- **Frontend** (`frontend/src`): `security/` is the pure analysis engine (no UI, fully unit-tested): `charset.js`, `math.js`, `patterns.js`, `strength.js`, `analyzePassword.js`, `sha1.js`, `hibp.js`, `reuse.js`, `summary.js`, `generator.js`, `url.js`, `report.js`. `components/` holds the UI and `state/` holds the vault session, auto-lock and toasts.
- **Backend** (`backend/`): `app.py` (app factory, security headers, host check, static hosting), `routes/` (auth, vault, hibp, settings), `services/` (kdf, encryption, vault, sessions, settings, HIBP client, database) and `models/credential.py` (payload validation).
- **Storage**: SQLite tables `vault` (KDF parameters, salt, wrapped vault key, attempt counter), `credentials` (id, nonce, ciphertext, timestamps) and `settings` (non-secret preferences).

**Privacy boundary.** Raw passwords never leave the device. They are sent over the loopback interface to the local service only so it can encrypt them for storage, never for analysis. The only data that reaches the internet is a 5-character SHA-1 prefix per HIBP check. The HIBP proxy rejects anything that is not exactly 5 hex characters.

---

## The mathematics

| Concept | Formula | Meaning |
|---|---|---|
| Keyspace | **K = Nᴸ** | Number of strings of length L over an alphabet of N symbols: the theoretical brute-force search space under the detected character model. |
| Entropy | **H = L · log₂N** | The same quantity in bits (H = log₂K). Each bit doubles the search. It assumes uniformly random characters, which human-chosen passwords rarely are. |
| Birthday collision | **P ≈ 1 − e^(−n(n−1)/2N)** | Chance that among n random draws from N possibilities at least two coincide. Collisions become likely near n ≈ √N. This is about the space, not one password's strength. |
| Hash collision | **H(x₁) = H(x₂), x₁ ≠ x₂** | Two inputs with the same hash. They must exist (pigeonhole principle); SHA-1 collisions have been found in practice (2017). |

Character space N sums the classes actually present: lowercase 26, uppercase 26, digits 10, ASCII symbols 32, space 1 (these total 95 printable ASCII), and non-ASCII 128 (a conservative estimate).

**Numerical handling:** K is computed exactly with `BigInt`; everything derived from it uses log₁₀ so values beyond 10³⁰⁸ remain correct. Collision probability is computed as `−expm1(−x)` with x formed in the log domain, so tiny probabilities do not cancel to zero and are still reported when they underflow a double.

**Classification** (`frontend/src/security/strength.js`, where the worst applicable rule wins):

| Level | Rule |
|---|---|
| Critical | found in HIBP · or common password · or H < 28 bits · or L < 6 · or weak **and** reused |
| High Risk | reused · or H < 40 bits · or L < 8 · or a strong human pattern |
| Moderate | H < 60 bits · or L < 12 · or a minor pattern |
| Strong | H ≥ 60 bits and L ≥ 12, no issues |
| Very Strong | H ≥ 80 bits, L ≥ 16, ≥ 3 classes, no issues |

If the breach check could not run, the result is labelled **"Breach unverified"**. It is never reported as "not breached".

---

## HIBP k-anonymity

1. SHA-1 of the password is computed locally (`crypto.subtle.digest`) → 40 hex characters.
2. Only the first **5** characters are sent: browser → local proxy → `https://api.pwnedpasswords.com/range/{prefix}`, with a `User-Agent` and `Add-Padding: true`.
3. HIBP returns every `SUFFIX:COUNT` for that prefix (hundreds of entries plus padding). The response is parsed strictly; any malformed line invalidates the whole response rather than risking a false "not found".
4. The 35-character suffix is matched **locally** to get the breach count.

There are 16⁵ = 1,048,576 possible prefixes, so HIBP cannot tell which password, if any, was being checked. A match means the password appears in breach corpora; it does not mean your account was hacked. Timeouts, offline mode, rate limiting (429) and malformed responses all produce "Breach check unavailable".

---

## Encryption

```
PIN ──PBKDF2-HMAC-SHA256 (random 16-byte salt, 600,000 iterations)──▶ KEK (256-bit, never stored)
KEK ──AES-256-GCM──▶ wraps a random 256-bit vault key (stored wrapped)
vault key ──AES-256-GCM (random 96-bit nonce, AAD = row id)──▶ each credential's JSON payload
```

- A correct PIN is proven by successfully unwrapping the vault key (the GCM tag check), so no PIN hash is stored.
- Changing the PIN re-wraps the vault key under a new salt, so credentials are not re-encrypted.
- The unlocked vault key lives only in the service's memory, is keyed by a random bearer token, and is wiped on lock or idle expiry. The browser keeps the token in memory only, so reloading the page locks the vault.
- Exports contain the wrapped key and ciphertexts. They can be opened only with the PIN that was active at export time.

---

## Installation

Requirements: **Python 3.10+** and **Node.js 18+**.

```bash
# Backend
cd backend
python -m venv .venv
# Windows:   .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# Frontend
cd ../frontend
npm install
npm run build
```

## Running

**Single server (recommended for demos):**

```bash
cd backend
python app.py
```

Open **http://127.0.0.1:5000**. Flask serves the built frontend and the API from the same origin.

**Development (hot reload):** run `python app.py` in `backend/` and `npm run dev` in `frontend/`, then open **http://localhost:5173** (Vite proxies `/api` to Flask).

**Demo:** after creating a PIN, press **Load demo data** (or go to Settings → Load Demo Data). It adds clearly labelled weak, breached, reused (×3) and strong examples and checks them against HIBP. The Math & Security page (Settings → Math & Security) runs the full pipeline live on example passwords.

Configuration is optional: copy `backend/.env.example` to `backend/.env`. No secrets are required.

## Testing

```bash
# Backend: encryption, KDF, vault, lockout, sessions, HIBP parsing/privacy, API
cd backend
python -m pytest -q

# Frontend unit tests: maths, SHA-1 vectors, HIBP privacy, reuse, patterns, classification, generator, URLs, reports
cd ../frontend
npm test

# End-to-end (drives the real app in Microsoft Edge against a throwaway database and the live HIBP API)
npm run build
npx playwright test          # PW_CHANNEL=chrome to use Chrome instead
```

The E2E suite runs the full scenario: onboarding → add → live analysis → HIBP → save → lock/unlock → edit → reuse → graph → dashboard → search → delete → theme → HIBP failure → auto-lock → wrong PIN → demo data. It also covers favourites, categories, copy, open website, reports, encrypted export/import, change PIN, clear vault, and a 390 px phone layout. It records every request the page makes and asserts that no other host is contacted and that HIBP calls carry only a 5-hex-character prefix.

---

## Security notes, limitations and assumptions

- **PIN strength.** A 6-digit PIN has only 10⁶ values. The online attempt limit stops guessing through the app, but anyone who copies `vault.db` can brute-force offline at the PBKDF2 rate. Use a longer PIN for real use. The lockout counter lives in the local database, so it protects against online guessing, not against someone with file access.
- **Entropy is theoretical.** K and H assume random characters. Pattern checks catch common human structures but are not a full guessing-attack model.
- **SHA-1** is used only for the HIBP API format. It is never used for vault encryption.
- **Local service.** Flask binds to `127.0.0.1` only, rejects non-localhost `Host` headers (DNS-rebinding protection), sends strict CSP, `no-store` and frame-deny headers, and requires a session token for every vault and HIBP route. It uses Flask's built-in server, which is fine for a single local user but is not intended to be exposed on a network.
- **Clipboard clearing** is best-effort: browsers only allow writing to the clipboard while the page is focused.
- **Passkeys** are not supported. A passkey is a WebAuthn key pair bound to a specific website's relying party, which a standalone web app cannot create or use for other sites. The category exists and says so; nothing pretends to be a passkey.
- **Trends.** No security history is recorded, so the dashboard shows no trends rather than inventing them.
- **Forgotten PIN.** There is no recovery by design. To start over, delete `backend/instance/vault.db`.
- **Memory.** Python cannot guarantee zeroisation. The session key buffer is overwritten on lock (best effort), and decrypted data in the browser is dropped from React state on lock.
