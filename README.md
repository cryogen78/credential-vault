# Credential Vault

A small Node.js/Express portal for three everyday IT-admin problems at a
multi-branch organization — **employee onboarding**, **shared/departmental
account password rotation**, and **an audit trail of who changed what** —
built around one rule:

> **No password is ever stored anywhere in a form that can be read back,
> and there is no bulk export of secrets.**

This was built as the safe replacement for an earlier internal tool that
stored everyone's actual password in a reversibly-encrypted database with
an admin "reveal" and "export all" feature — a design that, on reflection,
defeats the entire point of a password. This version keeps the same
day-to-day workflow (branches need accounts set up and passwords reset)
without that central point of failure.

## Why this design

| Old design | This design |
|---|---|
| Employees type their real password into a form the admin can decrypt | Employees set their own password; it's hashed (bcrypt) and never leaves their browser in a form anyone else can read |
| Shared-account passwords stored reversibly, re-viewable any time | Shared-account passwords are generated fresh on rotation, shown **once** in the response, then only a one-way hash is kept |
| One-click "export all passwords" to Excel | No endpoint can return a stored password, individually or in bulk |
| No record of who looked at what | Every create/invite/onboard/rotate/verify action is written to an audit log (never containing a secret), and that log is the only thing that exports |

## Modules

### 1. Self-service onboarding (`public/onboard.html`, `/api/invite/*`)
An admin creates an employee account record, which mints a single-use,
time-limited invite link. The employee opens that link and sets their own
password directly — it's hashed with bcrypt before it ever touches the
database, and no endpoint anywhere returns it afterwards.

### 2. Shared/departmental account rotation (`/admin/api/accounts/:id/rotate`)
For accounts that aren't tied to one person (e.g. a shared branch login),
the admin triggers a rotation. The server generates a strong random
password, hashes it for storage, and returns the plaintext **once**, in
that single HTTP response, so the admin can relay it out-of-band (phone,
in person, a password manager) to whoever configures the real system. It
is never written to disk and there is no "reveal" endpoint to fetch it a
second time — if it's lost, the fix is another rotation, not a lookup.

### 3. Verification without revealing (`/admin/api/accounts/:id/verify`)
During an access audit, an admin can check whether a candidate password
still matches what's on file (`bcrypt.compare`) and get back only
`true`/`false` — useful for confirming a shared password hasn't drifted,
without ever displaying the stored value.

### 4. Audit trail (`/admin/api/audit`, `/admin/api/audit/export`)
Every account creation, invite, onboarding, rotation, verification
attempt, and failed admin login is logged with a timestamp, actor, and a
plain-language description — never a secret. This log is the only data
in the system that can be exported in bulk (CSV).

## Data flow

```
Admin creates account record
        │
        ├─ type = employee ──► invite token minted (random, time-limited)
        │                           │
        │                           ▼
        │                 Employee opens /onboard.html?token=...
        │                 Employee types password (shown only to them)
        │                           │
        │                           ▼
        │                 bcrypt.hash() ──► stored as password_hash
        │                 (plaintext discarded immediately, never logged)
        │
        └─ type = shared ──► Admin clicks "Rotate"
                                    │
                                    ▼
                          random password generated
                                    │
                        ┌───────────┴───────────┐
                        ▼                       ▼
              bcrypt.hash() ──► stored    plaintext returned ONCE
              as password_hash             in the HTTP response,
              (one-way, never reversed)    then discarded server-side

Every step above also writes one row to audit_log
(account, action, actor, timestamp, plain-language detail — no secrets)
```

## Storage

SQLite database (`vault.db`), three tables:

- **`accounts`** — `label` (email or shared-account name), `type`
  (`employee`/`shared`), `branch`, `password_hash` (bcrypt, nullable until
  set), `status` (`pending`/`active`/`needs_attention`), timestamps.
- **`invites`** — one-time tokens for employee onboarding, with an
  expiry and a `used_at` marker so a link can't be replayed.
- **`audit_log`** — append-only record of every action. The `details`
  column is free text but is constructed in code to never include a
  password, hash, or token.

No column in any table can be decrypted back to a plaintext password.

## Tech stack

Node.js, Express, `better-sqlite3`, `bcryptjs`, `dotenv` — plain HTML/JS
on the front end, no build step.

## Setup

1. **Install Node.js** (LTS).
2. Clone this repo, then:
   ```bash
   npm install
   cp .env.example .env
   ```
3. Edit `.env` and set `ADMIN_KEY` to a long random string:
   ```bash
   node -e "console.log(require('crypto').randomBytes(24).toString('hex'))"
   ```
4. Start it:
   ```bash
   npm start
   ```
5. Open the admin dashboard: `http://localhost:3000/admin?key=YOUR_ADMIN_KEY`
   Use the "Add account" form to create an employee or shared account.
   - For an **employee**, you'll get back a single-use onboarding link —
     send that to them (email, chat, however you'd share any link).
   - For a **shared account**, click **Rotate** to generate its first
     password; it's shown once on screen for you to relay onward.

## Screenshots

**Admin dashboard** — accounts with status, and the audit log:

![Admin dashboard](screenshots/admin-dashboard.png)

**Employee self-service onboarding form:**

![Onboarding form](screenshots/onboarding-form.png)

**Shared-account rotation — the new password is shown once:**

![One-time password reveal](screenshots/rotate-reveal-once.png)

## What this project is (and isn't)

This is a demo/portfolio build with sample data — it isn't wired up to
any real bank system. The point of including it is the design pattern:
handling account credentials for a few hundred users without ever
building a place where they all live in recoverable form at once.

## License

MIT — do whatever you like with it.
