# SecureFin — Authentication and Authorisation Prototype

SecureFin implements customer registration, password authentication, server-side sessions, customer and administrator access checks, and security event logging for assessment ITS68504. Protected routes demonstrate access decisions using synthetic accounts.

## Run locally

Use Node.js 24.8 or newer in the Node.js 24 line. Run commands from this repository. The prototype uses Node's bundled Argon2 and SQLite APIs and has zero npm dependencies. Commands below use PowerShell.

Generate the master key once, store it in your secret manager, and supply the same value on each launch for the same database. This command sets a new randomly generated key in the current PowerShell session without printing it.

```powershell
$env:SECUREFIN_MASTER_KEY = node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))"
```

### HTTPS (default)

Use a trusted localhost certificate with a localhost subject alternative name. Place the PEM files outside the repository and enter their paths below. Trust the development issuer in your API client. For a private CA, Node clients can use NODE_EXTRA_CA_CERTS before starting. TLS 1.3 is required and the server listens on IPv4 loopback.

```powershell
$env:SECUREFIN_TLS_CERT = 'C:/path/to/localhost-cert.pem'
$env:SECUREFIN_TLS_KEY = 'C:/path/to/localhost-key.pem'
$env:SECUREFIN_HTTP_DEMO = '0'
node server.js
```

### HTTP demonstration

Use this mode with synthetic data on the local machine. Restart in HTTPS mode to demonstrate HSTS and the Secure cookie.

```powershell
$env:SECUREFIN_HTTP_DEMO = '1'
node server.js
```

Set SECUREFIN_PORT to override port 8443 (HTTPS) or 8080 (HTTP demonstration). SECUREFIN_DB defaults to data/securefin.sqlite relative to the current directory. Restrict the database directory and TLS private key to the local service identity using operating-system permissions. Store secrets separately from SQLite and backups. The prototype derives distinct keys with HKDF-SHA256. Changing the master key requires a migration or a fresh demo database.

### Provision an administrator

Use the same database path and master key as the server. In another shell configured with the same values, enter a synthetic administrator passphrase through a masked prompt. The passphrase travels through stdin and is cleared from the PowerShell variable below.

```powershell
$secret = Read-Host 'Administrator passphrase' -AsSecureString
try {
    [System.Net.NetworkCredential]::new('', $secret).Password | node admin.js create admin@example.test
} finally {
    Remove-Variable secret
}
```

### Use the browser portal

After starting the server, open http://127.0.0.1:8080/ in HTTP demo mode or https://localhost:8443/ in HTTPS mode. Create a customer account, sign in, and open the customer area to see a 200 response. With the same customer session, open the administrator area to see a 403 response. Use **Sign out** to revoke the session. An administrator provisioned with the CLI can sign in through the same form and use the administrator area.

### Exercise the API

For the HTTP demonstration, run these commands from a second PowerShell 7 window. For HTTPS, use https://localhost:8443 after trusting the certificate. The JSON fields are email and password. Send an Origin matching the base URL for every POST. PowerShell retains the session cookie in the web session.

```powershell
$base = 'http://127.0.0.1:8080'
$headers = @{ Origin = $base }
$body = @{ email = 'customer@example.test'; password = 'A synthetic demonstration phrase' } | ConvertTo-Json
Invoke-RestMethod "$base/register" -Method Post -Headers $headers -ContentType 'application/json' -Body $body
Invoke-RestMethod "$base/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable customerSession
$me = Invoke-RestMethod "$base/me" -WebSession $customerSession
Invoke-RestMethod "$base/accounts/$($me.accountId)" -WebSession $customerSession
try {
    (Invoke-WebRequest "$base/admin" -WebSession $customerSession -UseBasicParsing -ErrorAction Stop).StatusCode
} catch {
    if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { throw }
}
Invoke-RestMethod "$base/logout" -Method Post -Headers $headers -WebSession $customerSession
```

| Route | Expected behaviour |
| --- | --- |
| POST /register | Creates a customer and returns 202. An address already in use returns 409. Email matching ignores case and surrounding whitespace. |
| POST /login | Returns 200 and a fresh session cookie, or generic 401 for invalid credentials. |
| GET /me | Returns the authenticated account ID and effective role. |
| GET /accounts/{accountId} | Lets a customer view only their own access demonstration. |
| GET /admin | Permits administrators. An authenticated customer receives 403. |
| POST /logout | Revokes the session and expires the cookie. |

## Design and traceability

| Q1 risk | Implemented control | Code |
| --- | --- | --- |
| R01 Credential spoofing | 15-character registration minimum, 10,898-entry common-password list, peppered Argon2id with unique salts, generic credential errors, per-source and per-account limits | security.js, common-passwords.txt, server.js, auth.js |
| R02 Session hijacking | TLS 1.3, HSTS with includeSubDomains, host-only Secure cookie, opaque 256-bit token, SHA-256 token lookup, token rotation, idle and absolute expiry | server.js, auth.js |
| R03 Account tampering | Exact credential fields, bound SQL parameters, transactional account creation, server-selected customer role | security.js, auth.js |
| R04 Repudiation | UTC event timestamps, client IP in every audit entry, redacted event records, append-only triggers and HMAC chain verification | auth.js, storage.js, server.js, admin.js |
| R05 Disclosure | AES-256-GCM encrypted email, keyed address lookup, separated keys, generic errors with an incident ID, Referrer-Policy no-referrer, no credential or session token in logs | security.js, auth.js, server.js |
| R06 Login DoS | 4 KiB request body limit, per-source request limits, four concurrent Argon2 operations | server.js |
| R07 Privilege escalation | Central RBAC with ownership checks, role lookup for every protected request, offline admin creation | auth.js, server.js, admin.js |
| R08 Session tampering | HMAC binds token hash, account, role and timestamps. Role changes invalidate sessions on access. Logout deletes the session. | auth.js |

## Validation

Run `node --test` from the repository folder. It runs the HTTP integration suite (prototype.test.js) and the password-policy unit tests (security.test.js). All 15 tests should pass.

To run the same suite over TLS 1.3, which also checks certificate validation, HSTS and cookie attributes, create a localhost test certificate outside the repository. On Windows, Git for Windows includes OpenSSL:

```powershell
mkdir $HOME\dev\tls-test
& "C:\Program Files\Git\usr\bin\openssl.exe" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -keyout "$HOME\dev\tls-test\key.pem" -out "$HOME\dev\tls-test\cert.pem"
$env:SECUREFIN_TEST_CERT = "$HOME\dev\tls-test\cert.pem"
$env:SECUREFIN_TEST_KEY = "$HOME\dev\tls-test\key.pem"
node --test
Remove-Item Env:SECUREFIN_TEST_CERT, Env:SECUREFIN_TEST_KEY
```

For a private CA, also set SECUREFIN_TEST_CA to its CA certificate. On Windows, this suite carries TLS over a local named pipe so local web filtering does not replace the test certificate; audit entries made over the pipe record no client IP. Run `node admin.js verify-audit` with the application configuration to verify a persistent audit chain.

The common-password list comes from the SecLists xato-net top 1,000,000 passwords, keeping entries of 15 or more characters. Rebuild it with `node tools/build-common-passwords.mjs`.

### Upgrading an existing database

The audit table now has a client IP column. A database created before this change cannot record new events. Stop the server and delete the `data` folder (or the file named by SECUREFIN_DB) so it is recreated on the next start. Use synthetic data only, so nothing of value is lost.

## Prototype choices and limits

Registration reports duplicate email addresses to help users identify existing accounts. This reveals account existence through registration, a documented trade-off against ASVS 6.3.8, which is Level 3; the project targets Level 2. Login still uses the same generic error for unknown emails and incorrect passphrases. Registration requests are rate-limited.

This prototype uses a single process and embedded SQLite. The Q2 database-service boundary, DB mTLS and per-store database grants would apply when moving D1–D4 to a separate service. SQLite triggers enforce append-only operations through the schema. A database-file administrator can bypass them, and detecting audit truncation requires an external trusted checkpoint. The deployment depends on filesystem access controls for the trusted account and role tables.

The login throttle uses in-memory fixed windows with a 15-minute expiry. It counts attempts, including successful attempts, and resets on restart. The design's persistent failure lockout, alert delivery and production breached-password feed are outside this prototype. Use the test accounts only. The administrator is provisioned offline, with no HTTP role-edit route. This repository covers the developer prototype. Group SAST and DAST work can use the risk mapping and added integration suite.
