# Source and setup security review

Review basis: the supplied `ids_project_share.zip`, inspected on 22 December 2026. This is a static review; the application was not run and no database was available.

## High-priority findings

1. **Placeholder Flask signing key** — `app.py` sets `app.secret_key = 'CHANGE_ME'`. Flask sessions are not trustworthy until a strong, private secret is supplied through configuration.
2. **Hard-coded database credentials** — `app.py` connects as MariaDB `root` with an empty password. `sniffer.py` connects as `ids_user` with `CHANGE_ME`. These configurations disagree and neither should be used as-is.
3. **Plaintext password authentication** — `app.py` compares the submitted password directly against a database `password` field. There is no password-hash verification.
4. **Unsafe database helper** — the supplied `fix_db.sh` runs an `ALTER USER` statement that configures MariaDB root with an empty password. It was excluded from the public staging package.
5. **Untrusted data inserted with `innerHTML`** — `templates/dashboard.html` builds alert rows, toast messages, and terminal output using values returned by `/api/alerts`. If attacker-controlled strings reach those fields, the browser may interpret them as markup/script. Use DOM text APIs or safe templating/escaping.
6. **No CSRF protection or rate limiting visible** — the login form posts credentials without visible CSRF protection or throttling.
7. **Network exposure** — Flask binds to `0.0.0.0:5000`. Do not expose this development server to untrusted networks.

## Detection and architecture observations

- `app.py` starts a Scapy sniffer in a daemon thread and also serves Flask.
- `sniffer.py` is a separate standalone capture process and starts sniffing at module execution.
- Both implementations hard-code `iface="lo"`, so they inspect loopback traffic rather than a selected physical/network interface.
- The two implementations use different DB accounts and slightly different insert behavior.
- `app.py` classifies every TCP SYN as a `SYN Port Probe`; this is a heuristic and may generate false positives.
- The standalone sniffer adds ICMP echo-request detection and limits SYN alerts to a list of service ports.
- `app.py` suppresses database logging exceptions; this can make alert loss difficult to diagnose.
- `/api/alerts` expects an `alerts` table with at least `id`, `timestamp`, `source_ip`, `threat_type`, `severity`, and `description`. No schema file was included, so this expectation is not verified.

## Exact effects of the supplied `setup.sh`

The script does not run SQL migrations or explicitly delete the database. It does:

1. Runs `sudo systemctl start mariadb`.
2. Creates `templates/` and `static/css/` if absent.
3. **Overwrites `static/css/style.css`** using a shell heredoc.
4. **Overwrites `templates/login.html`** using a shell heredoc.
5. **Overwrites `templates/dashboard.html`** using a shell heredoc.
6. Runs `python3 app.py`.

The replacement dashboard references `session['user']` and `alerts`, but the recovered `app.py` stores `session['username']` and renders the dashboard without an `alerts` argument. The supplied original dashboard instead fetches `/api/alerts` in JavaScript and does not require those template variables. Therefore running `setup.sh` would replace the richer existing SOC Sentinel interface with a template that is incompatible with the current Flask route.

## Staging decisions

- Kept `app.py`, `sniffer.py`, `requirements.txt`, `templates/`, and `static/` unchanged.
- Did not include `setup.sh` because it overwrites three existing application files and produces an incompatible dashboard.
- Did not include `fix_db.sh` because it weakens MariaDB root authentication by setting an empty password.
- Did not invent a database schema, credentials, screenshots, or test results.

## Recommended remediation order

1. Recover and document the real MariaDB schema and test data.
2. Consolidate the duplicate sniffers into one configurable capture service.
3. Move Flask and DB secrets to environment variables; use a dedicated least-privilege DB account.
4. Replace plaintext password comparison with a modern password-hashing scheme.
5. Replace dashboard `innerHTML` with safe DOM text insertion.
6. Add CSRF protection, login throttling, and secure session-cookie settings.
7. Make interface selection configurable and default to a safe, explicit lab interface.
8. Add unit tests for packet classification and integration tests for alert persistence/API output.
9. Add reproducible setup instructions and screenshots only after confirming they match the recovered application.
