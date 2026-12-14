# Python Secure Coding Cheat Sheet

## Database access
<!-- meta: cwe=CWE-89 owasp=A03:2021 language=python topic=cheatsheet -->
Use DB-API placeholders (`?` for sqlite3, `%s` for psycopg) and pass parameters as a tuple. SQLAlchemy `text()` must use bound parameters (`:name`). Dynamic identifiers (table / column names) must come from an allow-list, never from the request.
**Fix:** `cursor.execute("SELECT * FROM users WHERE name = ?", (name,))`

## Running external programs
<!-- meta: cwe=CWE-78 owasp=A03:2021 language=python topic=cheatsheet -->
`subprocess.run(["git", "log", ref], check=True)` never invokes a shell. `shell=True`, `os.system` and `os.popen` hand the whole string to `/bin/sh`. If a shell is unavoidable, quote every argument with `shlex.quote`.
**Fix:** `subprocess.run(["ping", "-c", "1", host], shell=False, check=True, timeout=10)`

## Templates in Flask
<!-- meta: cwe=CWE-79 owasp=A03:2021 language=python topic=cheatsheet -->
Jinja2 autoescaping only protects variables passed to a template. Formatting user input into the template source with `render_template_string(f"...{name}...")` turns it into template code (XSS and server-side template injection).
**Fix:** `render_template_string("<p>Hello {{ name }}</p>", name=name)`

## Serialization formats
<!-- meta: cwe=CWE-502 owasp=A08:2021 language=python topic=cheatsheet -->
`pickle.loads`, `marshal.loads`, `shelve` and `yaml.load(..., Loader=yaml.Loader)` can execute code. `json` and `yaml.safe_load` cannot.
**Fix:** `config = yaml.safe_load(stream)`

## Secrets and randomness
<!-- meta: cwe=CWE-330 owasp=A02:2021 language=python topic=cheatsheet -->
Use `secrets.token_urlsafe()` for reset tokens, API keys and session ids. `random` is for simulations only.
**Fix:** `token = secrets.token_urlsafe(32)`

## Password storage
<!-- meta: cwe=CWE-327 owasp=A02:2021 language=python topic=cheatsheet -->
Never store MD5 / SHA-1 / unsalted SHA-256 password hashes. Use `argon2-cffi`, `bcrypt`, or `hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)`.
**Fix:** `hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)`

## Outbound HTTP
<!-- meta: cwe=CWE-918 owasp=A10:2021 language=python topic=cheatsheet -->
Never pass a user-provided URL straight into `requests.get`. Parse it, check the scheme and host against an allow-list, and reject private IP ranges after DNS resolution. Keep `verify=True`.
**Fix:** validate `urllib.parse.urlparse(url).hostname in ALLOWED_HOSTS` before fetching
