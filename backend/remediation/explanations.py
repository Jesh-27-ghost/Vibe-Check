"""Plain-English, jargon-free remediation explanations for VibeCheck.

Provides deterministic, rule-specific explanations in everyday language for
vibe-coders and developers, with optional LLM enrichment when AI mode is active.
"""

from typing import Dict, Optional

from backend.app.schemas.finding import Finding


_RULE_EXPLANATIONS: Dict[str, Dict[str, str]] = {
    "VIBE-SEC-KEY": {
        "what": "You left a real-looking API key or access token written directly inside your source code.",
        "why": "Anyone who sees your repository, client bundle, or error logs can copy that key and use your paid account or private data.",
        "how_patched": "We moved the secret out of your code and replaced it with an environment variable lookup so the key stays safely in your server config.",
        "how_advisory": "Move the key into a `.env` file or secret manager, read it via environment variables (`os.getenv` / `process.env`), and rotate the exposed key.",
    },
    "VIBE-SEC-CRED": {
        "what": "A password or client secret is hardcoded directly in your code instead of being loaded securely at runtime.",
        "why": "If your code is shared or leaked, attackers can immediately log in or impersonate your app.",
        "how_patched": "We replaced the hardcoded secret string with an environment variable lookup (`os.getenv` / `process.env`) so credentials are never stored in code.",
        "how_advisory": "Remove the hardcoded password from source files, load it from environment variables at runtime, and change the exposed password.",
    },
    "VIBE-SEC-PRIVKEY": {
        "what": "A private cryptographic key block (like an SSH or SSL private key) is embedded inside your project files.",
        "why": "Anyone with access to this file can decrypt your traffic, forge signatures, or access servers that trust this key.",
        "how_patched": "We removed the inline private key from source code in the sandbox; be sure to load it from a protected file path or secret vault.",
        "how_advisory": "Delete the private key from your repository, revoke/regenerate it, and load the new key from a secure secret manager or restricted host path.",
    },
    "VIBE-JS-EVAL": {
        "what": "Your JavaScript code uses `eval()`, which turns any text string into live executable code.",
        "why": "If any user input reaches `eval()`, an attacker can run arbitrary JavaScript in your user's browser or on your server.",
        "how_patched": "We replaced `eval(...)` with `JSON.parse(...)` so the input is parsed strictly as data and can never execute code.",
        "how_advisory": "Replace `eval()` with `JSON.parse()` for data, or use a safe explicit function/lookup table instead of evaluating strings.",
    },
    "VIBE-JS-INNERHTML": {
        "what": "Your code writes text directly into `.innerHTML`, which tells the browser to render it as live HTML and scripts.",
        "why": "If a user types `<script>` or malicious HTML into that field, it can run inside other users' browsers and steal their sessions (XSS).",
        "how_patched": "We switched `.innerHTML` to `.textContent`, which displays the exact text safely without ever running HTML or scripts.",
        "how_advisory": "Use `.textContent` or `.innerText` for plain text, or sanitize HTML with a trusted library like DOMPurify before rendering.",
    },
    "VIBE-JS-NEWFUNC": {
        "what": "Your code builds and runs JavaScript from a text string using `new Function(...)`.",
        "why": "Just like `eval()`, passing untrusted text into `new Function()` lets attackers execute their own code inside your app.",
        "how_patched": "Review and replace dynamic `new Function()` calls with standard typed functions or safe JSON parsing.",
        "how_advisory": "Replace `new Function(...)` with regular functions, switch statements, or `JSON.parse()` depending on what data you are handling.",
    },
    "VIBE-INJ-SQL": {
        "what": "Your code pastes user input directly into a database SQL query string using f-strings or `+` concatenation.",
        "why": "An attacker can type special SQL characters into a search box or form to read, alter, or delete your entire database.",
        "how_patched": "We converted the query to use parameterized placeholders (`%s` / `?`) so user input is treated strictly as plain data, never as SQL commands.",
        "how_advisory": "Use parameterized queries (`cursor.execute(sql, (param,))` or your ORM's query builder) instead of building SQL strings with user input.",
    },
    "VIBE-PY-AST-SQLI": {
        "what": "Your Python code builds a database query using string formatting or f-strings with variables mixed in.",
        "why": "Someone could craft input that breaks out of your query and steals or wipes records from your database.",
        "how_patched": "We rewrote `execute(...)` to use a parameterized query tuple so the database engine keeps your SQL command separate from user data.",
        "how_advisory": "Pass SQL parameters as a separate tuple/list argument to `execute()` instead of interpolating variables into the SQL string.",
    },
    "VIBE-INJ-SHELL": {
        "what": "Your code runs a terminal/shell command with `shell=True` or string interpolation.",
        "why": "If a user controls part of that string (like a filename), they can chain extra commands with `;` or `&&` and take over your server.",
        "how_patched": "We switched the command to a safe argument list with `shell=False` so the OS runs only the exact program you intended.",
        "how_advisory": "Pass command arguments as a Python list (`subprocess.run([cmd, arg], shell=False)`) and never pass user input into a shell string.",
    },
    "VIBE-PY-AST-CMDI": {
        "what": "Your Python code launches a system command through a shell (`shell=True`) or dynamic execution helper.",
        "why": "Attackers can inject extra shell commands into arguments to read files, install malware, or crash your server.",
        "how_patched": "We converted the `subprocess` call into a safe list of arguments with `shell=False` so special shell characters are neutralized.",
        "how_advisory": "Use `subprocess.run([...], shell=False)` with an explicit list of strings, or use built-in Python libraries instead of shelling out.",
    },
    "VIBE-INJ-DYNAMIC": {
        "what": "Your Python code uses `eval()` or `exec()` to run text as live Python code.",
        "why": "If any external input reaches `eval()` or `exec()`, an attacker can run arbitrary Python commands on your machine.",
        "how_patched": "Replace dynamic `eval()`/`exec()` with `ast.literal_eval()` or `json.loads()` so only safe data is parsed.",
        "how_advisory": "Swap `eval()`/`exec()` for `json.loads()` or `ast.literal_eval()` when reading structured data.",
    },
    "VIBE-PY-AST-DESER": {
        "what": "Your Python code loads untrusted data using an unsafe deserializer like `yaml.load()` or `pickle`.",
        "why": "Loading a crafted file with an unsafe deserializer can immediately execute attacker code on your server.",
        "how_patched": "We replaced `yaml.load(...)` with `yaml.safe_load(...)`, which only reads plain data types and blocks code execution.",
        "how_advisory": "Use `yaml.safe_load()` or `json.loads()` instead of `yaml.load()`, `pickle.loads()`, or `marshal.loads()` on untrusted data.",
    },
    "VIBE-FE-INLINE": {
        "what": "Your HTML uses inline event attributes like `onclick=\"...\"` directly inside tags.",
        "why": "Inline scripts make it much harder to lock down your site with Content Security Policy (CSP) and increase XSS risks.",
        "how_patched": "Move inline handlers into an external JS file using `element.addEventListener(...)`.",
        "how_advisory": "Replace `onclick=\"...\"` attributes in HTML with `addEventListener()` calls in your JavaScript module.",
    },
    "VIBE-FE-DANGEROUS-HTML": {
        "what": "Your React/frontend component uses `dangerouslySetInnerHTML` to inject raw HTML.",
        "why": "If any user-supplied content enters that HTML block, attackers can run malicious scripts inside other users' browsers.",
        "how_patched": "Render plain text via JSX `{value}` or sanitize the HTML string with DOMPurify before passing it in.",
        "how_advisory": "Avoid `dangerouslySetInnerHTML` where possible, or sanitize the string with DOMPurify right before rendering.",
    },
    "VIBE-FE-HTTP-RESOURCE": {
        "what": "Your code connects to a remote URL over unencrypted `http://` instead of `https://`.",
        "why": "Anyone on the same Wi-Fi or network path can spy on or tamper with the data sent over plain `http://`.",
        "how_patched": "We upgraded the `http://` URL to `https://` so traffic is encrypted in transit.",
        "how_advisory": "Change `http://` URLs to `https://` for all external APIs, scripts, and assets.",
    },
    "VIBE-CFG-TLS": {
        "what": "Your code disables SSL/TLS certificate verification (`verify=False`).",
        "why": "Turning off certificate checks lets an attacker intercept and fake HTTPS connections (man-in-the-middle attack).",
        "how_patched": "We changed `verify=False` to `verify=True` so your app checks that remote servers are genuinely who they claim to be.",
        "how_advisory": "Set `verify=True` (or remove `verify=False`) so TLS certificates are always validated.",
    },
    "VIBE-CFG-DEBUG": {
        "what": "Debug mode (`debug=True`) is turned on in your application configuration.",
        "why": "Debug mode often exposes interactive error pages, stack traces, and internal variables to anyone who triggers a crash.",
        "how_patched": "We switched `debug=True` to `debug=False` so sensitive error details stay hidden in production.",
        "how_advisory": "Set `debug=False` by default and only enable debug mode via a local-only environment variable.",
    },
    "VIBE-CFG-CORS": {
        "what": "Your server allows any website (`*`) to make credentialed requests to your API.",
        "why": "A malicious website visited by your logged-in user could silently make requests to your API using their browser session.",
        "how_patched": "We replaced the wildcard `*` origin with an explicit trusted origin placeholder (`https://app.example.com`).",
        "how_advisory": "Replace `*` in your CORS `allow_origins` list with the exact frontend domain(s) you trust.",
    },
    "VIBE-CFG-COOKIE": {
        "what": "A session or auth cookie is configured without `Secure` or `HttpOnly` protections.",
        "why": "Without `HttpOnly`, JavaScript can steal the cookie; without `Secure`, it can leak over unencrypted HTTP.",
        "how_patched": "Enable `Secure=True` and `HttpOnly=True` on sensitive cookies so browsers protect them from scripts and plain HTTP.",
        "how_advisory": "Set `secure=True`, `httponly=True`, and `samesite='lax'` (or `'strict'`) when creating session cookies.",
    },
}


def get_plain_explanation(
    finding: Finding,
    *,
    patchable: bool = False,
    patched: bool = False,
) -> Dict[str, str]:
    """Return plain-English 3-part explanation for any finding.

    Keys returned:
    - plain_what_was_wrong
    - plain_why_it_matters
    - plain_how_we_fixed_it
    """
    rid = (finding.rule_id or "").upper()
    tpl = _RULE_EXPLANATIONS.get(rid)
    if tpl:
        how = tpl["how_patched"] if (patched or patchable) else tpl["how_advisory"]
        return {
            "plain_what_was_wrong": tpl["what"],
            "plain_why_it_matters": tpl["why"],
            "plain_how_we_fixed_it": how,
        }

    # Generic fallback for LLM-discovered or custom rules
    title = finding.title or "Security issue"
    rec = (finding.recommendation or "").strip()
    impact = (finding.impact or "").strip()
    what = (
        f"VibeCheck flagged \"{title}\" in `{finding.location.file_path}` "
        f"at line {finding.location.line_start or 1}."
    )
    why = impact or (
        "Leaving this pattern unfixed can expose user data, leak credentials, "
        "or allow unexpected behavior when untrusted input reaches this code."
    )
    if patched:
        how = rec or "We applied a targeted sandbox patch to replace the unsafe pattern and verified it with a rescan."
    else:
        how = rec or "Update this code to validate untrusted inputs and use safe library defaults, then run a verification rescan."

    return {
        "plain_what_was_wrong": what,
        "plain_why_it_matters": why,
        "plain_how_we_fixed_it": how,
    }
