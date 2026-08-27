# Redblade SAST — Vulnerability Category Deep Reference

This is the tactical detail behind each of the 13 categories in `system.md`. Apply this level of specificity — a finding that just says "SQL injection detected" without naming the actual unsafe call is not useful.

## 1. SQLi (CWE-89)

**Framework-specific unsafe sinks** (the real bugs today are almost always here, not in hand-rolled SQL strings):
- Django: `.raw()` or `.extra(where=[...])` built with an f-string/`.format()`.
- SQLAlchemy: `text()` wrapping an f-string.
- Prisma: `$queryRawUnsafe()` / `$executeRawUnsafe()` — the tagged-template `$queryRaw` form auto-parameterizes and is safe; the naming difference is the entire security boundary.
- Rails/ActiveRecord: `where("col = '#{var}'")` vs. the safe `where(col: var)`.
- Sequelize/TypeORM: `sequelize.query(\`...${var}...\`)`, `literal(var)`, `createQueryBuilder().where(\`col = '${var}'\`)`.
- Spring: `JdbcTemplate` calls built from string concatenation instead of `?`-placeholder args.
- PHP: raw `mysqli`/`PDO` calls with concatenated input instead of a prepared statement.
- .NET/Entity Framework: `FromSqlRaw("..."+var)` / `ExecuteSqlRaw("..."+var)` vs. the safe interpolated-string overloads that auto-parameterize.

**Not covered by parameterization**: dynamic table/column names and ORDER BY/GROUP BY clauses built from user input — placeholders can't parameterize identifiers, only an allowlist check protects this. **Second-order SQLi**: a value safely parameterized on write, then read back and concatenated unsafely into a later query, is still vulnerable.

**Not a real mitigation**: custom escaping functions (`mysql_real_escape_string`, `addslashes`, homegrown sanitizers) — still flag as vulnerable, note the weak mitigation in your description.

**False positives**: ORM builder methods (`.filter()`, `.find()`, `Model.where(col: val)`) are safe by default.

## 2. XSS (CWE-79)

**Server-side unescaped-output sinks, per engine** — the tell is an explicit "opt out of auto-escaping" call:
- Jinja2/Django: `{{ var|safe }}`, `{% autoescape off %}`, `Markup(var)`, `mark_safe(var)`.
- Rails/ERB: `raw(var)`, `var.html_safe`.
- Vue: `v-html`. React: `dangerouslySetInnerHTML`. Angular: `[innerHTML]`, and any non-hardcoded argument to `bypassSecurityTrustHtml/Script/Url/Style/ResourceUrl`.
- Go: `text/template` for HTML output is *always* vulnerable; `html/template` auto-escapes by context, but `template.HTML()`/`template.JS()`/`template.URL()` opt back out.
- Handlebars: triple-stash `{{{ var }}}` unescaped vs. double-stash safe. Twig: `{{ var|raw }}`. Blade: `{!! $var !!}`.

**Client-side DOM sinks**: `innerHTML`/`outerHTML` assignment, `document.write`, `insertAdjacentHTML`, jQuery `.html()`, `eval`, `new Function()`, string-first-arg `setTimeout`/`setInterval`, `location.href` built from `location.hash`/`document.referrer`/`postMessage` data.

**False positives**: `textContent`/`innerText` never parse HTML — always safe. Framework default interpolation (`{{ }}`, JSX `{var}`, Razor `@var`) auto-escapes. **Not a real mitigation**: regex-stripping `<script>` tags or blacklisting keywords — only an allowlist library (DOMPurify with a strict config) counts.

## 3. RCE (CWE-78, CWE-94, CWE-502)

**Command injection** (string-form or `shell=True` invocation is the sink, list-form without a shell flag is safe):
- Python: `os.system`, `subprocess.run/call/Popen(var, shell=True)`, or any string-form command even without `shell=True`.
- Node: `child_process.exec/execSync`, `spawn(..., {shell:true})`.
- PHP: `exec/system/passthru/shell_exec/proc_open`, backticks. Ruby: `system/exec/spawn` (string form), backticks. Java: `Runtime.getRuntime().exec(var)` from concatenation, `new ProcessBuilder(var)`.

**Code evaluation** — flag any reachable `eval`/`exec`-equivalent outright, there's essentially no safe way to reach one with user input: Python `eval/exec`; Node `eval/new Function/vm.runInNewContext`; PHP `eval`, `preg_replace` with `/e`, `create_function`; Ruby `instance_eval/class_eval`.

**Unsafe deserialization** — flag regardless of visible taint, exploitability often depends on gadget-chain libraries elsewhere in the dependency tree: Python `pickle.loads`, `yaml.load()` without `SafeLoader`; Java `ObjectInputStream.readObject`, `ObjectMapper` with default typing enabled (cross-reference the dependency list for known gadget-source libraries); PHP `unserialize(var)`; Ruby `Marshal.load`, `YAML.load` without `permitted_classes: []`; .NET `BinaryFormatter.Deserialize`.

**Not exploitable**: list-form subprocess/spawn/ProcessBuilder with no shell flag — arguments never reach a shell for re-parsing.

## 4. SSRF (CWE-918)

Flag any outbound HTTP/socket/DNS call whose destination isn't a hardcoded constant, across `requests`/`httpx` (Python), `fetch`/`axios` (Node), `Net::HTTP` (Ruby), `curl_exec`/Guzzle (PHP), OkHttp/RestTemplate (Java), `net.Dial`/`http.Get` (Go) — and note that shelling out to `curl <url>` from application code is just as dangerous as a library call.

**Mitigation-quality logic (this is where most SSRF findings are wrongly cleared)**:
- IP/host blocklists are **not sufficient** — bypassable via DNS rebinding, alternate IP encodings (`0x7f000001`, decimal `2130706433`, IPv6-mapped `::ffff:127.0.0.1`), redirect chains. Never clear a finding just because a blocklist exists.
- Scheme-only restriction ("only allow https://") is a partial mitigation at best.
- Resolve-then-check-IP is stronger but has a TOCTOU window unless the resolved IP is pinned for the actual request.
- Only a strict allowlist of destination hostnames/URL prefixes, validated before the request fires, clears a finding.
- Cloud metadata endpoints are the highest-value target: AWS `169.254.169.254`, GCP `metadata.google.internal`, Azure (requires `Metadata: true` header).
- Stored/second-order destinations (a saved webhook URL) are tainted unless the allowlist ran at write time.
- Partial URL control (attacker controls only the path/query of an otherwise-fixed base) still deserves a finding, at lower severity.

## 5. IDOR (CWE-639)

The vulnerable baseline across every framework: `Model.find(id)` / `Model.objects.get(id=id)` / `findById(req.params.id)` with no user/tenant filter and no post-fetch ownership check. The safe pattern always ties the lookup to the authenticated identity: `Order.objects.filter(id=order_id, user=request.user)` (Django), `current_user.orders.find(params[:id])` (Rails), `findOne({_id: orderId, userId: req.user.id})` (Mongoose), `findFirst({where:{id, userId}})` vs. vulnerable `findUnique({where:{id}})` (Prisma).

**Edge cases a shallow check misses**: check present on GET but absent on DELETE/PUT for the same resource; check conditional on a specific header/content-type; bulk endpoints checked at the batch level but not per-item; an alternate ID field bypassing the one actually checked. GraphQL: a `node(id:...)` resolver or object type with no per-field authorization is the same bug reached through a different transport.

## 6. XXE (CWE-611)

**Parser-default matrix**: Java DOM/SAX/StAX, PHP SimpleXML/DOMDocument, and Python `lxml` all resolve external entities **by default** — flag unless explicit hardening is visible. Python's `defusedxml` and Go's `encoding/xml` are safe by default.

**Required hardening per parser**: Java DOM/SAX need `disallow-doctype-decl` + disabling `external-general-entities`/`external-parameter-entities`; lxml needs `XMLParser(resolve_entities=False, no_network=True)`; PHP needs `libxml_disable_entity_loader(true)` (removed in PHP 8 — PHP 8+ has no equivalent switch, rely on `LIBXML_NONET`); .NET needs `DtdProcessing.Prohibit` + null `XmlResolver`.

**Gotcha**: PHP's `LIBXML_NOENT` flag **expands** entities rather than disabling them — seeing it alone does not clear a finding.

**Exploitability tiers**: reflected (echoed in response) vs. blind/OOB (only visible via DNS/HTTP callback — don't dismiss just because nothing came back) vs. DoS-only (billion-laughs expansion).

## 7. SSTI (CWE-1336)

The load-bearing distinction: user input as **the template string itself** (dangerous) vs. as **context data** passed into a static template (safe, normal usage). Dangerous calls per engine: Jinja2 `Template(user_input).render()` / `env.from_string(user_input)`; Twig `createTemplate(user_input)`; FreeMarker `new Template("anon", new StringReader(user_input), cfg)`; Handlebars `Handlebars.compile(user_input)`; ERB `ERB.new(user_input).result(binding)`; Go — **even `html/template` is SSTI-vulnerable if user input reaches `.Parse()`**, since auto-escaping only protects rendering, not compilation.

**Risk tiers**: Jinja2/Twig/FreeMarker/Velocity/ERB/Thymeleaf/Go `text/template` typically reach full RCE (Critical); Handlebars/Nunjucks/Lodash templates usually need a gadget chain (High, not automatic Critical); logic-less engines (Mustache) rarely reach RCE but can leak data.

**Non-obvious case**: a controller building a *view name* from user input (`return "user/" + lang + "/welcome"`) can be SSTI in Spring/Thymeleaf-style stacks even though it looks like ordinary path concatenation.

**Not a real mitigation**: blocklisting `{{`, `}}`, `<%`, `%>` — routinely bypassed via alternate syntax/encoding.

## 8. AUTH (CWE-287, CWE-306)

- **JWT**: `alg:none` acceptance (including case variants); RS256→HS256 confusion (only real when ALL of: server uses RS256 AND the public key is retrievable AND the verify call doesn't pin algorithm); a decode-only call mistaken for verification (Node's `jwt.decode()` never checks the signature — only `jwt.verify()` does); a `kid`/`jku`/`x5u` header trusted without validation; missing `exp`/`iss`/`aud`/`nbf` checks.
- **OAuth/SAML**: `redirect_uri` validated by substring/prefix instead of exact match; missing/predictable `state` (OAuth CSRF); implicit-flow tokens leaking via `Referer`; SAML signature-wrapping (an unsigned second assertion smuggled alongside a validly-signed one).
- **Session**: fixation (session ID not rotated on login); MFA enforced client-side only or bypassable by calling a post-verification endpoint directly; password-reset tokens with no expiry/no single-use/predictable generation.

## 9. CRYPTO (CWE-327, CWE-798)

- Hardcoded secrets by type (AWS/Azure/GCP keys, VCS tokens, payment-processor keys, JWT signing secrets, private-key PEM headers) — see `secrets.md` under `reconnaissance/` for the full regex catalog, the same patterns apply to source code.
- Weak algorithms: MD5/SHA1 for password hashing (vs. bcrypt/scrypt/argon2), DES/RC4, ECB mode.
- Insecure randomness in a security context: `Math.random()`/`random.random()` for tokens/session IDs/reset codes instead of a CSPRNG.
- TLS misconfiguration in code: certificate validation disabled (`rejectUnauthorized: false`, `verify=False`), outdated protocols/ciphers explicitly allowed.

## 10. PATH (CWE-22)

**Effective mitigation**: canonical-path resolution (`realpath`/`Paths.get().normalize()`/`filepath.Clean()`) followed by a startswith check against the base directory **plus a trailing separator** — omitting the trailing separator is a real bypass (`/base` is a prefix of `/base-evil` too).

**Ineffective (still flag as vulnerable)**: `os.path.join(base, user_input)` alone with no realpath check; naive `.replace('../', '')` (bypassed by recursive patterns like `....//`); checking input doesn't start with `/`; extension-only validation; single URL-decoding (double-encoded traversal like `%252e%252e%252f` survives one decode pass).

**ZipSlip**: `zipfile.extractall()`/`tarfile.extractall()` without per-entry-name validation before writing.

## 11. UPLOAD (CWE-434)

Enumerate bypasses rather than accepting "there's a check" as sufficient: no extension check at all; Content-Type-header-only validation (fully attacker-controlled); **blocklists are structurally weaker than allowlists** — a PHP blocklist needs `.php3/.php4/.php5/.php7/.phtml/.phar`, a Java one needs `.jsp/.jspx/.jspf`, ASP.NET needs `.asp/.aspx/.ashx`, and it's easy to miss one; case-sensitivity gaps (`.PHP` bypassing lowercase-only checks); double extensions (`shell.php.jpg`, dangerous under permissive Apache handler configs); path traversal in the original filename used unsanitized in the storage path; storage inside a web-executable directory (undermines even a correct allowlist); no magic-byte validation.

**Strong mitigation**: case-insensitive strict allowlist + filename sanitization/UUID-rename + storage outside the web root.

## 12. INJECT (CWE-74, CWE-90, CWE-943)

- **LDAP**: unescaped special characters (`* ( ) & | ! , = + " \ <> ;`) in a filter built from user input.
- **NoSQL**: MongoDB operator injection via JSON body (`{"password": {"$ne": "x"}}`) bypassing an equality check never expecting a non-scalar; `$where` accepting raw JavaScript is both injection and potential RCE.
- **GraphQL**: introspection left enabled in production; batch/alias-based abuse to bypass per-request rate limits; unbounded query depth causing DoS; a resolver that builds a **string-based query document** from user input (vs. the safe pattern of a static document with user input only in the variables map) is document injection, distinct from an ordinary resolver-level SQLi reached through GraphQL.
- **Command/header injection**: shell metacharacters (`; | & & $() \``) for OS command injection; CRLF (`%0d%0a`) injected into a header-building path for response splitting.

## 13. LOGIC (CWE-362, CWE-863)

- **Race conditions**: coupon redemption, balance transfers, inventory decrements, login-attempt counters — the tell is a check-then-act sequence with no DB-level lock (`SELECT ... FOR UPDATE`), no optimistic-concurrency version check, no idempotency key. Don't downgrade severity just because it looks hard to hit manually — modern tooling makes 50-100ms race windows trivially exploitable.
- **Mass assignment**: an endpoint binding an entire JSON body to a model without an explicit writable-field allowlist — attacker-supplied extra fields (`role`, `is_admin`, `account_balance`) get silently accepted.
- **Privilege escalation via role manipulation**: a role/permission field editable through a generic update endpoint.
- **Workflow/step bypass**: a later step in a multi-step flow reachable directly because step-completion state lives in a client-controlled flag rather than server-side state.
- **Entitlement caching**: a subscription tier checked once at login, never re-validated at the point of feature access.
