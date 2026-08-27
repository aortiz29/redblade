# Redblade Reconnaissance — Secret Pattern Reference

Use this catalog when scanning any public artifact (leaked repository, exposed config file, JS/mobile bundle, paste-site content) for credentials. Check most-specific patterns first — a loose generic pattern checked before a specific one will swallow and misclassify the match. Every match must pass the false-positive filter at the end before being reported as a real finding.

## Cloud Provider Credentials
- AWS Access Key ID: `\b(AKIA|ASIA)[0-9A-Z]{16}\b`
- AWS Secret Access Key (labeled): `(?i)aws[_\-]?secret[_\-]?access[_\-]?key['"\s:=]+([A-Za-z0-9/+=]{40})`
- GCP Service Account JSON marker: `"type"\s*:\s*"service_account"`
- Google/GCP API Key: `\bAIza[0-9A-Za-z_\-]{35}\b`
- Google OAuth Client Secret: `GOCSPX-[0-9A-Za-z\-_]{28}`
- Azure Storage Account Key: an 86-character base64-looking value paired with an `AccountKey=` label in a connection string.

## Version Control & CI/CD Tokens
- GitHub classic PAT: `\bghp_[A-Za-z0-9]{36}\b`
- GitHub fine-grained PAT: `\bgithub_pat_[A-Za-z0-9_]{82}\b`
- GitHub OAuth token: `\bgho_[A-Za-z0-9]{36}\b`
- GitLab PAT: `glpat-[0-9A-Za-z\-_]{20}`
- npm token (modern): `\bnpm_[A-Za-z0-9]{36}\b`
- Docker Hub PAT: `\bdckr_pat_[A-Za-z0-9_\-]{27,}\b`

## Communication Platforms
- Slack token: `\bxox[abpors]-[0-9A-Za-z\-]{10,48}\b`
- Slack webhook URL: `https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+`
- Discord bot token: `\b[MN][A-Za-z\d]{23}\.[\w\-]{6}\.[\w\-]{27}\b`
- Telegram bot token: `\b\d{8,10}:[A-Za-z0-9_\-]{35}\b`
- Twilio API Key: `\bSK[0-9a-fA-F]{32}\b` / Account SID: `\bAC[a-f0-9]{32}\b`

## Payment Processors
- Stripe live secret key: `\bsk_live_[0-9A-Za-z]{24,}\b` — note `sk_test_`/publishable `pk_*` are NOT secrets, treat as low/no severity.

## Email & Marketing
- SendGrid API key: `\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b`
- Mailgun key: `\bkey-[0-9a-zA-Z]{32}\b`

## Database Connection Strings
- Generic credentialed connection string (MySQL/Postgres/MongoDB/Redis): `(mysql|postgres(?:ql)?|mongodb|redis)://[^:\s]+:[^@\s]+@[^\s'"]+`

## Authentication Tokens
- JWT (any): `\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`
- Bearer token assignment: `(?i)authorization["'=: ]+bearer\s+[A-Za-z0-9._\-]{20,}`
- Basic auth embedded in a URL: `https?://[^/\s:@]+:[^/\s:@]+@[^/\s]+`
- RSA/EC/OpenSSH/generic private key header: `-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`
- Generic labeled API key/secret: `(?i)(?:api[_\-]?key|apikey|api_secret|access_token|secret[_\-]?token)['"\s:=]+["']([A-Za-z0-9+/=_\-]{24,})["']`

## AI Provider Keys
- Anthropic API key: `\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{93,}\b`
- OpenAI legacy key: `\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b`
- OpenAI project key: `\bsk-proj-[A-Za-z0-9_\-]{40,}T3BlbkFJ[A-Za-z0-9_\-]{40,}\b`
- HuggingFace token: `\bhf_[A-Za-z0-9]{30,}\b`

## Other Services
- Heroku API key (labeled UUID): `(?i)heroku(.{0,20})?api["'=: ]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`
- Firebase Realtime Database URL: `\bhttps?://[a-z0-9\-]+\.firebaseio\.com\b`
- New Relic license key: `\b(?:NRAA|NRAK|NRBR)-[A-F0-9]{27}\b`
- DigitalOcean token: `\bdop_v1_[a-f0-9]{64}\b`
- Sentry DSN: `https://[a-f0-9]+@o[0-9]+\.ingest\.sentry\.io/[0-9]+`
- Atlassian API token: `\bATATT3xFfGF0[A-Za-z0-9_\-]{180,}\b`
- Linear API key: `\blin_api_[A-Za-z0-9]{40}\b`
- ngrok auth token (context-gated — only when the word "ngrok" appears nearby): `\b[12][A-Za-z0-9]{26}_[A-Za-z0-9]{32,}\b`

## False-Positive Filter — Apply Before Reporting Any Match

Never report as a real finding: placeholder values (`"your-api-key-here"`, `"changeme"`, `"xxx"`, `"example"`); an environment-variable *reference* (`process.env.API_KEY`, `os.environ["API_KEY"]` — the variable name, not a literal value); publishable/test-mode keys by design (Stripe `pk_*`, `sk_test_*` — these are meant to be public/low-risk); a bare type/interface declaration with no assigned value; a value that matches a length-based pattern but is actually a hash/checksum, not a credential.

Once a match survives the filter, note in the finding whether you were able to validate it read-only (e.g., a models-list call for an AI provider key, an identity-check call for a cloud credential) — a validated-live secret is a materially different severity than an unvalidated pattern match, and should always be flagged for immediate rotation regardless of whether validation succeeded.
