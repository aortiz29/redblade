# Redblade API Discovery — Fuzzing Wordlists Reference

Reference wordlists used by `ApiEnumerator` for endpoint fuzzing and parameter discovery. This is a data reference, not a prompt — it's read by `core/api_enumerator.py`, not sent to the LLM directly.

## Common REST API Paths

```
/users
/admin
/config
/health
/metrics
/debug
/status
/info
/version
/ping
/login
/register
/logout
/reset
/verify
/upload
/download
/export
/import
/search
/filter
/webhook
/callback
/notify
/internal
/private
/public
/test
/dev
/staging
/v1
/v2
/v3
/api
/rest
/graphql
/ws
```

## Framework-Specific Paths

```
/actuator          (Spring Boot)
/wp-json           (WordPress)
/_next             (Next.js)
/strapi            (Strapi)
/.well-known       (standards — security.txt, openid-configuration, etc.)
```

## Extensions to Try Per Discovered Path

```
.json
.xml
.yaml
.csv
.bak
.old
.orig
```

## Common Parameters for Fuzzing

```
id
user_id
token
api_key
debug
verbose
admin
test
format
callback
redirect
url
file
path
cmd
query
search
sort
order
limit
offset
page
```

## Usage Notes

- Base-path discovery runs first (`/api`, `/api/v1`, `/rest`, etc.) — only paths that respond with a non-404 status are worth fuzzing further.
- Endpoint fuzzing appends each wordlist entry to a discovered base path (`{base_path}/{word}`), not to the bare domain root — fuzzing the root directly produces too much noise from a generic catch-all router.
- Parameter fuzzing is only meaningful once at least one live endpoint is confirmed — parameters are tested as query-string additions to that endpoint, comparing the response with and without the parameter present.
