# Next.js Specific Vulnerabilities

Hunt for Next.js framework-specific weaknesses.

## Detection Signals

- Next.js framework identified in tech fingerprint
- /_next/ directory responding (Phase 04/05)
- Next.js build artifacts in source code

## Attack Chains to Test

### 1. API Route Abuse

- **Detection**: `/api/` routes discovered in Phase 05
- **Attack**: API routes often lack CORS/CSRF protection; test for direct invocation
- **Evidence**: API route executes without origin/referer checks
- **Impact**: CSRF attacks, cross-origin data exfil

### 2. Incremental Static Regeneration (ISR) Timing Attack

- **Detection**: ISR cache headers present
- **Attack**: Request same page multiple times to identify revalidate-after timing
- **Evidence**: Stale content served during revalidation window
- **Impact**: Serve stale authenticated content to other users

### 3. Server-Side Rendering (SSR) Injection

- **Detection**: getServerSideProps or getInitialProps used
- **Attack**: Props passed to page components via serialized JSON; if user input flows in, injection possible
- **Evidence**: Arbitrary code execution or XSS via props
- **Impact**: Remote code execution or client-side XSS

### 4. Build Output Exposure

- **Detection**: `/.next/` directory accessible
- **Attack**: Build manifest files, bundle analysis, source maps may be exposed
- **Evidence**: Access to `.next/static/` or sourcemaps
- **Impact**: Source code exposure, bundle structure enumeration

### 5. Environment Variables Leakage

- **Detection**: Next.js environment variables in inline scripts or error pages
- **Attack**: NEXT_PUBLIC_* vars and accidentally-included API keys in HTML
- **Evidence**: Keys visible in page source or build artifacts
- **Impact**: API key exposure, credential leakage

## Questions to Ask

- Are `/api/` routes protected with origin/referer validation?
- Is ISR revalidate-after predictable?
- Are serverSideProps sanitizing user input before rendering?
- Is `.next/` directory publicly accessible?
- Are non-NEXT_PUBLIC_ secrets appearing in client-side code?

## Test Order

1. Test API routes for CORS/CSRF protection bypass
2. Enumerate build artifacts in `.next/`
3. Check for environment variable leakage in HTML/bundles
4. Test SSR props for injection
5. Test ISR cache timing attacks
