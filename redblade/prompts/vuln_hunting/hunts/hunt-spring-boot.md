# Spring Boot Specific Vulnerabilities

Hunt for Spring Boot framework-specific attack surfaces.

## Detection Signals

- Spring Boot framework identified in tech fingerprint
- Actuator endpoints responding (Phase 04/05)
- Spring Security configuration visible in source code

## Attack Chains to Test

### 1. Actuator Endpoint Exposure

- **Detection**: /actuator, /actuator/health, /actuator/metrics endpoints respond
- **Attack**: Access sensitive actuator endpoints (/actuator/beans, /actuator/env, /actuator/configprops)
- **Evidence**: Actuator endpoints return environment variables, bean definitions, or Spring properties
- **Impact**: Extract secrets, database credentials, API keys from environment

### 2. SpEL Injection (Spring Expression Language)

- **Detection**: Dynamic expression evaluation in templates or code
- **Attack**: Inject SpEL payloads like `T(java.lang.Runtime).getRuntime().exec('id')`
- **Evidence**: Command execution output in response or observable side effects
- **Impact**: Remote code execution

### 3. Expression Language Injection in Other Frameworks

- **Detection**: EL expressions used in JSP/thymeleaf templates
- **Attack**: Inject expressions that invoke Java methods
- **Evidence**: Code execution observed
- **Impact**: Remote code execution

### 4. Default Credentials

- **Detection**: Actuator or H2 console responding without auth
- **Attack**: Default Spring Boot security properties not overridden
- **Evidence**: Unauthorized access to protected endpoints
- **Impact**: Information disclosure, database access

### 5. Mass Assignment / Property Binding

- **Detection**: Spring MVC endpoints accepting user input bound to entity objects
- **Attack**: Bind to hidden fields (is_admin, role, created_by)
- **Evidence**: User can modify fields they shouldn't control
- **Impact**: Privilege escalation, data tampering

## Questions to Ask

- Are /actuator endpoints protected? Can you access /actuator/env to read secrets?
- Is there any user-controlled input fed into SpEL evaluation?
- Do Spring MVC endpoints use wildcard @RequestParam binding?
- Is H2 console (in-memory database UI) exposed?
- Are default Spring Security credentials (user:password) still active?

## Test Order

1. Probe /actuator endpoints for existence and auth bypass
2. Test /actuator/env, /actuator/configprops for secret extraction
3. Scan for SpEL injection points in user input
4. Test mass assignment on entity binding endpoints
5. Test H2 console access if detected
