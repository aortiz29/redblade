# Redblade — Orquestador modular, Paso 1

Base del contrato de módulo + módulo nativo (infra-scan existente, envuelto).
**No** se tocó la lógica de escaneo. Strix, daemons, clasificador, ledger-gate y
gate quedan para pasos siguientes.

## 1. Cómo está hecho el infra-scan actual (leído, no modificado)

Flujo real: **form/CLI → orquestador → BasePhase.execute() (guardrail) →
InfraScanPhase.run() (MCP a Kali) → LLM analiza → findings + reporte .md + raw JSON**.

Entry points y funciones clave:

| Pieza | Archivo:líneas | Qué hace |
|---|---|---|
| Lanzamiento CLI | `redblade/cli.py:109-123` | arma `PipelineOrchestrator(target, source, phases=[...])` y `.run()` |
| Lanzamiento Web | `redblade/web/server.py:106-113` | igual, en un thread de fondo con bridges de UI |
| Orquestador | `redblade/orchestrator/pipeline.py:95-137` | por cada fase: `importlib` → instancia `phase_class(target, source, output_dir, config)` → `phase.execute()`; crea `Ledger` + `scan_id` y los mete en `config` |
| Base de fase | `redblade/phases/base.py:33-76` | `execute()`: inicia guardrail, `authorize_phase()`, llama `run()`, escribe el reporte `.md` |
| `add_finding` | `redblade/phases/base.py:96-113` | acumula dicts `{title, severity(UPPER), description, location, evidence, remediation}` en `self.findings` |
| **Infra-scan** | `redblade/phases/infra_scan.py:27-149` | el scan en sí (ver abajo) |
| MCP a Kali | `redblade/mcp/kali_client.py:91-131` | `execute(tool, params)`: si `connected` → `POST /execute`; si no → exporta comando. `/health` en `:75-89` |
| LLM + costo | `redblade/core/llm_client.py:149-228` | `analyze()` (api/manual/local/hybrid), `_log_usage()` escribe al ledger; `parse_findings_from_response()` en `:384-429` |
| Medidor costo | `redblade/core/ledger.py:150-164, 251-273` | `log_api_call()` (tokens+costo), `get_cost_summary(scan_id)` → `{total_cost_usd, total_tokens_in/out, total_calls}` |
| Config Kali | `redblade/config.py:153-155` | `KALI_MCP_HOST` / `KALI_MCP_PORT` (default 3000), desde `.env` |

Qué hace `InfraScanPhase.run()` concretamente:
1. Normaliza el target: si viene URL, saca el host para nmap (`infra_scan.py:37-41`).
2. Instancia `KaliMCPClient` (`:44`), que al construirse chequea `/health`.
3. Corre **nuclei** (`:54-63`) y **nmap** (`:66-75`) vía `kali.execute(...)`; guarda
   `scan_results["nuclei"|"nmap"] = {success, output, error}`.
4. BloodHound: `pass` (TODO en el código original, `:77-81`).
5. Exporta comandos (`:84`).
6. LLM `analyze()` sobre los outputs (`:115-121`), parsea findings
   (`:126-137`) → `self.add_finding(...)`.
7. Guarda crudo en `09-infra-scan-raw.json` (`:143-147`).

## 2. Cómo se mapeó cada canal del contrato

El `NativeModule` (`redblade/orchestrator/modules/native.py`) corre esa misma fase
sin reescribirla (la instancia y la `execute()` en un thread) y mapea:

| Canal del contrato | De dónde sale | Dónde |
|---|---|---|
| `ModuleResult.findings` | `phase.findings` (los dicts del LLM) → `Finding` con `severity_source="llm_asserted"` | `native.py:_to_finding` |
| `Finding.raw_ref` | apunta al Artifact combinado `native-kali:infra-scan-raw` | `native.py:collect` |
| `ModuleResult.raw_artifacts` | `09-infra-scan-raw.json` (combinado) + stdout verbatim por tool en `<out>/native-kali/raw/<tool>.txt` | `native.py:_build_artifacts` |
| `ModuleResult.leads` | reglas deterministas v1 sobre el stdout de nmap/nuclei | `native.py:_build_leads` |
| `ModuleResult.completion_reason` | estado del thread + `scan_results` | `native.py:_completion_reason` |
| `ModuleResult.cost` | `ledger.get_cost_summary(scan_id)` → `{usd, tokens}` | `native.py:_build_cost` |

Notas de diseño:
- **`orchestrator.py` → paquete `orchestrator/`.** No podían coexistir el archivo y
  el paquete del mismo nombre. Moví el código **verbatim** a
  `orchestrator/pipeline.py` (idéntico a git HEAD) y `orchestrator/__init__.py`
  re-exporta `PipelineOrchestrator`, así `from redblade.orchestrator import
  PipelineOrchestrator` (cli.py y web/server.py) sigue funcionando y **el demo de
  la UI no cambia**.
- **Severidad siempre `llm_asserted`**: el infra-scan no calcula CVSS; la severidad
  la afirma el LLM. (Un módulo que compute CVSS pondría `computed_cvss`.)
- **`cvss=None`** siempre; `cwe`/`cve`/`category→vulnclass` solo si el LLM los
  incluyó en el finding.
- **Preflight desacoplado del boot**: el motor/UI arrancan siempre. `preflight([...])`
  solo chequea los `requires_services` de los módulos **encendidos** en ese job.
  Para `kali_mcp` hace `GET http://KALI_MCP_HOST:KALI_MCP_PORT/health` (del `.env`).
- **Costo**: solo hay número real en modo `api` (es cuando el ledger registra
  llamadas). En `manual`/`hybrid`-sin-key → `{usd: None, tokens: None}`.

## 3. Archivos nuevos

```
redblade/orchestrator/__init__.py          # re-export PipelineOrchestrator + contrato
redblade/orchestrator/pipeline.py          # (movido verbatim desde orchestrator.py)
redblade/orchestrator/contract.py          # dataclasses del contrato
redblade/orchestrator/module.py            # interfaz abstracta Module (submit/poll/collect)
redblade/orchestrator/preflight.py         # preflight(enabled_modules) -> PreflightResult
redblade/orchestrator/modules/__init__.py
redblade/orchestrator/modules/native.py    # NativeModule (envuelve InfraScanPhase)
redblade/orchestrator/harness.py           # CLI de prueba -> ModuleResult en JSON
```

## 4. Cómo correrlo (lo corrés vos — necesita tu red/venv/MCP)

```bash
python -m redblade.orchestrator.harness --target 192.168.100.21 --kind ip --authorize --json-out result.json
```

- `--authorize` (alias `--yes`) **pre-concede** el guardrail Nivel-2 de la fase
  para correr headless. Es **explícito y nunca default**: el guardrail existe por
  una razón. Sin el flag, la fase queda bloqueada y el resultado vuelve con
  `completion_reason="not_authorized"` (no `failed`).
- Corre `preflight` primero; si el MCP de Kali no responde, aborta con error claro
  y **no** escanea. (`--skip-preflight` para saltarlo en debug.)
- El JSON del `ModuleResult` va a stdout; los logs a stderr.
- Exit codes: **0** completed, **3** not_authorized (bloqueado, no es fallo),
  **1** cualquier otro.

### Autorización: cómo funciona y qué elegí

- `web/bridge.py` (`WebGuardrailBridge.request_phase_approval(phase_name, level)`)
  es el puente que el guardrail (`core/guardrails.py:85-96`) usa para pedir la
  aprobación de una fase: en la web espera el click del browser y devuelve
  `True/False`. El harness replica ese grant con un bridge mínimo
  (`_PreAuthorizedGuardrailBridge` en `native.py`) que devuelve `True` al instante
  (= el humano pre-autorizó).
- `NativeModule(authorize=True)` inyecta ese bridge en el `config` de la fase
  (`approval_bridge`), igual que la web. Sin `authorize`, no hay bridge y el
  guardrail, en modo no-interactivo, deniega.
- **Representación de "no autorizado":** `completion_reason="not_authorized"`
  (valor nuevo del enum), NO un `status needs_input`. Es un estado terminal limpio
  (la fase completó su ciclo, solo omitió el scan), así que `needs_input` —que
  implica el round-trip interactivo poll→needs_input→approve— no corresponde a este
  paso. Se detecta leyendo `phase.guardrail.phase_authorized`, la decisión real del
  guardrail. En `poll()` sale como `status="done"` + `completion_reason="not_authorized"`.

Validación ya hecha (sin correr scans ni tocar red): `py_compile` de todo, el shim
de compatibilidad (`PipelineOrchestrator` importa OK), serialización JSON del
contrato con enums como string, e import limpio del `NativeModule` + lógica de
`preflight`.

## 5. TODOs (lo que queda para iterar)

**Reglas de leads v2.1** (`native.py`) — leads por AMBIGÜEDAD, sobre output
ESTRUCTURADO (nmap `-oX`, nuclei `-jsonl`), nunca por mismatch contra tabla.

Dos canales de lead, con filosofías distintas:

- **Ambigüedad de nmap** (`_leads_from_ports`) — ¿se puede *identificar* el
  servicio? Reglas: 1) servicio no identificado (sin name/unknown/product
  vacío), 2) versión desconocida (product sin version), 3) versión imprecisa
  (rango/wildcard), 4) puerto open|filtered o tcpwrapped. Colapsa el mismo
  product en varios puertos a uno; si una instancia tiene versión pinned,
  suprime las imprecisas. **NO se dedupean contra findings** (Fix 3): la
  identificabilidad es un concern ortogonal al vuln — Postfix:25 sin versión
  sigue siendo lead aunque :25 tenga findings.
- **Exposición de nuclei** (`_leads_from_nuclei_jsonl`) — un hit se promueve a
  lead **solo** si el template es de information-disclosure / exposure / archivo
  expuesto (`_is_exposure_hit`: tag en `{exposure,disclosure,config,backup,files}`
  o el keyword en el template-id; todo `*-detect` excluido de entrada) (Fix 1).
  La severidad ya no importa: la corrida `info,unknown` está llena de detección y
  de higiene de headers/methods que NO son hilos para tirar. Dedup contra
  findings por **host:puerto canónico** (`_canonical_hostport`: http→:80,
  https→:443, `:port` explícito se mantiene), pero **se exime la exposición
  path-specific** (Fix 2): un path real como `/manual/style/build.properties`
  apunta a un archivo puntual que el finding de puerto puede no cubrir, así que
  sobrevive aunque :80 tenga findings; solo los hits host/puerto-level se
  dedupean.

Coverage (puertos cerrados, volumen de hits nuclei) va en
`ModuleResult.coverage`, **no** en `leads[]`.

Validado contra la corrida real de Symfonos (192.168.100.21): de **6 leads
(5 ruido)** a **2 leads** reales — `Postfix:25` unknown-version + `build-properties`
exposure; `apache-detect`/`waf-detect`/`netbios-udp-detect`/`options-method`/
`http-missing-security-headers` desaparecen.

TODOs que quedan de leads v2:
- El dedup host+puerto contra findings es heurístico (parsea puertos del texto del
  finding); un `location` estructurado en Finding lo haría exacto.
- `coverage.nuclei_template_errors` y `coverage.nuclei_version` quedan en `None`:
  necesitan que el MCP devuelva **stderr** (hoy devuelve solo stdout).
- El MCP trunca el output a 50KB; XML/JSONL muy grandes se pueden cortar.
- Doble corrida de nmap/nuclei (texto para el LLM + estructurado para leads)
  porque el MCP solo devuelve stdout; se podría unificar si el MCP devolviera
  archivos.

**Otros:**
- `Finding.raw_ref` apunta al artifact combinado, no al tool exacto (nuclei vs nmap)
  que originó cada finding. Falta atribución por-tool.
- `hints` se pasan al módulo y al config de la fase, pero **infra_scan aún no los
  consume** (`native.py:submit`, config `"hints"`).
- `completion_reason` nunca emite `budget_exhausted`/`timeout`: el nativo tiene
  `cost_control="none"`. Hook listo en `_completion_reason` para cuando el loop LLM
  tenga tope de costo/tiempo.
- `reproduction` queda `None` (el infra-scan no produce pasos de reproducción
  estructurados).
```
