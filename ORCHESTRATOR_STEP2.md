# Orquestador — Step 2: `PhaseModule` genérico

Generalización del módulo nativo: hoy `modules/native.py` envolvía SOLO
`InfraScanPhase`. Ahora un único `PhaseModule(phase_class, …)` envuelve CUALQUIER
`BasePhase` bajo el contrato, y las 11 fases quedan disponibles como módulos para
que el clasificador tenga a dónde rutear. La lógica de las fases NO se reescribió;
se envuelve.

## 1. Diseño del `PhaseModule`

`redblade/orchestrator/modules/phase_module.py`

- **submit/poll/collect idénticos al nativo**, pero genéricos:
  - `submit`: corre `phase.execute()` en un thread; arma el `output_dir` por target
    (`<output_root>/<safe(target)>`), el ledger (reusa el compartido o crea uno),
    y el `config` (`llm_mode`, `guardrail_level`, `interactive=False`, `ledger`,
    `scan_id`, `hints`) + `extractor.submit_config()` + el `approval_bridge` si
    `authorize`. Mantiene el flag `--authorize` y el `_PreAuthorizedGuardrailBridge`.
  - `collect`: `extractor.load()` (lee el output estructurado 1 vez) → artifacts →
    findings (`phase.findings` → `Finding`, `severity_source="llm_asserted"`) →
    leads → coverage → completion → cost.
  - `poll`: genérico (report escrito + findings hasta ahora).
- **completion_reason** (misma lógica ya resuelta): `exception → failed`;
  guardrail no autorizado → `not_authorized`; si corrió y está autorizado →
  `completed`, salvo que el extractor lo baje a `failed` (infra: sin
  `scan_results` o una tool primaria falló). El default inerte nunca lo baja → una
  fase que corrió es `completed` aunque tenga 0 findings.
- **cost**: `ledger.get_cost_summary(scan_id)`.
- **leads = HOOK pluggable por fase** (`PhaseLeadExtractor`). Default inerte =
  sin config extra, sin artifacts, sin leads (`[]`), sin coverage, completion sin
  tocar. Una fase enriquece su comportamiento con una subclase.

`redblade/orchestrator/modules/lead_extractors/`
- `base.py` — `PhaseLeadExtractor` (default inerte).
- `infra_scan.py` — `InfraScanLeadExtractor`: toda la lógica validada de infra-scan
  movida **verbatim** (parseo `nmap -oX` / `nuclei -jsonl`, reglas de leads v2.1 +
  dedup, coverage, artifacts por tool, y el refine de completion por tool primaria).

`native-kali = PhaseModule(InfraScanPhase)`: `native.py` quedó como alias delgado
(subclase que fija `InfraScanPhase` + `InfraScanLeadExtractor` + nombre
`native-kali` + `guardrail_level=2`). El harness y la UI no se tocan;
`NativeModule(output_root, llm_mode, ledger, authorize)` conserva su firma.

## 2. ModuleSpec derivado de los flags (NO hardcodeado por fase)

Reglas (`derive_spec`): `requires_source_code → accepts`;
`requires_authorization → requires_approval`; `dual_use → ModuleSpec.dual_use`
(campo nuevo, espeja BasePhase 1:1 — lo consumirán después el gate scope-legal, la
UI y el reporte; `cost_control` sigue `none`, dual_use NO implica un cap falso);
`requires_services=["kali_mcp"]` detectado por import/uso de `KaliMCPClient` (no
listado); `leads_source`/`does_own_recon` derivados de si la fase tiene
lead-extractor. `exec_model="inprocess"` para todas; `kind=native`.

| Fase | accepts | requires_approval | dual_use | requires_services | leads_source | does_own_recon | spec.name |
|------|---------|:---:|:---:|---|:---:|:---:|---|
| endpoint-mapping  | repo, path     | False | False | —          | none   | False | endpoint-mapping |
| static-analysis   | repo, path     | False | False | —          | none   | False | static-analysis |
| fingerprint       | host, ip, url  | False | False | —          | none   | False | fingerprint |
| reconnaissance    | host, ip, url  | False | False | —          | none   | False | reconnaissance |
| api-discovery     | host, ip, url  | True  | False | —          | none   | False | api-discovery |
| threat-modeling   | host, ip, url  | False | False | —          | none   | False | threat-modeling |
| pentest           | host, ip, url  | True  | True  | kali_mcp   | none   | False | pentest |
| vuln-hunting      | host, ip, url  | True  | True  | —          | none   | False | vuln-hunting |
| **infra-scan**    | host, ip, url  | True  | True  | kali_mcp   | **direct** | **True** | **native-kali** |
| exploitation      | host, ip, url  | True  | True  | kali_mcp   | none   | False | exploitation |
| post-exploitation | host, ip, url  | True  | True  | kali_mcp   | none   | False | post-exploitation |

Detección kali por import (no hardcode): pentest, infra-scan, exploitation,
post-exploitation importan `KaliMCPClient` → `kali_mcp`. vuln-hunting es dual_use
pero NO importa el cliente → `requires_services=[]`.

Nota: el spec derivado de infra-scan reproduce el spec viejo de native-kali salvo
dos deltas intencionales y sin impacto en el `ModuleResult`:
`requires_approval` pasó `False→True` (ahora refleja `requires_authorization=True`
de la fase) y el campo nuevo `dual_use=True`.

## 3. Auto-registro de las 11 fases

`registry.build_phase_modules()` arma `{phase_name: PhaseModule}` desde
`config.PHASES`, cada una con su spec derivado. `infra-scan` lleva el extractor de
infra y el nombre histórico `native-kali` (continuidad de ledger/UI); el resto usa
el extractor inerte. Una fase cuya clase no importe (dep opcional) se saltea con
aviso, sin romper el ruteo de las demás.

## 4. Confirmación: Symfonos no cambió (gate de aceptación)

Gate determinista y sin red (`tests/test_phase_module_symfonos.py`), con el
`09-infra-scan-raw.json` grabado de la corrida validada + los 9 findings como
fixture (`tests/fixtures/symfonos/`). Se corrió el código viejo (baseline) y el
nuevo (`PhaseModule`) sobre ESE input fijo: **resultado idéntico**.

- `completion_reason = completed`
- **9 findings** (medium, high, high, high, high, medium, low, high, high),
  `severity_source=llm_asserted`, `source_module=native-kali`
- **2 leads limpios** (byte-idénticos al baseline):
  - `unknown-version` @ `192.168.100.21:25` — *'Postfix smtpd' sin versión precisa*
  - `nuclei-exposure` @ `http://192.168.100.21/manual/style/build.properties` — *build-properties*
- `coverage = {ports_open:5, ports_closed_or_filtered:0, nuclei_structured_hits:28, structured_output_present:True, nuclei_template_errors:None, nuclei_version:None}`
- artifacts: `native-kali:infra-scan-raw` + uno por tool (nuclei, nmap, nmap_xml, nuclei_jsonl)

El `cost ~$0.05` viene del ledger (API) y queda cubierto por el smoke en vivo, no
por este gate (en el fixture `ledger=None` → `cost=None`). El run en vivo contra
Symfonos (`192.168.100.21 --kind ip --authorize`, Kali MCP arriba) sigue siendo un
smoke manual aparte.

### Resultado en el runtime real

Corrido en **Python 3.12.16** (venv reconstruido): **`6 passed`** en
`tests/test_phase_module_symfonos.py` y **`71 passed`** en la suite completa, sin
regresiones. `build_phase_modules()` importa y arma las **11 fases reales** (ninguna
salteada); `_uses_kali` detectó `kali_mcp` por import real en pentest / infra-scan /
exploitation / post-exploitation. `PhaseModule(InfraScanPhase)` y `NativeModule()`
importan y construyen OK.

### Entorno / rebuild

El proyecto pide **Python ≥3.10** (`requires-python` en `pyproject.toml`), pineado
también en `.python-version` (3.12). El `.venv` original había quedado roto (apuntaba
a un Python 3.14 de Homebrew que ya no existe). Para reconstruirlo:

```bash
brew install python@3.12            # si no hay un Python >=3.10
rm -rf .venv
python3.12 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m pip install pytest
.venv/bin/python -m pytest tests/test_phase_module_symfonos.py -v
```

## 5. Qué quedó stub

- **Lead-extractors de las 10 fases no-infra**: usan el `PhaseLeadExtractor`
  inerte → emiten findings + cost pero **sin leads/coverage/artifacts**. Es el
  estado v1 correcto; cada fase suma su extractor después.
- **Mapeo source por kind**: `PhaseModule` arma la fase con `source = target.value`
  (como infra-scan). Las fases `requires_source_code` (repo/path) necesitarán un
  mapeo dedicado de source cuando llegue su extractor.
- **hints**: se pasan al `config` pero las fases todavía no los consumen.
