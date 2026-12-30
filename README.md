# Threat-Hunting-APT-Sigma-YARA

Caza de amenazas (Blind Eagle / APT-C-36), correlación de telemetría y validación/tuning de reglas Sigma y YARA. Repositorio consolidado de la asignatura **Threat Hunting** (Universidad Mayor) orientado a entrevistas técnicas para roles SOC, Blue Team, DFIR o consultoría.

## Resumen ejecutivo
El repositorio reúne dos entregas complementarias del curso para demostrar tanto el análisis investigativo como la ingeniería de detección:
- **Investigación APT (Examen final):** reconstrucción cronológica en `WS-ING-023` (`jperez`) contrastada con TTP reportadas de Blind Eagle (`APT-C-36`), aplicando criterio estricto de atribución (sin afirmar autoría directa ni exfiltración confirmada sin contenido verificado).
- **Detección y calidad (Trabajo Unidad 4, grupal):** diseño, validación con `sigma-cli` y `yara`, análisis de falsos negativos, *tuning* frente a ruido legítimo y criterios de escalamiento a Incident Response (IR).

## 1. Reconstrucción de secuencia adversaria (Blind Eagle / APT-C-36)
- **Cadena observada:** apertura de `Proyecto_Licitacion_2026.docx` (`WINWORD.EXE`) -> `powershell.exe` oculto (`Invoke-WebRequest` hacia `C:\Users\Public\cache.tmp` y comunicación HTTPS hacia `sync-update.example` / `203.0.113.77`).
- **Identidad y acceso lateral/recursos:** reconocimiento local (`whoami`, `ipconfig /all`, `net use`), uso de `infra_adm` desde `WS-ING-023` (fuera de `ADM-02`) y lectura de archivos en `SRV-FILES-01`.
- **Preparación y volumen:** creación de `proyectos_2026.zip` y conexión HTTPS saliente de `362.410` bytes hacia `203.0.113.77`.
- **Mapeo ATT&CK y límites:** compatibilidad con `T1566`, `T1204`, `T1059.001`, `T1082`, `T1078`, `T1005` y `T1041`, con **atribución no demostrada** y brecha de cobertura en `SRV-APP-02` (actividad legítima contrastada en `WS-RRHH-011` y `Get-Date`).

## 2. Ingeniería, validación y tuning de reglas (Sigma & YARA)
- **Sigma (`process_creation` / Sysmon Event ID 1):** detección de `WINWORD.EXE` lanzando `powershell.exe` con descarga hacia `C:\ProgramData\Update\`; validada con `sigma-cli check` (0 errores) y convertida a Splunk. Se incorporó `filter_legit_intranet` (`selection and not filter_legit_intranet`) para eliminar el falso positivo de `CIBERH\svc_finance` sobre `intranet.ciberh.local`.
- **YARA (`U4_Detect_FIN_REPORT`):** detección estática con `ascii`, `wide`, `nocase` y `all of them` sobre `FIN-REPORT`, `Invoke-WebRequest` y `C:\ProgramData\Update\`, descartando scripts/documentación parciales sin ajustes innecesarios.
- **Limitaciones documentadas:** falso negativo inicial en Sigma ante `pwsh.exe` / `DownloadString`, posible evasión con herramientas alternativas o dominios internos comprometidos, y dependencia de cadenas/rutas en YARA.

```yaml
title: Ejecucion de PowerShell con Descarga Remota desde Microsoft Word
id: 8c4a9e12-5f3b-4d7a-9b21-7e6f0a2c8d14
status: experimental
logsource:
  category: process_creation
  product: windows
  service: sysmon
detection:
  selection_parent:
    EventID: 1
    ParentImage|endswith: '\WINWORD.EXE'
  selection_child:
    Image|endswith: '\powershell.exe'
  selection_args:
    CommandLine|contains:
      - '-WindowStyle Hidden'
      - 'Invoke-WebRequest'
      - '-OutFile'
  condition: selection_parent and selection_child and selection_args
falsepositives:
  - Macros corporativas legitimas de Word que ejecuten PowerShell.
level: high
