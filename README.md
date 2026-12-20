# SOC Investigation Reports

A portfolio of hands-on security investigations covering Linux authentication, Windows endpoint artefacts, and network traffic analysis.

## Navigation

- [Case studies](#case-studies)
- [Approach](#approach)
- [Documentation standards](#documentation-standards)
- [Repository structure](#repository-structure)
- [Disclaimer](#disclaimer)

## Case studies

| Case study | Platform / evidence | Focus | Status |
|---|---|---|---|
| [Brutus](Linux-Investigations/Brutus/README.md) | Linux `auth.log` and `wtmp` | SSH brute-force activity, account creation, privileged access | Documented from completed HTB task results; raw-log validation pending |
| Assistant | Windows PCA artefacts | Suspicious downloads, Rclone execution, collection and cleanup | Planned |
| CincoDeTiburon | PCAPNG | Malicious download, process activity and possible exfiltration | Planned |

### Status legend

- **Planned** — Investigation not yet started.
- **Documented ... validation pending** — Findings transcribed from completed task results; awaiting independent reproduction from raw evidence.
- **Validated** — Findings re-derived and confirmed against raw evidence in this repository.

## Approach

Each report separates directly observed evidence from interpretation. Timestamps retain the timezone specified by the source task. No challenge archives, credentials, private data, or restricted challenge materials are included.

MITRE ATT&CK technique IDs are included where the observed behaviour maps to a published technique; techniques are not asserted without supporting evidence.

## Documentation standards

These reports follow Security Operations Center (SOC) and incident response documentation practice:

- Evidence and interpretation are kept distinct.
- Every finding cites its source and confidence level.
- Timestamps are recorded in the source timezone and are not normalised without note.
- Unvalidated findings are explicitly marked pending verification.
- No challenge archives, credentials, or restricted materials are stored in this repository.

## Repository structure

```text
SOC-Investigation-Reports/
├── README.md                      # Portfolio index, approach, and standards
└── Linux-Investigations/
    └── Brutus/
        ├── README.md              # Brutus investigation report
        └── timeline.md            # Brutus event timeline
```

## Disclaimer

These are educational investigations performed in authorised lab environments. The findings describe the supplied lab scenario and should not be interpreted as analysis of a real production environment.
