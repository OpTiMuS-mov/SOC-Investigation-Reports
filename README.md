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
| [SpookyPass](Linux-Investigations/SpookyPass/README.md) | Linux ELF binary (`pass`) | Hardcoded password in compiled binary, reverse engineering | Documented from completed HTB task results and public walkthrough |
| [SSHole](Linux-Investigations/SSHole/README.md) | Linux forensic artefacts | SSH authentication bypass investigation | Completion documented |
| Assistant | Windows PCA artefacts | Suspicious downloads, Rclone execution, collection and cleanup | Documented from raw evidence; validation pending |
| [CincoDeTiburon](Network-Investigations/CincoDeTiburon/README.md) | PCAPNG | Malicious download, process activity and possible exfiltration | Documented from raw PCAPNG analysis; validation pending |
| [FortySeven-2](Windows-Investigations/FortySeven-2/README.md) | Windows malware sample (`DANGER.zip`) | Malware analysis challenge; password-protected sample | Documented from completed HTB task results; raw-sample analysis pending |
| [BFT](Windows-Investigations/BFT/README.md) | NTFS `$MFT` (~307 MB, 171,927 records) | MFT forensics: phishing ZIP, Zone.Identifier IOC, batch stager, time stomping, C2 `43.204.110.203:6666` | Documented from direct `$MFT` analysis; validation pending |
| [Unit42](Windows-Investigations/Unit42/README.md) | Sysmon operational EVTX | Endpoint log analysis: Dropbox delivery, double-extension binary, time stomping, C2 `93.184.216.34:80` | Documented from direct Sysmon analysis; validation pending |
| [Flag Command](Web-Investigations/Flag-Command/README.md) | HTB Web challenge | Completion documented | Completion documented |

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
├── Linux-Investigations/
│   ├── Brutus/
│   │   ├── README.md              # Brutus investigation report
│   │   └── timeline.md            # Brutus event timeline
│   ├── SpookyPass/
│   │   ├── README.md              # SpookyPass investigation report
│   │   ├── investigation.md       # SpookyPass detailed walkthrough
│   │   └── timeline.md            # SpookyPass event timeline
│   └── SSHole/
│       └── README.md              # SSHole completion entry
├── Network-Investigations/
│   └── CincoDeTiburon/
│       ├── README.md              # CincoDeTiburon investigation report
│       ├── investigation.md       # CincoDeTiburon detailed walkthrough
│       └── timeline.md            # CincoDeTiburon event timeline
├── Web-Investigations/
│   └── Flag-Command/
│       └── README.md              # Flag Command completion entry
└── Windows-Investigations/
    ├── Assistant/
    │   ├── README.md              # Assistant investigation report
    │   ├── investigation.md       # Assistant detailed walkthrough
    │   ├── timeline.md            # Assistant event timeline
    │   └── screenshots/           # Assistant screenshots
    ├── BFT/
    │   ├── README.md              # BFT investigation report
    │   ├── investigation.md       # BFT detailed walkthrough
    │   └── timeline.md            # BFT event timeline
    ├── Unit42/
    │   ├── README.md              # Unit42 investigation report
    │   ├── investigation.md       # Unit42 detailed walkthrough
    │   └── timeline.md            # Unit42 event timeline
    └── FortySeven-2/
        ├── README.md              # FortySeven-2 investigation report
        ├── investigation.md       # FortySeven-2 detailed walkthrough
        └── timeline.md            # FortySeven-2 event timeline
```

## Disclaimer

These are educational investigations performed in authorised lab environments. The findings describe the supplied lab scenario and should not be interpreted as analysis of a real production environment.
