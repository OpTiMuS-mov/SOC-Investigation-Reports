# HTB Challenge: SpookyPass

**Category:** Reverse engineering / binary analysis  
**Difficulty:** Very Easy  
**Evidence described by the challenge:** ELF 64-bit executable (`pass`), 15,912 bytes  
**Status:** Documented — findings drawn from the public walkthrough and verified challenge completion

[Back to repository index](../README.md)

## Scope

This report covers the HTB SpookyPass challenge: a Linux ELF binary that prompts the user for a password and validates it against a hardcoded value. The challenge illustrates the risk of embedding secrets directly in compiled programs. This report documents the challenge completion and observable evidence. No password, flag, or challenge binary is included in this repository.

## Executive summary

The SpookyPass challenge presents a Linux executable (`pass`) that asks the user for a password. Per the public walkthrough by 7Rocky, the password is stored as a plaintext string within the compiled binary and is compared directly using `strcmp`. Multiple methods can recover the password from the binary without execution, including static string extraction, dynamic function-call tracing, and interactive debugging. The challenge demonstrates that secrets embedded in compiled binaries can be trivially recovered by anyone with access to the binary.

This report is based on the completed HTB challenge results and the public walkthrough. No independent reverse engineering was performed in this report-writing environment.

## Investigation objectives

1. Document the challenge completion and verification.
2. Identify the local challenge artefact and record its verifiable properties.
3. Describe the methods documented in the public walkthrough for recovering the hardcoded password.
4. Explain the security implication: secrets embedded in compiled binaries are recoverable.
5. Map the observed behaviour to MITRE ATT&CK where supported by evidence.
6. Record defensive recommendations for preventing secret leakage in compiled software.

## Evidence inventory

| Evidence category | Artefact / location | Purpose | Status |
|---|---|---|---|
| Challenge binary | `rev_spookypass/pass` (local, 15,912 bytes) | ELF 64-bit executable analyzed in the challenge | Examined (metadata only) |
| HTB achievement | Achievement page | Challenge completion verification | Verified |
| Public walkthrough | 7Rocky blog post | Reference for methods and findings | Cited |

No raw challenge evidence is stored in this repository.

## Methodology

1. Verified challenge completion via the HTB achievement page.
2. Recorded the local binary's file size and SHA-256 hash without publishing the binary.
3. Reviewed the public walkthrough by 7Rocky for documented methods and findings.
4. Cited the walkthrough explicitly for all methods and technical details taken from it.
5. Did not extract, execute, or reverse engineer the binary in this environment.
6. Separated challenge-overview facts from walkthrough-sourced details.

## Key findings

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Challenge completed | SpookyPass pwned by user `0rionpax` | HTB achievement page | High |
| Challenge rank | #33,172 | HTB achievement page | High |
| Solve date | 21 Dec 2026 | HTB achievement page | High |
| XP earned | 100 | HTB achievement page | High |
| Challenge state | Retired | HTB achievement page | High |
| Local binary file size | 15,912 bytes | Local filesystem | High |
| Local binary SHA-256 | `717409ebbd5e006a6ef01d6a05c6eb57275f5e48a3c4dbf4bc8b0454d4bf0b51` | Local filesystem (certutil) | High |
| Binary type | ELF 64-bit LSB PIE executable, x86-64, dynamically linked, not stripped | Public walkthrough (7Rocky) | High |
| Compiler | GCC (GNU) 14.2.1 20240805 | Public walkthrough (7Rocky) | High |
| Hardcoded secret | Password stored as plaintext string in the binary | Public walkthrough (7Rocky) | High |
| Validation method | `strcmp` comparison of user input against hardcoded string | Public walkthrough (7Rocky) | High |
| Recovery methods | IDA (decompilation), `strings`, `ltrace`, GDB | Public walkthrough (7Rocky) | High |
| Security implication | Embedding secrets in compiled binaries exposes them to trivial recovery | Public walkthrough (7Rocky) and challenge design | High |

No password, flag, or challenge binary is included in this repository.

## Timeline summary

See [timeline.md](timeline.md) for the chronological sequence of observable events.

## Analysis

### 1. Challenge overview

SpookyPass is a very easy reverse-engineering challenge. The participant is given a Linux ELF binary (`pass`) that prompts for a password. The binary validates input by comparing it against a hardcoded string using `strcmp`. The challenge demonstrates that secrets embedded directly in compiled executables can be recovered by anyone with access to the binary.

The following methods are documented in the public walkthrough by 7Rocky as ways to recover the hardcoded password:
- **IDA (interactive disassembler):** Decompiling the binary reveals the `main` function, which contains the `strcmp` call comparing user input to a hardcoded string.
- **`strings` command:** Because the password is stored as a plaintext string and is not removed or transformed during compilation, it appears in the binary's string table.
- **`ltrace`:** Catches calls to external library functions (such as `strcmp`), revealing the comparison value.
- **GDB (GNU Debugger):** Interactive debugging can inspect variables and function arguments at runtime.

### 2. Local binary verification

The local file `D:\vs code\HTB practices\rev_spookypass\pass` was verified to exist with the following properties:
- File size: 15,912 bytes
- SHA-256: `717409ebbd5e006a6ef01d6a05c6eb57275f5e48a3c4dbf4bc8b0454d4bf0b51`

The binary type (ELF 64-bit) and compiler details are taken from the public walkthrough, not independently verified in this environment.

### 3. Security implication

The challenge illustrates a fundamental secure-development principle: **secrets must never be embedded in compiled client-side code.** When a password or key is stored as a plaintext string in a binary:
- Anyone with read access to the binary can extract it using standard tools (`strings`, `ltrace`, disassemblers).
- Obfuscation only delays recovery; it does not prevent it.
- The correct approach is to store secrets server-side and validate them via a secure channel, never embedding them in client-distributed binaries.

## MITRE ATT&CK mapping

| Technique | Name | Evidence / rationale | Confidence |
|---|---|---|---|
| T1552.001 | Unsecured Credentials: Credentials In Files | Hardcoded password stored as a plaintext string in the compiled binary | High — documented in the public walkthrough (7Rocky) and visible via `strings` |

No additional ATT&CK techniques are asserted. The challenge is a reverse-engineering exercise; no intrusion, malware execution, or post-exploitation activity is involved.

## Defensive recommendations

1. **Never embed secrets in compiled binaries.** Store credentials, API keys, and passwords server-side and validate them through authenticated API calls.
2. **Use environment variables or secure vaults** for runtime secret injection rather than compile-time embedding.
3. **Apply code obfuscation** as a secondary measure only — it delays but does not prevent string extraction.
4. **Review compiled binaries** with `strings`, `ltrace`, and disassemblers before release to detect leaked secrets.
5. **Implement binary analysis in CI/CD** — automated secret-scanning of compiled artefacts during the build pipeline.

## Limitations

- The challenge binary was not extracted, executed, or reverse-engineered in this report-writing environment.
- No independent verification of the walkthrough's methods was performed.
- The password and flag are intentionally omitted from this report.
- The challenge binary is not included in this repository.
- Task results and methods are attributed to the public walkthrough by 7Rocky and the HTB achievement page.

## Conclusion

SpookyPass demonstrates that embedding a password directly in a compiled Linux binary allows trivial recovery using standard reverse-engineering tools. The challenge was completed successfully (rank #33,172, 100 XP, 21 Dec 2026). The security lesson — never store secrets in client-side compiled code — is directly applicable to secure software development practice.

## References

- 7Rocky, "SpookyPass" writeup: https://7rocky.github.io/en/ctf/htb-challenges/reversing/spookypass/
- MITRE ATT&CK: [T1552.001 – Unsecured Credentials: Credentials In Files](https://attack.mitre.org/techniques/T1552/001/)
- Hack The Box Sherlock: SpookyPass (completed lab; challenge evidence remains subject to HTB's sharing rules)
- HTB Achievement: https://labs.hackthebox.com/achievement/challenge/3656184/806

[Back to top](#htb-challenge-spookypass)
