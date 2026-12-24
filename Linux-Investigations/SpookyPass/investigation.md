# SpookyPass – Investigation walkthrough

This document records the available evidence and publicly documented methods for the HTB SpookyPass reverse-engineering challenge. All findings are attributed to their source. No independent reverse engineering was performed in this report-writing environment.

## Evidence directory

`D:\vs code\HTB practices\rev_spookypass\`

## Artefacts examined

| File | Size | SHA-256 | Status |
|------|------|---------|--------|
| `pass` | 15,912 bytes | `717409ebbd5e006a6ef01d6a05c6eb57275f5e48a3c4dbf4bc8b0454d4bf0b51` | Metadata only (not extracted, executed, or analyzed) |

No other artefacts (notes, screenshots, analysis output) were available.

## Binary properties (from public walkthrough)

The following properties are documented in the public walkthrough by 7Rocky and are not independently verified in this environment:

| Property | Value | Source |
|----------|-------|--------|
| File type | ELF 64-bit LSB PIE executable, x86-64 | 7Rocky walkthrough |
| Linking | Dynamically linked | 7Rocky walkthrough |
| Interpreter | `/lib64/ld-linux-x86-64.so.2` | 7Rocky walkthrough |
| Stripped status | Not stripped | 7Rocky walkthrough |
| BuildID | `sha1=3008217772cc2426c643d69b80a96c715490dd91` | 7Rocky walkthrough |
| Compiler | GCC (GNU) 14.2.1 20240805 | 7Rocky walkthrough |
| Target OS | GNU/Linux 4.4.0 | 7Rocky walkthrough |

## Challenge behavior (from public walkthrough)

The binary, when executed, performs the following sequence:

1. Prints a welcome message: "Welcome to the SPOOKIEST party of the year."
2. Prompts the user for a password: "Before we let you in, you'll need to give us the password: "
3. Reads user input using `fgets`.
4. Strips the trailing newline character (`\n`).
5. Compares the input against a hardcoded string using `strcmp`.
6. If the comparison succeeds, prints "Welcome inside!" and a flag.
7. If the comparison fails, prints "You're not a real ghost; clear off!"

The password is stored as a plaintext string within the compiled binary and is not removed or transformed during compilation.

## Documented recovery methods (from public walkthrough)

The following methods are documented in the 7Rocky walkthrough as ways to recover the hardcoded password. These methods are cited from the walkthrough and are not claimed as personal solve steps:

1. **IDA (interactive disassembler):** Decompiling the binary reveals the `main` function, which contains the `strcmp` call comparing user input to a hardcoded string.
2. **`strings` command:** Because the password is stored as a plaintext string and is not removed or transformed during compilation, it appears in the binary's string table.
3. **`ltrace`:** Catches calls to external library functions (such as `strcmp`), revealing the comparison value at runtime.
4. **GDB (GNU Debugger):** Interactive debugging can inspect variables and function arguments at runtime.

The walkthrough notes that the password is hard-coded in the code and does not get removed or transformed during compilation, making it trivially recoverable.

## Security implication

The challenge demonstrates a fundamental secure-development principle: **secrets must never be embedded in compiled client-side code.** When a password or key is stored as a plaintext string in a binary:

- Anyone with read access to the binary can extract it using standard tools (`strings`, `ltrace`, disassemblers).
- Obfuscation only delays recovery; it does not prevent it.
- The correct approach is to store secrets server-side and validate them via a secure channel, never embedding them in client-distributed binaries.

## Observations vs. hypotheses

### Directly observed

1. The local file `pass` exists at `D:\vs code\HTB practices\rev_spookypass\pass` (15,912 bytes, SHA-256: `717409ebbd5e006a6ef01d6a05c6eb57275f5e48a3c4dbf4bc8b0454d4bf0b51`).
2. The HTB achievement page confirms the challenge was completed (rank #33,172, 100 XP, 21 Dec 2026).

### From public walkthrough (7Rocky)

1. The binary is an ELF 64-bit LSB PIE executable, dynamically linked, not stripped.
2. The password is hardcoded as a plaintext string compared via `strcmp`.
3. Multiple recovery methods exist: IDA, `strings`, `ltrace`, GDB.
4. The challenge is classified as "Very Easy" reverse engineering.

### Not established

- Whether any specific method was used to solve the challenge personally.
- The actual password or flag value (intentionally omitted).
- The binary's runtime behavior beyond what the walkthrough describes.
- Whether the binary has any additional functionality not documented in the walkthrough.

## Limitations

- No independent reverse engineering was performed in this environment.
- The binary was not executed, disassembled, or analyzed locally.
- All technical details are sourced from the public walkthrough by 7Rocky.
- The password and flag are intentionally omitted from this report.
- The challenge binary is not included in this repository.
- No challenge flags or sensitive materials are stored in this repository.

## Attribution and confidence

Every finding is attributed to its source (HTB achievement page, local filesystem, or 7Rocky walkthrough). Confidence levels:

- **High:** Directly observed (file presence, size, hash, achievement page data)
- **Medium:** Documented in the public walkthrough with supporting evidence
- **Low:** Inferred from observed indicators, requiring additional evidence

Walkthrough-sourced findings are clearly labelled as such and are not presented as independently verified.
