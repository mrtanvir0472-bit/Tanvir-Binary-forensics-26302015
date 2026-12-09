# Testing and Validation

## 1. Build & Compiler Verification
The codebase is compiled with strict warning flags enabled under the C11 standard:

```cmd
gcc -Wall -Wextra -std=c11 -o forensics.exe src\main.c
```

- **Expected result**: 0 errors and 0 warnings.

## 2. Test Suite Matrix
All destructive and edge-case tests are performed on synthetic copies inside `tests/` while keeping `evidence/evidence.bin` completely untouched.

| Test Case ID | Input Path / Command | Condition Tested | Expected Behavior |
| :--- | :--- | :--- | :--- |
| **TC-01** | `forensics.exe` (no args) | Missing CLI argument | Prints usage message to `stderr`, exits with `EXIT_FAILURE` (`1`). |
| **TC-02** | `forensics.exe tests\missing.bin` | Non-existent file path | Reports `fopen` error via `strerror(errno)`, exits non-zero. |
| **TC-03** | `forensics.exe tests\truncated.bin` | File smaller than 976 bytes | Fails size check (`actual_size != expected_size`) before record parsing; exits non-zero. |
| **TC-04** | `forensics.exe tests\bad_magic.bin` | Header magic altered from `CIUF` | Fails header validation immediately; exits non-zero without creating a report. |
| **TC-05** | `forensics.exe tests\corrupted_record.bin` | Modified status, type, ID, length, checksum, and duplicate ID records | Classifies each record according to priority rules `1`–`6` and logs accurate summary counters. |
| **TC-06** | `forensics.exe evidence\evidence.bin` | Official assigned student evidence binary | Parses all 20 records, decodes `VALID_ACTIVE` and `RECOVERED` union payloads, prints report to `stdout`, and writes `recovery_report.txt`. |

## 3. Generating Synthetic Edge-Case Binaries on Windows (`cmd.exe` / PowerShell)
To verify header rejection and record-level fault isolation without touching `evidence\evidence.bin`, create synthetic copies in `tests\`:

```cmd
powershell -Command "$b=[IO.File]::ReadAllBytes('evidence\evidence.bin'); [IO.File]::WriteAllBytes('tests\truncated.bin', $b[0..500]); $m=[byte[]]$b.Clone(); $m[0]=0x58; [IO.File]::WriteAllBytes('tests\bad_magic.bin', $m)"
```

Run each test binary and confirm non-zero exit codes on invalid containers:

```cmd
forensics.exe tests\truncated.bin
echo ExitCode=%ERRORLEVEL%
forensics.exe tests\bad_magic.bin
echo ExitCode=%ERRORLEVEL%
```

## 4. Integrity & Memory Verification
- **Evidence Immutability**: Verify `evidence/evidence.bin` retains its exact 976-byte size and original SHA-256 hash before and after all test runs.
- **Invariant Check**: Confirm from `recovery_report.txt` that `Valid active records + Recovered records + Invalid records == 20` and that every `0xD0` record is accounted for under `Deleted records`.