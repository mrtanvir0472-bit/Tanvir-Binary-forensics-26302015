# Recovery Report & Findings

## 1. Overview
Running `forensics.exe evidence\evidence.bin` inspects the assigned 976-byte `CIUF` binary evidence container, validates all 20 records, and outputs the forensic findings simultaneously to `stdout` and `recovery_report.txt`.

## 2. How to Reproduce the Report
From the repository root directory:

```cmd
gcc -Wall -Wextra -std=c11 -o forensics.exe src\main.c
forensics.exe evidence\evidence.bin
```

## 3. Summary of Assigned Evidence (`evidence/evidence.bin`)
> **Note**: Replace the placeholder values below with the exact figures produced when you run `forensics.exe evidence\evidence.bin` on your assigned `STUDENT_NN.bin` file, and paste your generated `recovery_report.txt` output into Section 4.

- **Assigned Evidence File**: `STUDENT_NN.bin` (stored as `evidence/evidence.bin`)
- **Evidence Number (`evidence_no`)**: `<EVIDENCE_NO>`
- **Total Records**: `20`
- **Valid Active Records (`0xA1`)**: `<VALID_ACTIVE_COUNT>`
- **Deleted Records (`0xD0`)**: `<DELETED_COUNT>`
- **Recovered Records (`0xD0` passing all checks)**: `<RECOVERED_COUNT>`
- **Invalid Records**: `<INVALID_COUNT>`
  - Damaged Status: `<DAMAGED_STATUS_COUNT>`
  - Damaged Type: `<DAMAGED_TYPE_COUNT>`
  - Invalid ID: `<INVALID_ID_COUNT>`
  - Invalid Length: `<INVALID_LENGTH_COUNT>`
  - Bad Checksum: `<BAD_CHECKSUM_COUNT>`
  - Duplicate ID: `<DUPLICATE_ID_COUNT>`

## 4. Full Generated Report Output (`recovery_report.txt`)

```text
<Paste the exact contents of recovery_report.txt generated from your evidence/evidence.bin run here>
```