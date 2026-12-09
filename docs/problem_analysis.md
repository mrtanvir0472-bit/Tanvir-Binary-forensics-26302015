# Problem Analysis

## 1. Objective & Scope
The goal of this assignment is to build a defensive C11 command-line binary forensic parser (`forensics`) capable of reading proprietary `.bin` evidence containers (`CIUF` format), validating container integrity, classifying every fixed-width record according to strict priority rules, recovering valid deleted records, and generating dual human-readable reports (`stdout` and `recovery_report.txt`).

## 2. Forensic Constraints & Operational Rules
1. **Read-Only Evidence Preservation**:
   - The target evidence binary (`evidence/evidence.bin`) represents digital forensic evidence and must never be modified or overwritten.
   - All file handles opened against evidence files strictly use binary read-only mode (`"rb"`).
2. **Fail-Fast Header & Size Verification**:
   - Before allocating record tables or parsing records, the parser must verify the 16-byte header (`magic`, `version`, `record_count`, `record_size`, `header_size`, `reserved`) and confirm that the actual file size equals `header_size + record_count * record_size` ($16 + 20 \times 48 = 976$ bytes).
   - If the file is missing, unreadable, truncated, oversized, or fails any header check, the program terminates immediately with a descriptive error on `stderr` and a non-zero exit code.
3. **Architecture-Safe Little-Endian Decoding**:
   - Raw struct casting (`(EvidenceHeader *)buf`) is avoided because of struct padding/alignment rules and host endianness dependencies.
   - Multi-byte integers (`uint16_t`, `uint32_t`, `int32_t`) and IEEE-754 32-bit floats are assembled explicitly from unsigned byte arrays using little-endian bit shifts and `memcpy`.
4. **Strict Priority Classification (`1` to `8`)**:
   - Damaged records often exhibit multiple simultaneous faults (e.g., an invalid `status` byte alongside a mismatched checksum).
   - Every record is evaluated in a deterministic, first-match-wins order so each record receives exactly one classification and accounting totals remain consistent:
     $$\text{Valid Active} + \text{Recovered} + \text{Invalid} = \text{Total Records}$$
5. **Safe Union Payload Decoding & Memory Hygiene**:
   - Payloads are bounded to 24 bytes maximum. Text payloads are copied up to `data_length` bytes and explicitly NUL-terminated in a 25-byte buffer to prevent buffer over-reads on non-NUL-terminated strings.
   - All heap allocations (`records`, `seen_ids`, `recovered_indices`, `duplicate_ids`) are checked for `NULL` and freed prior to exit across both normal and error paths.