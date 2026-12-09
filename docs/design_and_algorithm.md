# Design and Algorithm

## 1. Module & Data Structure Architecture
The program is organized cleanly between `include/forensics.h` (constants, enums, and core data structures) and `src/main.c` (I/O, parsing, classification, decoding, and report generation):

- **`EvidenceHeader`**: Stores decoded header fields (`magic[4]`, `version`, `record_count`, `record_size`, `header_size`, `evidence_no`, `reserved`).
- **`RecordClass` (Enum)**: Encodes the 8 mutually exclusive classifications in exact priority order (`CLASS_DAMAGED_STATUS` through `CLASS_RECOVERED`).
- **`DecodedPayload` (Union)**: Memory-efficient representation for decoded record payloads:
  - `char text[25]` for Type `1` (`TEXT`)
  - `int32_t int32_values[6]` for Type `2` (`INT32`)
  - `CoordPayload coord` (`float latitude`, `float longitude`) for Type `3` (`COORD`)
- **`RecordEntry`**: Holds both raw metadata/payload bytes and parsed, validated fields for a single record.
- **`ForensicsSummary`**: Tracks aggregate counts and dynamically grown arrays (`recovered_indices`, `duplicate_ids`).

## 2. Step-by-Step Execution Pipeline

1. **CLI Validation & File Inspection**:
   - Verify `argc == 2` and non-empty `argv[1]`.
   - Open `argv[1]` with `fopen(path, "rb")`.
   - Measure total byte length via `fseek(..., SEEK_END)` and `ftell()`, then rewind to offset `0`.
2. **Header Parsing & Fail-Fast Validation**:
   - Read 16 bytes into a raw `uint8_t` buffer.
   - Decode little-endian fields via `read_u16_le()`.
   - Validate `magic == "CIUF"`, `version == 1`, `record_count == 20`, `record_size == 48`, `header_size == 16`, `reserved == 0`, and `actual_size == 976`.
3. **Record Table Allocation & Priority Classification**:
   - Allocate `records` (`calloc`) and `seen_ids` (`malloc`) sized from `hdr.record_count`.
   - Seek to `hdr.header_size` (byte offset `16`).
   - For each record index $i \in [0, 19]$:
     - Read 48 bytes into `uint8_t buf[48]`.
     - Extract `id`, `status`, `type`, `data_length`, `stored_checksum`, `filename` (copied to a 17-byte NUL-terminated buffer), and `raw_payload` (24 bytes).
     - Increment `deleted_records` whenever `status == 0xD0` (tracking total deleted entries regardless of validity).
     - Check whether `id` exists in `seen_ids[0 .. i-1]` and record `id` into `seen_ids`.
     - Apply the 8-step priority decision tree:
       1. `status != 0xA1 && status != 0xD0` $\rightarrow$ `DAMAGED_STATUS`
       2. `type != 1 && type != 2 && type != 3` $\rightarrow$ `DAMAGED_TYPE`
       3. `id == 0 || id > 999` $\rightarrow$ `INVALID_ID`
       4. Invalid `data_length` (`0`, `> 24`, or fails type alignment: `INT32` requires `len % 4 == 0`, `COORD` requires `len == 8`) $\rightarrow$ `INVALID_LENGTH`
       5. Compute checksum $\sum_{k=0}^{\text{len}-1} \text{payload}[k] \pmod{65536}$; if mismatched with `stored_checksum` $\rightarrow$ `BAD_CHECKSUM`
       6. `id` appeared in an earlier record $\rightarrow$ `DUPLICATE_ID`
       7. `status == 0xA1` $\rightarrow$ `VALID_ACTIVE` (decode union payload)
       8. `status == 0xD0` $\rightarrow$ `RECOVERED` (decode union payload and append index to `recovered_indices`)
4. **Dual Report Output & Cleanup**:
   - Format the full report (`RECORD ANALYSIS` + `SUMMARY`) to `stdout` and write an identical copy to `recovery_report.txt`.
   - Close all file handles and `free()` all heap allocations.

## 3. Complexity Analysis
- **Time Complexity**: $\mathcal{O}(N^2)$ in record count $N$ due to linear duplicate-ID lookup over `seen_ids` (where $N = 20$, requiring at most 190 comparisons) and $\mathcal{O}(N \cdot L)$ for payload checksum/decoding (where $L \le 24$).
- **Space Complexity**: $\mathcal{O}(N)$ auxiliary heap memory for the record table and dynamic index lists.