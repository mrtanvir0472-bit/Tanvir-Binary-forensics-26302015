# Binary Container Format Specification (`CIUF`)

All multi-byte integer and floating-point fields in `.bin` evidence files are stored in **little-endian** byte order. Total expected file size is **976 bytes** ($16 + 20 \times 48$).

## 1. File Header Layout (16 Bytes, Offset `0x00`–`0x0F`)

| Offset | Size (Bytes) | Field Name | Type | Expected / Valid Rule | Description |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `magic` | `char[4]` | `'C','I','U','F'` (`0x43 0x49 0x55 0x46`) | File signature identifying CIUF evidence |
| `0x04` | 2 | `version` | `uint16_t` | `1` | Container schema version |
| `0x06` | 2 | `record_count` | `uint16_t` | `20` | Number of fixed-size records following header |
| `0x08` | 2 | `record_size` | `uint16_t` | `48` | Byte length of each record entry |
| `0x0A` | 2 | `header_size` | `uint16_t` | `16` | Byte offset where the record table begins |
| `0x0C` | 2 | `evidence_no` | `uint16_t` | Any `uint16_t` | Assigned evidence identifier number |
| `0x0E` | 2 | `reserved` | `uint16_t` | `0` | Reserved padding; must be zero |

## 2. Record Entry Layout (48 Bytes Each, Starting at Offset `0x10`)

Each record $i \in [0, 19]$ starts at byte offset $16 + 48i$:

| Rel. Offset | Size (Bytes) | Field Name | Type | Valid Rule / Encoding | Description |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `0x00` | 2 | `id` | `uint16_t` | `1 <= id <= 999`, unique across prior records | Record identifier |
| `0x02` | 1 | `status` | `uint8_t` | `0xA1` (Active) or `0xD0` (Deleted) | Record allocation state |
| `0x03` | 1 | `type` | `uint8_t` | `1` (`TEXT`), `2` (`INT32`), `3` (`COORD`) | Payload data type tag |
| `0x04` | 2 | `data_length` | `uint16_t` | `1 <= len <= 24` (plus type constraints) | Active byte count inside `payload` |
| `0x06` | 2 | `checksum` | `uint16_t` | $\sum_{k=0}^{\text{len}-1} \text{payload}[k] \pmod{65536}$ | Unsigned byte sum modulo 65536 |
| `0x08` | 16 | `filename` | `char[16]` | Fixed 16-byte raw field (may lack `'\0'`) | Associated filename label |
| `0x18` | 24 | `payload` | `uint8_t[24]` | First `data_length` bytes carry data | Raw payload bytes |

## 3. Payload Type Decoding Rules

| Type Code | Name | Valid `data_length` | Binary Representation |
| :---: | :--- | :--- | :--- |
| `1` | `TEXT` | $1 \le \text{len} \le 24$ | ASCII/byte sequence of exact length `data_length` (not guaranteed NUL-terminated on disk) |
| `2` | `INT32` | $4 \le \text{len} \le 24$ and $\text{len} \bmod 4 = 0$ | $1$ to $6$ signed 32-bit little-endian two's-complement integers (`int32_t`) |
| `3` | `COORD` | $\text{len} = 8$ | Two 32-bit little-endian IEEE-754 single-precision floats: `latitude` (`[0..3]`), `longitude` (`[4..7]`) |