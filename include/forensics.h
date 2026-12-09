#ifndef FORENSICS_H
#define FORENSICS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define EXPECTED_HEADER_SIZE   16u
#define EXPECTED_RECORD_SIZE   48u
#define EXPECTED_RECORD_COUNT  20u
#define EXPECTED_VERSION       1u
#define EXPECTED_RESERVED      0u
#define PAYLOAD_MAX_BYTES      24u
#define FILENAME_RAW_BYTES     16u
#define MAX_INT32_ITEMS        6u
#define MAX_PATH_BUF           512u

#define STATUS_ACTIVE          0xA1u
#define STATUS_DELETED         0xD0u

#define TYPE_TEXT              1u
#define TYPE_INT32             2u
#define TYPE_COORD             3u

typedef enum {
    CLASS_DAMAGED_STATUS = 1,
    CLASS_DAMAGED_TYPE,
    CLASS_INVALID_ID,
    CLASS_INVALID_LENGTH,
    CLASS_BAD_CHECKSUM,
    CLASS_DUPLICATE_ID,
    CLASS_VALID_ACTIVE,
    CLASS_RECOVERED
} RecordClass;

typedef struct {
    uint8_t magic[4];
    uint16_t version;
    uint16_t record_count;
    uint16_t record_size;
    uint16_t header_size;
    uint16_t evidence_no;
    uint16_t reserved;
} EvidenceHeader;

typedef struct {
    float latitude;
    float longitude;
} CoordPayload;

typedef union {
    char text[PAYLOAD_MAX_BYTES + 1u];
    int32_t int32_values[MAX_INT32_ITEMS];
    CoordPayload coord;
} DecodedPayload;

typedef struct {
    size_t index;
    uint16_t id;
    uint8_t status;
    uint8_t type;
    uint16_t data_length;
    uint16_t stored_checksum;
    uint16_t computed_checksum;
    char filename[FILENAME_RAW_BYTES + 1u];
    uint8_t raw_payload[PAYLOAD_MAX_BYTES];
    RecordClass classification;
    int checksum_valid;
    int payload_decoded;
    DecodedPayload decoded;
} RecordEntry;

typedef struct {
    size_t total_records;
    size_t valid_active;
    size_t deleted_records;
    size_t recovered_records;
    size_t invalid_records;
    size_t damaged_status;
    size_t damaged_type;
    size_t invalid_id;
    size_t invalid_length;
    size_t bad_checksum;
    size_t duplicate_id;
    size_t *recovered_indices;
    size_t recovered_count;
    size_t recovered_capacity;
    uint16_t *duplicate_ids;
    size_t duplicate_count;
    size_t duplicate_capacity;
} ForensicsSummary;

typedef struct {
    const char *input_path;
    const char *custom_report_path;
    int save_in_tests_dir;
    int skip_default_report;
} CliOptions;

#endif /* FORENSICS_H */
