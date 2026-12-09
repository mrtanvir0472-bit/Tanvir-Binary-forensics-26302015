#include "../include/forensics.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define MAKE_DIR(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <sys/types.h>
#define MAKE_DIR(path) mkdir((path), 0755)
#endif

enum {
    MAX_TEXT_PAYLOAD_BYTES = 24u,
    MIN_INT32_PAYLOAD_BYTES = 4u,
    MAX_INT32_PAYLOAD_BYTES = 24u,
    COORD_PAYLOAD_BYTES = 8u,
    PRINTABLE_ASCII_MIN = 32u,
    PRINTABLE_ASCII_MAX = 126u
};

/* ======================================================================
 * Little-endian readers
 * ====================================================================== */

static uint32_t read_le_uint32(const uint8_t *bytes, unsigned byte_count) {
    uint32_t value = 0u;
    for (unsigned i = 0u; i < byte_count; i++) {
        value |= ((uint32_t)bytes[i]) << (8u * i);
    }
    return value;
}

static uint16_t read_le_u16(const uint8_t *bytes) {
    return (uint16_t)read_le_uint32(bytes, 2u);
}

static int32_t read_le_i32(const uint8_t *bytes) {
    uint32_t raw_bits = read_le_uint32(bytes, 4u);
    int32_t result = 0;
    memcpy(&result, &raw_bits, sizeof(result));
    return result;
}

static float read_le_f32(const uint8_t *bytes) {
    uint32_t raw_bits = read_le_uint32(bytes, 4u);
    float result = 0.0f;
    memcpy(&result, &raw_bits, sizeof(result));
    return result;
}

/* ======================================================================
 * File & header validation
 * ====================================================================== */

static int fetch_file_byte_size(FILE *fp, uint64_t *out_bytes) {
    if (fp == NULL || out_bytes == NULL) {
        return 0;
    }
    if (fseek(fp, 0L, SEEK_END) != 0) {
        return 0;
    }
    long end_pos = ftell(fp);
    if (end_pos < 0L || fseek(fp, 0L, SEEK_SET) != 0) {
        return 0;
    }
    *out_bytes = (uint64_t)end_pos;
    return 1;
}

static void decode_header_fields(const uint8_t *raw, EvidenceHeader *hdr) {
    memcpy(hdr->magic, raw, 4u);
    hdr->version      = read_le_u16(raw + 4);
    hdr->record_count = read_le_u16(raw + 6);
    hdr->record_size  = read_le_u16(raw + 8);
    hdr->header_size  = read_le_u16(raw + 10);
    hdr->evidence_no  = read_le_u16(raw + 12);
    hdr->reserved     = read_le_u16(raw + 14);
}

typedef struct {
    const char *field_name;
    unsigned int expected_val;
    unsigned int (*extract)(const EvidenceHeader *hdr);
} ExpectedFieldCheck;

static unsigned int extract_record_count(const EvidenceHeader *h) { return h->record_count; }
static unsigned int extract_record_size(const EvidenceHeader *h)  { return h->record_size; }
static unsigned int extract_header_size(const EvidenceHeader *h)  { return h->header_size; }

static int has_ciuf_magic(const EvidenceHeader *hdr) {
    static const char expected_magic[4] = {'C', 'I', 'U', 'F'};
    return memcmp(hdr->magic, expected_magic, 4u) == 0;
}

static int read_and_check_header(FILE *fp, uint64_t actual_bytes, EvidenceHeader *hdr) {
    uint8_t header_buf[EXPECTED_HEADER_SIZE];
    if (fread(header_buf, 1u, EXPECTED_HEADER_SIZE, fp) != EXPECTED_HEADER_SIZE) {
        fprintf(stderr, "Error: failed to read %u-byte header (file truncated or unreadable).\n",
                EXPECTED_HEADER_SIZE);
        return 0;
    }
    decode_header_fields(header_buf, hdr);

    if (!has_ciuf_magic(hdr)) {
        fprintf(stderr, "Error: invalid magic bytes (expected 'CIUF').\n");
        return 0;
    }

    if (hdr->version != EXPECTED_VERSION) {
        fprintf(stderr, "Error: unsupported header version %u (expected %u).\n",
                hdr->version, EXPECTED_VERSION);
        return 0;
    }

    static const ExpectedFieldCheck checks[] = {
        {"record_count", EXPECTED_RECORD_COUNT, extract_record_count},
        {"record_size",  EXPECTED_RECORD_SIZE,  extract_record_size},
        {"header_size",  EXPECTED_HEADER_SIZE,  extract_header_size},
    };
    for (size_t idx = 0; idx < sizeof(checks) / sizeof(checks[0]); idx++) {
        unsigned int actual_val = checks[idx].extract(hdr);
        if (actual_val != checks[idx].expected_val) {
            fprintf(stderr, "Error: invalid %s %u (expected %u).\n",
                    checks[idx].field_name, actual_val, checks[idx].expected_val);
            return 0;
        }
    }

    if (hdr->reserved != EXPECTED_RESERVED) {
        fprintf(stderr, "Error: reserved field must be %u, got %u.\n",
                EXPECTED_RESERVED, hdr->reserved);
        return 0;
    }

    uint64_t expected_total_bytes = (uint64_t)hdr->header_size +
                                    (uint64_t)hdr->record_count * (uint64_t)hdr->record_size;
    if (actual_bytes != expected_total_bytes) {
        fprintf(stderr, "Error: file size mismatch (actual %llu bytes, expected %llu bytes).\n",
                (unsigned long long)actual_bytes, (unsigned long long)expected_total_bytes);
        return 0;
    }
    return 1;
}

/* ======================================================================
 * Payload validation & decoding
 * ====================================================================== */

static int payload_length_matches_type(uint8_t type, uint16_t length) {
    if (length == 0u || length > PAYLOAD_MAX_BYTES) {
        return 0;
    }
    if (type == TYPE_TEXT) {
        return length <= MAX_TEXT_PAYLOAD_BYTES;
    }
    if (type == TYPE_INT32) {
        return length >= MIN_INT32_PAYLOAD_BYTES &&
               length <= MAX_INT32_PAYLOAD_BYTES &&
               (length & 3u) == 0u;
    }
    if (type == TYPE_COORD) {
        return length == COORD_PAYLOAD_BYTES;
    }
    return 0;
}

static uint16_t sum_payload_checksum(const uint8_t *payload, uint16_t length) {
    unsigned int acc = 0u;
    const uint8_t *limit = payload + length;
    while (payload != limit) {
        acc += *payload++;
    }
    return (uint16_t)(acc & 0xFFFFu);
}

static void parse_typed_payload(RecordEntry *rec) {
    rec->payload_decoded = 0;
    memset(&rec->decoded, 0, sizeof(rec->decoded));

    if (!payload_length_matches_type(rec->type, rec->data_length)) {
        return;
    }

    if (rec->type == TYPE_TEXT) {
        memcpy(rec->decoded.text, rec->raw_payload, rec->data_length);
        rec->decoded.text[rec->data_length] = '\0';
        rec->payload_decoded = 1;
    } else if (rec->type == TYPE_INT32) {
        size_t count = (size_t)rec->data_length / 4u;
        for (size_t k = 0; k < count && k < MAX_INT32_ITEMS; k++) {
            rec->decoded.int32_values[k] = read_le_i32(rec->raw_payload + 4u * k);
        }
        rec->payload_decoded = 1;
    } else if (rec->type == TYPE_COORD) {
        rec->decoded.coord.latitude  = read_le_f32(rec->raw_payload);
        rec->decoded.coord.longitude = read_le_f32(rec->raw_payload + 4);
        rec->payload_decoded = 1;
    }
}

/* ======================================================================
 * Dynamic list helpers
 * ====================================================================== */

static int ensure_list_capacity(void **items, size_t used, size_t *capacity, size_t item_bytes) {
    if (used < *capacity) {
        return 1;
    }
    size_t grown = (*capacity == 0u) ? 8u : (*capacity * 2u);
    void *resized = realloc(*items, grown * item_bytes);
    if (resized == NULL) {
        return 0;
    }
    *items = resized;
    *capacity = grown;
    return 1;
}

static int append_recovered_index(ForensicsSummary *summary, size_t record_idx) {
    if (!ensure_list_capacity((void **)&summary->recovered_indices,
                              summary->recovered_count,
                              &summary->recovered_capacity,
                              sizeof(size_t))) {
        return 0;
    }
    summary->recovered_indices[summary->recovered_count++] = record_idx;
    return 1;
}

static int append_duplicate_id(ForensicsSummary *summary, uint16_t record_id) {
    if (!ensure_list_capacity((void **)&summary->duplicate_ids,
                              summary->duplicate_count,
                              &summary->duplicate_capacity,
                              sizeof(uint16_t))) {
        return 0;
    }
    summary->duplicate_ids[summary->duplicate_count++] = record_id;
    return 1;
}

static int seen_id_list_contains(const uint16_t *seen_ids, size_t seen_len, uint16_t target_id) {
    while (seen_len-- > 0u) {
        if (seen_ids[seen_len] == target_id) {
            return 1;
        }
    }
    return 0;
}

/* ======================================================================
 * Record unpacking & classification
 * ====================================================================== */

static void decode_record_fields(RecordEntry *rec, size_t index, const uint8_t *raw) {
    rec->index = index;
    rec->id = read_le_u16(raw);
    rec->status = raw[2];
    rec->type = raw[3];
    rec->data_length = read_le_u16(raw + 4);
    rec->stored_checksum = read_le_u16(raw + 6);
    rec->computed_checksum = 0u;
    rec->checksum_valid = 0;
    rec->payload_decoded = 0;

    memcpy(rec->filename, raw + 8, FILENAME_RAW_BYTES);
    rec->filename[FILENAME_RAW_BYTES] = '\0';
    memcpy(rec->raw_payload, raw + 24, PAYLOAD_MAX_BYTES);
}

static RecordClass determine_record_class(RecordEntry *rec, int is_duplicate) {
    int valid_status = (rec->status == STATUS_ACTIVE || rec->status == STATUS_DELETED);
    if (!valid_status) {
        return CLASS_DAMAGED_STATUS;
    }

    int valid_type = (rec->type == TYPE_TEXT || rec->type == TYPE_INT32 || rec->type == TYPE_COORD);
    if (!valid_type) {
        return CLASS_DAMAGED_TYPE;
    }

    if (rec->id == 0u || rec->id > 999u) {
        return CLASS_INVALID_ID;
    }

    if (!payload_length_matches_type(rec->type, rec->data_length)) {
        return CLASS_INVALID_LENGTH;
    }

    rec->computed_checksum = sum_payload_checksum(rec->raw_payload, rec->data_length);
    rec->checksum_valid = (rec->computed_checksum == rec->stored_checksum);
    if (!rec->checksum_valid) {
        return CLASS_BAD_CHECKSUM;
    }

    if (is_duplicate) {
        return CLASS_DUPLICATE_ID;
    }

    return (rec->status == STATUS_ACTIVE) ? CLASS_VALID_ACTIVE : CLASS_RECOVERED;
}

static int update_summary_for_record(ForensicsSummary *summary, RecordEntry *rec) {
    switch (rec->classification) {
        case CLASS_VALID_ACTIVE:
            summary->valid_active++;
            parse_typed_payload(rec);
            return 1;

        case CLASS_RECOVERED:
            summary->recovered_records++;
            parse_typed_payload(rec);
            if (!append_recovered_index(summary, rec->index)) {
                fprintf(stderr, "Error: out of memory recording recovered index.\n");
                return 0;
            }
            return 1;

        case CLASS_DAMAGED_STATUS: summary->damaged_status++; break;
        case CLASS_DAMAGED_TYPE:   summary->damaged_type++;   break;
        case CLASS_INVALID_ID:     summary->invalid_id++;     break;
        case CLASS_INVALID_LENGTH: summary->invalid_length++; break;
        case CLASS_BAD_CHECKSUM:   summary->bad_checksum++;   break;
        case CLASS_DUPLICATE_ID:
            summary->duplicate_id++;
            if (!append_duplicate_id(summary, rec->id)) {
                fprintf(stderr, "Error: out of memory recording duplicate ID.\n");
                return 0;
            }
            break;
        default:
            return 1;
    }
    summary->invalid_records++;
    return 1;
}

static int scan_all_records(
    FILE *fp,
    const EvidenceHeader *hdr,
    RecordEntry *records,
    ForensicsSummary *summary
) {
    if (fseek(fp, (long)hdr->header_size, SEEK_SET) != 0) {
        fprintf(stderr, "Error: failed to seek to record table offset %u.\n", hdr->header_size);
        return 0;
    }

    uint16_t *seen_ids = malloc((size_t)hdr->record_count * sizeof(uint16_t));
    if (seen_ids == NULL) {
        fprintf(stderr, "Error: out of memory allocating seen_ids.\n");
        return 0;
    }

    size_t seen_count = 0;
    int status_ok = 1;
    summary->total_records = (size_t)hdr->record_count;

    for (size_t i = 0; i < (size_t)hdr->record_count && status_ok; i++) {
        uint8_t record_buf[EXPECTED_RECORD_SIZE];
        if (fread(record_buf, 1u, (size_t)hdr->record_size, fp) != (size_t)hdr->record_size) {
            fprintf(stderr, "Error: failed to read record %zu.\n", i);
            status_ok = 0;
            break;
        }

        RecordEntry *rec = &records[i];
        decode_record_fields(rec, i, record_buf);

        if (rec->status == STATUS_DELETED) {
            summary->deleted_records++;
        }

        int is_dup = seen_id_list_contains(seen_ids, seen_count, rec->id);
        seen_ids[seen_count++] = rec->id;

        rec->classification = determine_record_class(rec, is_dup);
        status_ok = update_summary_for_record(summary, rec);
    }

    free(seen_ids);
    return status_ok;
}

/* ======================================================================
 * Report formatting & file output
 * ====================================================================== */

static const char *label_for_class(RecordClass cls) {
    switch (cls) {
        case CLASS_DAMAGED_STATUS: return "DAMAGED_STATUS";
        case CLASS_DAMAGED_TYPE:   return "DAMAGED_TYPE";
        case CLASS_INVALID_ID:     return "INVALID_ID";
        case CLASS_INVALID_LENGTH: return "INVALID_LENGTH";
        case CLASS_BAD_CHECKSUM:   return "BAD_CHECKSUM";
        case CLASS_DUPLICATE_ID:   return "DUPLICATE_ID";
        case CLASS_VALID_ACTIVE:   return "VALID_ACTIVE";
        case CLASS_RECOVERED:      return "RECOVERED";
        default:                   return "UNKNOWN";
    }
}

static int is_printable_ascii(unsigned char ch) {
    return ch >= PRINTABLE_ASCII_MIN && ch <= PRINTABLE_ASCII_MAX;
}

static void print_safe_filename(FILE *out, const char *name) {
    for (size_t i = 0; i < FILENAME_RAW_BYTES && name[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)name[i];
        fputc(is_printable_ascii(ch) ? (int)ch : '?', out);
    }
}

static void print_decoded_value(FILE *out, const RecordEntry *rec) {
    if (!rec->payload_decoded) {
        return;
    }

    switch (rec->type) {
        case TYPE_TEXT:
            fputs("TEXT: \"", out);
            for (uint16_t i = 0; i < rec->data_length; i++) {
                unsigned char ch = (unsigned char)rec->decoded.text[i];
                if (is_printable_ascii(ch)) {
                    fputc((int)ch, out);
                } else {
                    fprintf(out, "\\x%02X", (unsigned int)ch);
                }
            }
            fputs("\"\n", out);
            break;

        case TYPE_INT32: {
            size_t item_count = (size_t)rec->data_length / 4u;
            fputs("INT32: ", out);
            for (size_t i = 0; i < item_count; i++) {
                fprintf(out, i == 0 ? "%d" : ", %d", rec->decoded.int32_values[i]);
            }
            fputc('\n', out);
            break;
        }

        case TYPE_COORD:
            fprintf(out, "COORD: %.6f, %.6f\n",
                    rec->decoded.coord.latitude,
                    rec->decoded.coord.longitude);
            break;

        default:
            break;
    }
}

static void print_report_banner(FILE *out, const char *src_path, const EvidenceHeader *hdr) {
    fprintf(out, "BINARY DATA FORENSICS AND RECOVERY REPORT\n");
    fprintf(out, "Source File: %s\n", src_path);
    fprintf(out, "Evidence No: %u | Header Size: %u | Record Count: %u | Record Size: %u\n\n",
            hdr->evidence_no, hdr->header_size, hdr->record_count, hdr->record_size);
}

static void print_record_entries(FILE *out, const RecordEntry *records, size_t total) {
    fprintf(out, "RECORD ANALYSIS\n");
    for (size_t i = 0; i < total; i++) {
        const RecordEntry *rec = &records[i];
        fprintf(out, "[%02zu] ID-%u STATUS-0x%02X TYPE-%u LEN-%u FILE-\"",
                rec->index,
                (unsigned int)rec->id,
                (unsigned int)rec->status,
                (unsigned int)rec->type,
                (unsigned int)rec->data_length);
        print_safe_filename(out, rec->filename);
        fprintf(out, "\" %s\n", label_for_class(rec->classification));

        if (rec->classification == CLASS_RECOVERED || rec->classification == CLASS_VALID_ACTIVE) {
            print_decoded_value(out, rec);
        }
    }
}

static void print_summary_block(FILE *out, const ForensicsSummary *summary) {
    fprintf(out, "\nSUMMARY\n");

    const struct {
        const char *label;
        size_t count;
    } metrics[] = {
        {"Total records",        summary->total_records},
        {"Valid active records", summary->valid_active},
        {"Deleted records",      summary->deleted_records},
        {"Recovered records",    summary->recovered_records},
        {"Invalid records",      summary->invalid_records},
        {"Damaged status",       summary->damaged_status},
        {"Damaged type",         summary->damaged_type},
        {"Invalid ID",           summary->invalid_id},
        {"Invalid length",       summary->invalid_length},
        {"Bad checksum",         summary->bad_checksum},
        {"Duplicate ID",         summary->duplicate_id},
    };
    for (size_t i = 0; i < sizeof(metrics) / sizeof(metrics[0]); i++) {
        fprintf(out, "%s: %zu\n", metrics[i].label, metrics[i].count);
    }

    fprintf(out, "Duplicate IDs detected: ");
    if (summary->duplicate_count == 0u) {
        fprintf(out, "none\n");
        return;
    }
    for (size_t i = 0; i < summary->duplicate_count; i++) {
        fprintf(out, i == 0 ? "%u" : ", %u", (unsigned int)summary->duplicate_ids[i]);
    }
    fputc('\n', out);
}

static void render_full_report(
    FILE *out,
    const char *source_path,
    const EvidenceHeader *hdr,
    const RecordEntry *records,
    const ForensicsSummary *summary
) {
    print_report_banner(out, source_path, hdr);
    print_record_entries(out, records, summary->total_records);
    print_summary_block(out, summary);
}

static int write_report_to_path(
    const char *target_path,
    const char *source_path,
    const EvidenceHeader *hdr,
    const RecordEntry *records,
    const ForensicsSummary *summary
) {
    FILE *fp = fopen(target_path, "w");
    if (fp == NULL) {
        fprintf(stderr, "Error: unable to write report to '%s': %s\n",
                target_path, strerror(errno));
        return 0;
    }
    render_full_report(fp, source_path, hdr, records, summary);
    if (fclose(fp) != 0) {
        fprintf(stderr, "Error: failed while closing '%s': %s\n",
                target_path, strerror(errno));
        return 0;
    }
    return 1;
}

/* ======================================================================
 * Path helpers, cleanup & CLI parser
 * ====================================================================== */

static void make_test_report_path(const char *input_path, char *out_buf, size_t out_cap) {
    const char *base_name = input_path;
    for (const char *cursor = input_path; *cursor != '\0'; cursor++) {
        if (*cursor == '/' || *cursor == '\\') {
            base_name = cursor + 1;
        }
    }

    char stem[128];
    size_t len = 0;
    for (const char *cursor = base_name;
         *cursor != '\0' && *cursor != '.' && len < sizeof(stem) - 1u;
         cursor++) {
        unsigned char ch = (unsigned char)*cursor;
        int safe_char = (ch >= 'a' && ch <= 'z') ||
                        (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') ||
                        ch == '_' || ch == '-';
        stem[len++] = safe_char ? (char)ch : '_';
    }
    if (len == 0u) {
        strcpy(stem, "evidence");
    } else {
        stem[len] = '\0';
    }

    snprintf(out_buf, out_cap, "tests/report_%s.txt", stem);
}

static void release_summary_buffers(ForensicsSummary *summary) {
    free(summary->recovered_indices);
    summary->recovered_indices = NULL;
    summary->recovered_count = 0;
    summary->recovered_capacity = 0;

    free(summary->duplicate_ids);
    summary->duplicate_ids = NULL;
    summary->duplicate_count = 0;
    summary->duplicate_capacity = 0;
}

static void show_cli_usage(const char *prog_name) {
    fprintf(stderr,
            "Usage: %s <evidence_file> [options]\n"
            "Options:\n"
            "  -t, --save-test-report   Save an archived copy in tests/report_<name>.txt\n"
            "  -o <output_path>         Save an additional report to <output_path>\n"
            "  --no-default-report      Do not overwrite recovery_report.txt in root\n",
            prog_name != NULL ? prog_name : "forensics");
}

static int parse_arguments(int argc, char *argv[], CliOptions *opts) {
    memset(opts, 0, sizeof(*opts));

    int idx = 1;
    while (idx < argc) {
        const char *arg = argv[idx];

        if (strcmp(arg, "-t") == 0 || strcmp(arg, "--save-test-report") == 0) {
            opts->save_in_tests_dir = 1;
        } else if (strcmp(arg, "--no-default-report") == 0) {
            opts->skip_default_report = 1;
        } else if (strcmp(arg, "-o") == 0) {
            if (idx + 1 >= argc || argv[idx + 1][0] == '\0') {
                fprintf(stderr, "Error: -o requires an output file path.\n");
                return 0;
            }
            idx++;
            opts->custom_report_path = argv[idx];
        } else if (arg[0] == '-') {
            fprintf(stderr, "Error: unknown option '%s'.\n", arg);
            return 0;
        } else if (opts->input_path == NULL) {
            opts->input_path = argv[idx];
        } else {
            fprintf(stderr, "Error: unexpected extra argument '%s'.\n", arg);
            return 0;
        }
        idx++;
    }
    return opts->input_path != NULL && opts->input_path[0] != '\0';
}

/* ======================================================================
 * Output dispatch
 * ====================================================================== */

static int dispatch_reports(
    const CliOptions *opts,
    const EvidenceHeader *hdr,
    const RecordEntry *records,
    const ForensicsSummary *summary
) {
    int ok = 1;

    render_full_report(stdout, opts->input_path, hdr, records, summary);

    if (!opts->skip_default_report) {
        ok = write_report_to_path("recovery_report.txt", opts->input_path, hdr, records, summary);
    }

    if (ok && opts->save_in_tests_dir) {
        if (MAKE_DIR("tests") != 0 && errno != EEXIST) {
            fprintf(stderr, "Error: unable to create 'tests' directory: %s\n", strerror(errno));
            ok = 0;
        } else {
            char test_report_path[MAX_PATH_BUF];
            make_test_report_path(opts->input_path, test_report_path, sizeof(test_report_path));
            ok = write_report_to_path(test_report_path, opts->input_path, hdr, records, summary);
            if (ok) {
                printf("\n[Saved test report to %s]\n", test_report_path);
            }
        }
    }

    if (ok && opts->custom_report_path != NULL) {
        ok = write_report_to_path(opts->custom_report_path, opts->input_path, hdr, records, summary);
        if (ok) {
            printf("\n[Saved custom report to %s]\n", opts->custom_report_path);
        }
    }

    return ok;
}

int main(int argc, char *argv[]) {
    CliOptions opts;
    if (!parse_arguments(argc, argv, &opts)) {
        show_cli_usage(argc > 0 ? argv[0] : "forensics");
        return EXIT_FAILURE;
    }

    FILE *fp = fopen(opts.input_path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "Error: unable to open '%s': %s\n", opts.input_path, strerror(errno));
        return EXIT_FAILURE;
    }

    uint64_t file_bytes = 0u;
    if (!fetch_file_byte_size(fp, &file_bytes)) {
        fprintf(stderr, "Error: unable to determine size of '%s'.\n", opts.input_path);
        fclose(fp);
        return EXIT_FAILURE;
    }

    EvidenceHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    if (!read_and_check_header(fp, file_bytes, &hdr)) {
        fclose(fp);
        return EXIT_FAILURE;
    }

    RecordEntry *records = calloc((size_t)hdr.record_count, sizeof(RecordEntry));
    if (records == NULL) {
        fprintf(stderr, "Error: out of memory allocating records array.\n");
        fclose(fp);
        return EXIT_FAILURE;
    }

    ForensicsSummary summary;
    memset(&summary, 0, sizeof(summary));

    int parsed_ok = scan_all_records(fp, &hdr, records, &summary);
    fclose(fp);
    if (!parsed_ok) {
        free(records);
        release_summary_buffers(&summary);
        return EXIT_FAILURE;
    }

    int report_ok = dispatch_reports(&opts, &hdr, records, &summary);

    free(records);
    release_summary_buffers(&summary);
    return report_ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
