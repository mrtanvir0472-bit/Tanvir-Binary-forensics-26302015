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

static uint16_t read_u16_le(const uint8_t *buf) {
    return (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
}

static uint32_t read_u32_le(const uint8_t *buf) {
    return (uint32_t)buf[0] |
           ((uint32_t)buf[1] << 8) |
           ((uint32_t)buf[2] << 16) |
           ((uint32_t)buf[3] << 24);
}

static int32_t read_i32_le(const uint8_t *buf) {
    uint32_t raw = read_u32_le(buf);
    int32_t val = 0;
    memcpy(&val, &raw, sizeof(val));
    return val;
}

static float read_f32_le(const uint8_t *buf) {
    uint32_t raw = read_u32_le(buf);
    float val = 0.0f;
    memcpy(&val, &raw, sizeof(val));
    return val;
}

static int get_file_size_bytes(FILE *fp, uint64_t *out_size) {
    if (fp == NULL || out_size == NULL) {
        return 0;
    }
    if (fseek(fp, 0L, SEEK_END) != 0) {
        return 0;
    }
    long size = ftell(fp);
    if (size < 0L) {
        return 0;
    }
    if (fseek(fp, 0L, SEEK_SET) != 0) {
        return 0;
    }
    *out_size = (uint64_t)size;
    return 1;
}

static int parse_and_validate_header(FILE *fp, uint64_t actual_size, EvidenceHeader *hdr) {
    uint8_t buf[EXPECTED_HEADER_SIZE];
    if (fread(buf, 1u, EXPECTED_HEADER_SIZE, fp) != EXPECTED_HEADER_SIZE) {
        fprintf(stderr, "Error: failed to read %u-byte header (file truncated or unreadable).\n",
                EXPECTED_HEADER_SIZE);
        return 0;
    }

    memcpy(hdr->magic, buf, 4u);
    hdr->version = read_u16_le(&buf[4]);
    hdr->record_count = read_u16_le(&buf[6]);
    hdr->record_size = read_u16_le(&buf[8]);
    hdr->header_size = read_u16_le(&buf[10]);
    hdr->evidence_no = read_u16_le(&buf[12]);
    hdr->reserved = read_u16_le(&buf[14]);

    if (hdr->magic[0] != 'C' || hdr->magic[1] != 'I' ||
        hdr->magic[2] != 'U' || hdr->magic[3] != 'F') {
        fprintf(stderr, "Error: invalid magic bytes (expected 'CIUF').\n");
        return 0;
    }
    if (hdr->version != EXPECTED_VERSION) {
        fprintf(stderr, "Error: unsupported header version %u (expected %u).\n",
                hdr->version, EXPECTED_VERSION);
        return 0;
    }
    if (hdr->record_count != EXPECTED_RECORD_COUNT) {
        fprintf(stderr, "Error: invalid record_count %u (expected %u).\n",
                hdr->record_count, EXPECTED_RECORD_COUNT);
        return 0;
    }
    if (hdr->record_size != EXPECTED_RECORD_SIZE) {
        fprintf(stderr, "Error: invalid record_size %u (expected %u).\n",
                hdr->record_size, EXPECTED_RECORD_SIZE);
        return 0;
    }
    if (hdr->header_size != EXPECTED_HEADER_SIZE) {
        fprintf(stderr, "Error: invalid header_size %u (expected %u).\n",
                hdr->header_size, EXPECTED_HEADER_SIZE);
        return 0;
    }
    if (hdr->reserved != EXPECTED_RESERVED) {
        fprintf(stderr, "Error: reserved field must be %u, got %u.\n",
                EXPECTED_RESERVED, hdr->reserved);
        return 0;
    }

    uint64_t expected_size = (uint64_t)hdr->header_size +
                             (uint64_t)hdr->record_count * (uint64_t)hdr->record_size;
    if (actual_size != expected_size) {
        fprintf(stderr, "Error: file size mismatch (actual %llu bytes, expected %llu bytes).\n",
                (unsigned long long)actual_size, (unsigned long long)expected_size);
        return 0;
    }

    return 1;
}

static int is_valid_length_for_type(uint8_t type, uint16_t len) {
    if (len == 0u || len > PAYLOAD_MAX_BYTES) {
        return 0;
    }
    switch (type) {
        case TYPE_TEXT:
            return (len >= 1u && len <= 24u);
        case TYPE_INT32:
            return ((len % 4u) == 0u && len >= 4u && len <= 24u);
        case TYPE_COORD:
            return (len == 8u);
        default:
            return 0;
    }
}

static uint16_t compute_checksum(const uint8_t *payload, uint16_t len) {
    unsigned int sum = 0u;
    for (uint16_t i = 0u; i < len; i++) {
        sum += (unsigned int)payload[i];
    }
    return (uint16_t)(sum % 65536u);
}

static void decode_payload(RecordEntry *rec) {
    rec->payload_decoded = 0;
    memset(&rec->decoded, 0, sizeof(rec->decoded));

    if (!is_valid_length_for_type(rec->type, rec->data_length)) {
        return;
    }

    switch (rec->type) {
        case TYPE_TEXT: {
            memcpy(rec->decoded.text, rec->raw_payload, rec->data_length);
            rec->decoded.text[rec->data_length] = '\0';
            rec->payload_decoded = 1;
            break;
        }
        case TYPE_INT32: {
            size_t count = (size_t)rec->data_length / 4u;
            for (size_t i = 0; i < count && i < MAX_INT32_ITEMS; i++) {
                rec->decoded.int32_values[i] = read_i32_le(&rec->raw_payload[i * 4u]);
            }
            rec->payload_decoded = 1;
            break;
        }
        case TYPE_COORD: {
            rec->decoded.coord.latitude = read_f32_le(&rec->raw_payload[0]);
            rec->decoded.coord.longitude = read_f32_le(&rec->raw_payload[4]);
            rec->payload_decoded = 1;
            break;
        }
        default:
            break;
    }
}

static int append_size_t(size_t **arr, size_t *count, size_t *cap, size_t value) {
    if (*count == *cap) {
        size_t new_cap = (*cap == 0u) ? 8u : (*cap * 2u);
        size_t *grown = realloc(*arr, new_cap * sizeof(size_t));
        if (grown == NULL) {
            return 0;
        }
        *arr = grown;
        *cap = new_cap;
    }
    (*arr)[*count] = value;
    (*count)++;
    return 1;
}

static int append_u16(uint16_t **arr, size_t *count, size_t *cap, uint16_t value) {
    if (*count == *cap) {
        size_t new_cap = (*cap == 0u) ? 8u : (*cap * 2u);
        uint16_t *grown = realloc(*arr, new_cap * sizeof(uint16_t));
        if (grown == NULL) {
            return 0;
        }
        *arr = grown;
        *cap = new_cap;
    }
    (*arr)[*count] = value;
    (*count)++;
    return 1;
}

static int has_seen_id(const uint16_t *seen_ids, size_t seen_count, uint16_t id) {
    for (size_t i = 0; i < seen_count; i++) {
        if (seen_ids[i] == id) {
            return 1;
        }
    }
    return 0;
}

static int parse_and_classify_records(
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

    summary->total_records = (size_t)hdr->record_count;

    for (size_t i = 0; i < (size_t)hdr->record_count; i++) {
        uint8_t buf[EXPECTED_RECORD_SIZE];
        if (fread(buf, 1u, (size_t)hdr->record_size, fp) != (size_t)hdr->record_size) {
            fprintf(stderr, "Error: failed to read record %zu.\n", i);
            free(seen_ids);
            return 0;
        }

        RecordEntry *rec = &records[i];
        rec->index = i;
        rec->id = read_u16_le(&buf[0]);
        rec->status = buf[2];
        rec->type = buf[3];
        rec->data_length = read_u16_le(&buf[4]);
        rec->stored_checksum = read_u16_le(&buf[6]);
        rec->computed_checksum = 0u;
        rec->checksum_valid = 0;
        rec->payload_decoded = 0;

        memcpy(rec->filename, &buf[8], FILENAME_RAW_BYTES);
        rec->filename[FILENAME_RAW_BYTES] = '\0';

        memcpy(rec->raw_payload, &buf[24], PAYLOAD_MAX_BYTES);

        if (rec->status == STATUS_DELETED) {
            summary->deleted_records++;
        }

        int is_dup = has_seen_id(seen_ids, seen_count, rec->id);
        seen_ids[seen_count++] = rec->id;

        /* Priority-ordered classification: 1 -> 8 (first match wins) */
        if (rec->status != STATUS_ACTIVE && rec->status != STATUS_DELETED) {
            rec->classification = CLASS_DAMAGED_STATUS;
            summary->damaged_status++;
            summary->invalid_records++;
        } else if (rec->type != TYPE_TEXT && rec->type != TYPE_INT32 && rec->type != TYPE_COORD) {
            rec->classification = CLASS_DAMAGED_TYPE;
            summary->damaged_type++;
            summary->invalid_records++;
        } else if (rec->id == 0u || rec->id > 999u) {
            rec->classification = CLASS_INVALID_ID;
            summary->invalid_id++;
            summary->invalid_records++;
        } else if (!is_valid_length_for_type(rec->type, rec->data_length)) {
            rec->classification = CLASS_INVALID_LENGTH;
            summary->invalid_length++;
            summary->invalid_records++;
        } else {
            rec->computed_checksum = compute_checksum(rec->raw_payload, rec->data_length);
            rec->checksum_valid = (rec->computed_checksum == rec->stored_checksum);
            if (!rec->checksum_valid) {
                rec->classification = CLASS_BAD_CHECKSUM;
                summary->bad_checksum++;
                summary->invalid_records++;
            } else if (is_dup) {
                rec->classification = CLASS_DUPLICATE_ID;
                summary->duplicate_id++;
                summary->invalid_records++;
                if (!append_u16(&summary->duplicate_ids, &summary->duplicate_count,
                                &summary->duplicate_capacity, rec->id)) {
                    fprintf(stderr, "Error: out of memory recording duplicate ID.\n");
                    free(seen_ids);
                    return 0;
                }
            } else if (rec->status == STATUS_ACTIVE) {
                rec->classification = CLASS_VALID_ACTIVE;
                summary->valid_active++;
                decode_payload(rec);
            } else {
                rec->classification = CLASS_RECOVERED;
                summary->recovered_records++;
                decode_payload(rec);
                if (!append_size_t(&summary->recovered_indices, &summary->recovered_count,
                                 &summary->recovered_capacity, rec->index)) {
                    fprintf(stderr, "Error: out of memory recording recovered index.\n");
                    free(seen_ids);
                    return 0;
                }
            }
        }
    }

    free(seen_ids);
    return 1;
}

static const char *class_label(RecordClass cls) {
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

static void write_sanitized_filename(FILE *out, const char *raw_name) {
    for (size_t i = 0; i < FILENAME_RAW_BYTES && raw_name[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)raw_name[i];
        if (ch >= 32u && ch <= 126u) {
            fputc((int)ch, out);
        } else {
            fputc('?', out);
        }
    }
}

static void write_decoded_payload(FILE *out, const RecordEntry *rec) {
    if (!rec->payload_decoded) {
        return;
    }
    if (rec->type == TYPE_TEXT) {
        fprintf(out, "TEXT: \"");
        for (uint16_t i = 0; i < rec->data_length; i++) {
            unsigned char ch = (unsigned char)rec->decoded.text[i];
            if (ch >= 32u && ch <= 126u) {
                fputc((int)ch, out);
            } else {
                fprintf(out, "\\x%02X", (unsigned int)ch);
            }
        }
        fprintf(out, "\"\n");
    } else if (rec->type == TYPE_INT32) {
        size_t count = (size_t)rec->data_length / 4u;
        fprintf(out, "INT32: ");
        for (size_t i = 0; i < count; i++) {
            if (i > 0) {
                fprintf(out, ", ");
            }
            fprintf(out, "%d", rec->decoded.int32_values[i]);
        }
        fprintf(out, "\n");
    } else if (rec->type == TYPE_COORD) {
        fprintf(out, "COORD: %.6f, %.6f\n",
                rec->decoded.coord.latitude,
                rec->decoded.coord.longitude);
    }
}

static void write_report_to_stream(
    FILE *out,
    const char *source_path,
    const EvidenceHeader *hdr,
    const RecordEntry *records,
    const ForensicsSummary *summary
) {
    fprintf(out, "BINARY DATA FORENSICS AND RECOVERY REPORT\n");
    fprintf(out, "Source File: %s\n", source_path);
    fprintf(out, "Evidence No: %u | Header Size: %u | Record Count: %u | Record Size: %u\n\n",
            hdr->evidence_no, hdr->header_size, hdr->record_count, hdr->record_size);

    fprintf(out, "RECORD ANALYSIS\n");
    for (size_t i = 0; i < summary->total_records; i++) {
        const RecordEntry *rec = &records[i];
        fprintf(out, "[%02zu] ID-%u STATUS-0x%02X TYPE-%u LEN-%u FILE-\"",
                rec->index,
                (unsigned int)rec->id,
                (unsigned int)rec->status,
                (unsigned int)rec->type,
                (unsigned int)rec->data_length);
        write_sanitized_filename(out, rec->filename);
        fprintf(out, "\" %s\n", class_label(rec->classification));

        if (rec->classification == CLASS_RECOVERED || rec->classification == CLASS_VALID_ACTIVE) {
            write_decoded_payload(out, rec);
        }
    }

    fprintf(out, "\nSUMMARY\n");
    fprintf(out, "Total records: %zu\n", summary->total_records);
    fprintf(out, "Valid active records: %zu\n", summary->valid_active);
    fprintf(out, "Deleted records: %zu\n", summary->deleted_records);
    fprintf(out, "Recovered records: %zu\n", summary->recovered_records);
    fprintf(out, "Invalid records: %zu\n", summary->invalid_records);
    fprintf(out, "Damaged status: %zu\n", summary->damaged_status);
    fprintf(out, "Damaged type: %zu\n", summary->damaged_type);
    fprintf(out, "Invalid ID: %zu\n", summary->invalid_id);
    fprintf(out, "Invalid length: %zu\n", summary->invalid_length);
    fprintf(out, "Bad checksum: %zu\n", summary->bad_checksum);
    fprintf(out, "Duplicate ID: %zu\n", summary->duplicate_id);

    fprintf(out, "Duplicate IDs detected: ");
    if (summary->duplicate_count == 0u) {
        fprintf(out, "none\n");
    } else {
        for (size_t i = 0; i < summary->duplicate_count; i++) {
            if (i > 0) {
                fprintf(out, ", ");
            }
            fprintf(out, "%u", (unsigned int)summary->duplicate_ids[i]);
        }
        fprintf(out, "\n");
    }
}

static int save_report_file(
    const char *report_path,
    const char *source_path,
    const EvidenceHeader *hdr,
    const RecordEntry *records,
    const ForensicsSummary *summary
) {
    FILE *report_fp = fopen(report_path, "w");
    if (report_fp == NULL) {
        fprintf(stderr, "Error: unable to write report to '%s': %s\n",
                report_path, strerror(errno));
        return 0;
    }
    write_report_to_stream(report_fp, source_path, hdr, records, summary);
    if (fclose(report_fp) != 0) {
        fprintf(stderr, "Error: failed while closing '%s': %s\n",
                report_path, strerror(errno));
        return 0;
    }
    return 1;
}

static void build_test_report_path(const char *input_path, char *out_path, size_t out_size) {
    const char *base = input_path;
    for (const char *p = input_path; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            base = p + 1;
        }
    }

    char stem[128];
    size_t j = 0;
    for (size_t i = 0; base[i] != '\0' && j < sizeof(stem) - 1u; i++) {
        if (base[i] == '.') {
            break;
        }
        unsigned char ch = (unsigned char)base[i];
        if ((ch >= 'a' && ch <= 'z') ||
            (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') ||
            ch == '_' || ch == '-') {
            stem[j++] = (char)ch;
        } else {
            stem[j++] = '_';
        }
    }
    if (j == 0u) {
        strcpy(stem, "evidence");
    } else {
        stem[j] = '\0';
    }

    snprintf(out_path, out_size, "tests/report_%s.txt", stem);
}

static void free_summary(ForensicsSummary *summary) {
    free(summary->recovered_indices);
    summary->recovered_indices = NULL;
    summary->recovered_count = 0;
    summary->recovered_capacity = 0;

    free(summary->duplicate_ids);
    summary->duplicate_ids = NULL;
    summary->duplicate_count = 0;
    summary->duplicate_capacity = 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s <evidence_file> [options]\n"
            "Options:\n"
            "  -t, --save-test-report   Save an archived copy in tests/report_<name>.txt\n"
            "  -o <output_path>         Save an additional report to <output_path>\n"
            "  --no-default-report      Do not overwrite recovery_report.txt in root\n",
            prog != NULL ? prog : "forensics");
}

static int parse_cli_args(int argc, char *argv[], CliOptions *opts) {
    memset(opts, 0, sizeof(*opts));
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--save-test-report") == 0) {
            opts->save_in_tests_dir = 1;
        } else if (strcmp(argv[i], "--no-default-report") == 0) {
            opts->skip_default_report = 1;
        } else if (strcmp(argv[i], "-o") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "Error: -o requires an output file path.\n");
                return 0;
            }
            opts->custom_report_path = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "Error: unknown option '%s'.\n", argv[i]);
            return 0;
        } else if (opts->input_path == NULL) {
            opts->input_path = argv[i];
        } else {
            fprintf(stderr, "Error: unexpected extra argument '%s'.\n", argv[i]);
            return 0;
        }
    }
    return (opts->input_path != NULL && opts->input_path[0] != '\0');
}

int main(int argc, char *argv[]) {
    CliOptions opts;
    if (!parse_cli_args(argc, argv, &opts)) {
        print_usage(argc > 0 ? argv[0] : "forensics");
        return EXIT_FAILURE;
    }

    FILE *fp = fopen(opts.input_path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "Error: unable to open '%s': %s\n", opts.input_path, strerror(errno));
        return EXIT_FAILURE;
    }

    uint64_t actual_size = 0u;
    if (!get_file_size_bytes(fp, &actual_size)) {
        fprintf(stderr, "Error: unable to determine size of '%s'.\n", opts.input_path);
        fclose(fp);
        return EXIT_FAILURE;
    }

    EvidenceHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    if (!parse_and_validate_header(fp, actual_size, &hdr)) {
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

    if (!parse_and_classify_records(fp, &hdr, records, &summary)) {
        free(records);
        free_summary(&summary);
        fclose(fp);
        return EXIT_FAILURE;
    }

    fclose(fp);

    /* 1. Always output full report to stdout */
    write_report_to_stream(stdout, opts.input_path, &hdr, records, &summary);

    int ok = 1;

    /* 2. Write standard recovery_report.txt unless --no-default-report is passed */
    if (!opts.skip_default_report) {
        if (!save_report_file("recovery_report.txt", opts.input_path, &hdr, records, &summary)) {
            ok = 0;
        }
    }

    /* 3. Optional archive inside tests/ directory */
    if (ok && opts.save_in_tests_dir) {
        if (MAKE_DIR("tests") != 0 && errno != EEXIST) {
            fprintf(stderr, "Error: unable to create 'tests' directory: %s\n", strerror(errno));
            ok = 0;
        } else {
            char test_report_path[MAX_PATH_BUF];
            build_test_report_path(opts.input_path, test_report_path, sizeof(test_report_path));
            if (!save_report_file(test_report_path, opts.input_path, &hdr, records, &summary)) {
                ok = 0;
            } else {
                printf("\n[Saved test report to %s]\n", test_report_path);
            }
        }
    }

    /* 4. Optional custom output path via -o */
    if (ok && opts.custom_report_path != NULL) {
        if (!save_report_file(opts.custom_report_path, opts.input_path, &hdr, records, &summary)) {
            ok = 0;
        } else {
            printf("\n[Saved custom report to %s]\n", opts.custom_report_path);
        }
    }

    free(records);
    free_summary(&summary);
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
