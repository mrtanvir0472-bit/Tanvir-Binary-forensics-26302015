#include "../include/forensics.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
static const char *L[] = {"UNKNOWN", "DAMAGED_STATUS", "DAMAGED_TYPE", "INVALID_ID", "INVALID_LENGTH", "BAD_CHECKSUM", "DUPLICATE_ID", "VALID_ACTIVE", "RECOVERED"};
static uint32_t le(const uint8_t *p, int n) { uint32_t v = 0; while (n--) v = (v << 8) | p[n]; return v; }   /* little-endian from bytes */
static RecordClass classify(const RecordEntry *r, int dup) {          /* first matching rule wins */
    unsigned s = 0, n = r->data_length, t = r->type; for (unsigned i = 0; i < n && i < 24; i++) s += r->raw_payload[i];
    return (r->status != STATUS_ACTIVE && r->status != STATUS_DELETED) ? CLASS_DAMAGED_STATUS
         : (t < TYPE_TEXT || t > TYPE_COORD) ? CLASS_DAMAGED_TYPE
         : (r->id == 0 || r->id > 999) ? CLASS_INVALID_ID
         : (n < 1 || n > 24 || (t == TYPE_INT32 && n % 4) || (t == TYPE_COORD && n != 8)) ? CLASS_INVALID_LENGTH
         : ((s & 0xFFFFu) != r->stored_checksum) ? CLASS_BAD_CHECKSUM
         : dup ? CLASS_DUPLICATE_ID : (r->status == STATUS_ACTIVE) ? CLASS_VALID_ACTIVE : CLASS_RECOVERED;
}
static void show(FILE *o, const RecordEntry *r) {                     /* decode payload through the union */
    DecodedPayload d = {{0}}; uint32_t w[2] = {le(r->raw_payload, 4), le(r->raw_payload + 4, 4)};
    if (r->type == TYPE_TEXT) { memcpy(d.text, r->raw_payload, r->data_length); fprintf(o, "TEXT: \"%s\"\n", d.text); }
    else if (r->type == TYPE_COORD) { memcpy(&d.coord, w, sizeof d.coord); fprintf(o, "COORD: %.6f, %.6f\n", d.coord.latitude, d.coord.longitude); }
    else { fputs("INT32: ", o);
        for (int i = 0; i < r->data_length / 4; i++) { d.int32_values[i] = (int32_t)le(r->raw_payload + 4 * i, 4); fprintf(o, i ? ", %d" : "%d", d.int32_values[i]); }
        fputc('\n', o); }
}
static void report(FILE *o, const char *src, const EvidenceHeader *h, const RecordEntry *rs) {
    size_t c[9] = {0}, del = 0, n = h->record_count;
    fprintf(o, "BINARY DATA FORENSICS AND RECOVERY REPORT\nSource File: %s\nEvidence No: %u | Header Size: %u | Record Count: %u | Record Size: %u\n\nRECORD ANALYSIS\n",
            src, h->evidence_no, h->header_size, h->record_count, h->record_size);
    for (size_t i = 0; i < n; i++) {
        const RecordEntry *r = &rs[i]; c[r->classification]++; del += (r->status == STATUS_DELETED);
        fprintf(o, "[%02zu] ID-%u STATUS-0x%02X TYPE-%u LEN-%u FILE-\"%s\" %s\n", i, (unsigned)r->id, (unsigned)r->status,
                (unsigned)r->type, (unsigned)r->data_length, r->filename, L[r->classification]);
        if (r->classification >= CLASS_VALID_ACTIVE) show(o, r); }
    fprintf(o, "\nSUMMARY\nTotal records: %zu\nValid active records: %zu\nDeleted records: %zu\nRecovered records: %zu\n", n, c[7], del, c[8]);
    fprintf(o, "Invalid records: %zu\nDamaged status: %zu\nDamaged type: %zu\nInvalid ID: %zu\nInvalid length: %zu\nBad checksum: %zu\n"
               "Duplicate ID: %zu\nDuplicate IDs detected: ", c[1] + c[2] + c[3] + c[4] + c[5] + c[6], c[1], c[2], c[3], c[4], c[5], c[6]);
    if (!c[6]) fputs("none", o);
    for (size_t i = 0, k = 0; i < n; i++) if (rs[i].classification == CLASS_DUPLICATE_ID) fprintf(o, k++ ? ", %u" : "%u", (unsigned)rs[i].id);
    fputc('\n', o); }
int main(int argc, char *argv[]) {
    uint8_t b[EXPECTED_RECORD_SIZE] = {0}; EvidenceHeader h; RecordEntry *rs; long sz = -1; FILE *fp, *out;
    if (argc != 2) { fprintf(stderr, "Usage: %s <evidence_file>\n", argv[0]); return EXIT_FAILURE; }
    if (!(fp = fopen(argv[1], "rb"))) { perror(argv[1]); return EXIT_FAILURE; }          /* read-only binary mode */
    if (fseek(fp, 0L, SEEK_END) || (sz = ftell(fp)) < 0 || fseek(fp, 0L, SEEK_SET) || fread(b, 1, EXPECTED_HEADER_SIZE, fp) != EXPECTED_HEADER_SIZE) sz = -1;
    uint16_t *f[] = {&h.version, &h.record_count, &h.record_size, &h.header_size, &h.evidence_no, &h.reserved};
    for (int i = 0; i < 6; i++) *f[i] = (uint16_t)le(b + 4 + 2 * i, 2);   /* header fields, little-endian */
    int bad = h.version != EXPECTED_VERSION || h.record_count != EXPECTED_RECORD_COUNT || h.record_size != EXPECTED_RECORD_SIZE || h.header_size != EXPECTED_HEADER_SIZE || h.reserved != EXPECTED_RESERVED;
    if (sz < 0 || memcmp(b, "CIUF", 4) || bad || sz != 976) {
        fprintf(stderr, memcmp(b, "CIUF", 4) ? "Error: invalid magic bytes (expected 'CIUF').\n" : bad ? "Error: invalid header field.\n" : "Error: file size mismatch (actual %ld bytes, expected 976 bytes).\n", sz); fclose(fp); return EXIT_FAILURE; }
    if (!(rs = calloc(h.record_count, sizeof *rs))) { fputs("Error: out of memory.\n", stderr); fclose(fp); return EXIT_FAILURE; }
    for (size_t i = 0; i < h.record_count && fread(b, 1, h.record_size, fp) == h.record_size; i++) {
        RecordEntry *r = &rs[i]; int dup = 0;
        r->id = (uint16_t)le(b, 2); r->status = b[2]; r->type = b[3]; r->data_length = (uint16_t)le(b + 4, 2); r->stored_checksum = (uint16_t)le(b + 6, 2);
        memcpy(r->filename, b + 8, FILENAME_RAW_BYTES); memcpy(r->raw_payload, b + 24, PAYLOAD_MAX_BYTES);
        for (size_t j = 0; j < i; j++) dup |= (rs[j].id == r->id);
        r->classification = classify(r, dup); }
    fclose(fp); report(stdout, argv[1], &h, rs);
    if ((out = fopen("recovery_report.txt", "w"))) { report(out, argv[1], &h, rs); fclose(out); }
    free(rs); return EXIT_SUCCESS;
}
