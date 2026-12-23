// Deterministic CBOR for the TrustMesh protocol. No allocation, no dependencies.
// The writer emits exactly the encoding that src/trustmesh/cbor.py accepts. The caller writes map keys
// in order. The reader is bounds-checked everywhere, because its input comes from the network.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { TM_UINT = 0, TM_NINT = 1, TM_BYTES = 2, TM_TEXT = 3, TM_ARRAY = 4, TM_MAP = 5, TM_SIMPLE = 7 };
enum { TM_FALSE = 20, TM_TRUE = 21 };

typedef struct {
    uint8_t *buf;
    size_t cap, len;
    bool overflow;  // sticky: check once, after the last write
} tm_writer_t;

void tm_writer_init(tm_writer_t *w, uint8_t *buf, size_t cap);
void tm_put_int(tm_writer_t *w, int64_t value);
void tm_put_bytes(tm_writer_t *w, const uint8_t *data, size_t len);
void tm_put_text(tm_writer_t *w, const char *text);
void tm_put_array(tm_writer_t *w, size_t count);
void tm_put_map(tm_writer_t *w, size_t count);
void tm_put_bool(tm_writer_t *w, bool value);
void tm_put_double(tm_writer_t *w, double value);
void tm_put_raw(tm_writer_t *w, const uint8_t *data, size_t len);

typedef struct {
    const uint8_t *p, *end;
} tm_reader_t;

typedef struct {
    uint8_t major;
    uint64_t value;       // number, length, element count or simple value
    const uint8_t *data;  // content of byte and text strings
} tm_item_t;

// Read one item header (and, for strings, step over the content). False for malformed input.
bool tm_next(tm_reader_t *r, tm_item_t *item);
// Step over one complete item, including nested ones.
bool tm_skip(tm_reader_t *r);
// Look up a text key in the map at `map`. False when it is missing or anything is malformed.
bool tm_find(tm_reader_t map, const char *key, uint8_t major, tm_item_t *item);
