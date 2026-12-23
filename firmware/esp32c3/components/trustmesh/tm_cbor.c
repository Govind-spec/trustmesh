#include "tm_cbor.h"

#include <string.h>

#define MAX_DEPTH 8

void tm_writer_init(tm_writer_t *w, uint8_t *buf, size_t cap)
{
    *w = (tm_writer_t){.buf = buf, .cap = cap};
}

void tm_put_raw(tm_writer_t *w, const uint8_t *data, size_t len)
{
    if (w->overflow || len > w->cap - w->len) {
        w->overflow = true;
        return;
    }
    if (len > 0) {
        memcpy(w->buf + w->len, data, len);
        w->len += len;
    }
}

static void put_head(tm_writer_t *w, uint8_t major, uint64_t value)
{
    uint8_t head[9];
    int width = value < 24 ? 0 : value <= 0xff ? 1 : value <= 0xffff ? 2 : value <= 0xffffffff ? 4 : 8;
    uint8_t info = width == 0 ? (uint8_t)value : width == 1 ? 24 : width == 2 ? 25 : width == 4 ? 26 : 27;
    head[0] = (uint8_t)(major << 5) | info;
    for (int i = 0; i < width; i++) {
        head[1 + i] = (uint8_t)(value >> (8 * (width - 1 - i)));
    }
    tm_put_raw(w, head, 1 + width);
}

void tm_put_int(tm_writer_t *w, int64_t value)
{
    if (value >= 0) {
        put_head(w, TM_UINT, (uint64_t)value);
    } else {
        put_head(w, TM_NINT, (uint64_t)(-1 - value));
    }
}

void tm_put_bytes(tm_writer_t *w, const uint8_t *data, size_t len)
{
    put_head(w, TM_BYTES, len);
    tm_put_raw(w, data, len);
}

void tm_put_text(tm_writer_t *w, const char *text)
{
    size_t len = strlen(text);
    put_head(w, TM_TEXT, len);
    tm_put_raw(w, (const uint8_t *)text, len);
}

void tm_put_array(tm_writer_t *w, size_t count) { put_head(w, TM_ARRAY, count); }

void tm_put_map(tm_writer_t *w, size_t count) { put_head(w, TM_MAP, count); }

void tm_put_bool(tm_writer_t *w, bool value) { put_head(w, TM_SIMPLE, value ? TM_TRUE : TM_FALSE); }

void tm_put_double(tm_writer_t *w, double value)
{
    uint64_t bits;
    uint8_t out[9] = {0xfb};
    memcpy(&bits, &value, sizeof bits);
    for (int i = 0; i < 8; i++) {
        out[1 + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    tm_put_raw(w, out, sizeof out);
}

bool tm_next(tm_reader_t *r, tm_item_t *item)
{
    if (r->p >= r->end) {
        return false;
    }
    uint8_t first = *r->p++;
    uint8_t info = first & 0x1f;
    *item = (tm_item_t){.major = first >> 5, .value = info};
    if (info > 27) {
        return false;  // indefinite lengths and reserved values
    }
    if (info >= 24) {
        size_t width = (size_t)1 << (info - 24);
        if ((size_t)(r->end - r->p) < width) {
            return false;
        }
        item->value = 0;
        for (size_t i = 0; i < width; i++) {
            item->value = item->value << 8 | *r->p++;
        }
    }
    if (item->major == TM_BYTES || item->major == TM_TEXT) {
        if (item->value > (uint64_t)(r->end - r->p)) {
            return false;
        }
        item->data = r->p;
        r->p += item->value;
    }
    return true;
}

static bool skip(tm_reader_t *r, int depth)
{
    tm_item_t item;
    if (depth > MAX_DEPTH || !tm_next(r, &item)) {
        return false;
    }
    if (item.major != TM_ARRAY && item.major != TM_MAP) {
        return item.major != 6;  // tags are not part of the protocol
    }
    if (item.value > (uint64_t)(r->end - r->p)) {
        return false;  // every element needs at least one byte
    }
    uint64_t count = item.major == TM_MAP ? item.value * 2 : item.value;
    while (count-- > 0) {
        if (!skip(r, depth + 1)) {
            return false;
        }
    }
    return true;
}

bool tm_skip(tm_reader_t *r) { return skip(r, 0); }

bool tm_find(tm_reader_t map, const char *key, uint8_t major, tm_item_t *item)
{
    tm_item_t head, name;
    if (!tm_next(&map, &head) || head.major != TM_MAP || head.value > (uint64_t)(map.end - map.p)) {
        return false;
    }
    for (uint64_t i = 0; i < head.value; i++) {
        if (!tm_next(&map, &name) || name.major != TM_TEXT) {
            return false;
        }
        if (name.value == strlen(key) && memcmp(name.data, key, name.value) == 0) {
            return tm_next(&map, item) && item->major == major;
        }
        if (!tm_skip(&map)) {
            return false;
        }
    }
    return false;
}
