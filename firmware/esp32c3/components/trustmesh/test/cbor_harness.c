// Host test for tm_cbor.c. tests/test_esp32.py compiles it with AddressSanitizer and
// UndefinedBehaviorSanitizer and compares every answer with the Python implementation.
//
//   cbor_harness encode   print one message that uses every writer function, as hex
//   cbor_harness decode   stdin: records of 4-byte length + bytes. For each: is it one complete item, and
//                         what does tm_find() return for the key "id"?
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tm_cbor.h"

static int encode(void)
{
    static const int64_t numbers[] = {0, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296, -1, -24, -25, -70001};
    uint8_t buf[512], blob[300];
    tm_writer_t w;
    memset(blob, 0xab, sizeof blob);
    tm_writer_init(&w, buf, sizeof buf);
    tm_put_array(&w, 6);
    tm_put_array(&w, sizeof numbers / sizeof *numbers);
    for (size_t i = 0; i < sizeof numbers / sizeof *numbers; i++) {
        tm_put_int(&w, numbers[i]);
    }
    tm_put_bytes(&w, blob, sizeof blob);
    tm_put_text(&w, "text");
    tm_put_map(&w, 2);
    tm_put_text(&w, "no"), tm_put_bool(&w, false);
    tm_put_text(&w, "yes"), tm_put_bool(&w, true);
    tm_put_double(&w, 21.5);
    tm_put_raw(&w, (const uint8_t *)"\x81\x01", 2);
    if (w.overflow) {
        return 1;
    }
    for (size_t i = 0; i < w.len; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
    // A writer that is one byte too small must report it and must not write past its end.
    uint8_t *small = malloc(w.len - 1);
    tm_writer_t tight;
    tm_writer_init(&tight, small, w.len - 1);
    tm_put_raw(&tight, buf, w.len - 2);
    tm_put_text(&tight, "a");
    printf("%d\n", tight.overflow);
    free(small);
    return 0;
}

static int decode(void)
{
    uint8_t head[4];
    while (fread(head, 1, 4, stdin) == 4) {
        size_t len = (size_t)head[0] << 24 | head[1] << 16 | head[2] << 8 | head[3];
        uint8_t *data = malloc(len ? len : 1);  // exact size: the sanitizer sees any read past the end
        if (fread(data, 1, len, stdin) != len) {
            return 1;
        }
        tm_reader_t r = {data, data + len}, map = r;
        tm_item_t item;
        bool complete = tm_skip(&r) && r.p == r.end;
        bool found = tm_find(map, "id", TM_UINT, &item);
        printf("%d %d %llu\n", complete, found, found ? (unsigned long long)item.value : 0ULL);
        free(data);
    }
    return 0;
}

int main(int argc, char **argv)
{
    return argc == 2 && strcmp(argv[1], "encode") == 0 ? encode() : decode();
}
