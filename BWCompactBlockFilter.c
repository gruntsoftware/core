//
//  BWCompactBlockFilter.c
//
//  Copyright (c) 2026 Grunt Software
//
//  Permission is hereby granted, free of charge, to any person obtaining a copy
//  of this software and associated documentation files (the "Software"), to deal
//  in the Software without restriction, including without limitation the rights
//  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//  copies of the Software, and to permit persons to whom the Software is
//  furnished to do so, subject to the following conditions:
//
//  The above copyright notice and this permission notice shall be included in
//  all copies or substantial portions of the Software.
//
//  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
//  THE SOFTWARE.

#include "BWCompactBlockFilter.h"
#include "BRCrypto.h"
#include "BRAddress.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

// high 64 bits of a 64x64 bit multiply, written without __int128 so it also builds for 32-bit targets
static uint64_t _mulhi64(uint64_t a, uint64_t b)
{
    uint64_t aL = a & 0xffffffff, aH = a >> 32, bL = b & 0xffffffff, bH = b >> 32;
    uint64_t ll = aL*bL, lh = aL*bH, hl = aH*bL, hh = aH*bH;
    uint64_t mid = (ll >> 32) + (lh & 0xffffffff) + (hl & 0xffffffff);

    return hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
}

// maps an item uniformly into [0, f) using siphash keyed with the first 16 bytes of the block hash
static uint64_t _hashToRange(const uint8_t *key16, const uint8_t *item, size_t itemLen, uint64_t f)
{
    return _mulhi64(BWSipHash24(key16, item, itemLen), f);
}

static int _u64Compare(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

    return (x < y) ? -1 : (x > y) ? 1 : 0;
}

// ---- bit stream, most significant bit first ----

typedef struct {
    const uint8_t *buf;
    size_t len, pos; // pos is in bits
} _BitReader;

static int _readBit(_BitReader *r, int *bit)
{
    if (r->pos >= r->len*8) return 0;
    *bit = (r->buf[r->pos/8] >> (7 - r->pos % 8)) & 1;
    r->pos++;
    return 1;
}

// reads one Golomb-Rice coded value, returns 0 if the stream ends first
static int _readGolombRice(_BitReader *r, uint64_t *value)
{
    uint64_t q = 0, rem = 0;
    int bit = 1;

    while (1) {
        if (! _readBit(r, &bit)) return 0;
        if (! bit) break;
        q++;
    }

    for (int i = 0; i < BW_COMPACT_BLOCK_FILTER_P; i++) {
        if (! _readBit(r, &bit)) return 0;
        rem = (rem << 1) | (uint64_t)bit;
    }

    *value = (q << BW_COMPACT_BLOCK_FILTER_P) | rem;
    return 1;
}

typedef struct {
    uint8_t *buf; // NULL to only count bits
    size_t len, pos; // pos is in bits
} _BitWriter;

static void _writeBit(_BitWriter *w, int bit)
{
    if (w->buf && w->pos < w->len*8 && bit) w->buf[w->pos/8] |= (uint8_t)(0x80 >> (w->pos % 8));
    w->pos++;
}

static void _writeGolombRice(_BitWriter *w, uint64_t value)
{
    for (uint64_t q = value >> BW_COMPACT_BLOCK_FILTER_P; q > 0; q--) _writeBit(w, 1);
    _writeBit(w, 0);
    for (int i = BW_COMPACT_BLOCK_FILTER_P - 1; i >= 0; i--) _writeBit(w, (value >> i) & 1);
}

// ---- filter element count header ----

// reads N, sets *off to the start of the GCS data, returns 0 if malformed
static int _readElementCount(const uint8_t *filter, size_t filterLen, uint64_t *n, size_t *off)
{
    size_t len = 0;

    if (! filter || filterLen == 0) return 0;
    *n = BRVarInt(filter, filterLen, &len);
    if (len == 0 || len > filterLen) return 0;
    // F = N*M must fit in 64 bits; real filters are far below this
    if (*n > UINT64_MAX/BW_COMPACT_BLOCK_FILTER_M) return 0;
    *off = len;
    return 1;
}

uint64_t BWCompactBlockFilterElementCount(const uint8_t *filter, size_t filterLen)
{
    uint64_t n = 0;
    size_t off = 0;

    return (_readElementCount(filter, filterLen, &n, &off)) ? n : 0;
}

int BWCompactBlockFilterMatchAny(const uint8_t *filter, size_t filterLen, UInt256 blockHash,
                                 const uint8_t *const items[], const size_t itemLens[], size_t itemsCount)
{
    uint64_t n = 0, f, value = 0, delta, *queries;
    size_t off = 0, qCount = 0, i, j;
    _BitReader r;
    int result = 0;

    assert(items != NULL || itemsCount == 0);
    assert(itemLens != NULL || itemsCount == 0);
    if (! _readElementCount(filter, filterLen, &n, &off)) return -1;
    if (n == 0 || itemsCount == 0) return 0;

    f = n*BW_COMPACT_BLOCK_FILTER_M;
    queries = malloc(itemsCount*sizeof(*queries));
    assert(queries != NULL);

    for (i = 0; i < itemsCount; i++) {
        if (itemLens[i] == 0 || ! items[i]) continue;
        queries[qCount++] = _hashToRange(blockHash.u8, items[i], itemLens[i], f);
    }

    qsort(queries, qCount, sizeof(*queries), _u64Compare);
    r = (_BitReader) { filter + off, filterLen - off, 0 };

    for (i = 0, j = 0; i < n && j < qCount; i++) {
        if (! _readGolombRice(&r, &delta)) { result = -1; break; }
        value += delta;

        while (j < qCount && queries[j] < value) j++;
        if (j < qCount && queries[j] == value) { result = 1; break; }
    }

    free(queries);
    return result;
}

typedef struct {
    const uint8_t *data;
    size_t len;
} _Item;

static int _itemCompare(const void *a, const void *b)
{
    const _Item *x = a, *y = b;

    if (x->len != y->len) return (x->len < y->len) ? -1 : 1;
    return memcmp(x->data, y->data, x->len);
}

size_t BWCompactBlockFilterBuild(uint8_t *buf, size_t bufLen, UInt256 blockHash,
                                 const uint8_t *const items[], const size_t itemLens[], size_t itemsCount)
{
    _Item *set = malloc((itemsCount ? itemsCount : 1)*sizeof(*set));
    uint64_t *hashes, n = 0, f, prev = 0;
    size_t i, nLen, dataLen;
    _BitWriter w = { NULL, 0, 0 };

    assert(set != NULL);
    assert(items != NULL || itemsCount == 0);
    assert(itemLens != NULL || itemsCount == 0);

    for (i = 0; i < itemsCount; i++) {
        if (itemLens[i] > 0 && items[i]) set[n++] = (_Item) { items[i], itemLens[i] };
    }

    qsort(set, (size_t)n, sizeof(*set), _itemCompare);

    for (i = 1, nLen = (n > 0) ? 1 : 0; i < n; i++) { // drop duplicates, the filter is a set
        if (_itemCompare(&set[i], &set[nLen - 1]) != 0) set[nLen++] = set[i];
    }

    n = nLen;
    f = n*BW_COMPACT_BLOCK_FILTER_M;
    hashes = malloc((n ? n : 1)*sizeof(*hashes));
    assert(hashes != NULL);
    for (i = 0; i < n; i++) hashes[i] = _hashToRange(blockHash.u8, set[i].data, set[i].len, f);
    qsort(hashes, (size_t)n, sizeof(*hashes), _u64Compare);
    free(set);

    for (i = 0, prev = 0; i < n; prev = hashes[i], i++) _writeGolombRice(&w, hashes[i] - prev); // count bits
    nLen = BRVarIntSize(n);
    dataLen = (w.pos + 7)/8;

    if (buf && nLen + dataLen <= bufLen) {
        BRVarIntSet(buf, bufLen, n);
        memset(buf + nLen, 0, dataLen);
        w = (_BitWriter) { buf + nLen, dataLen, 0 };
        for (i = 0, prev = 0; i < n; prev = hashes[i], i++) _writeGolombRice(&w, hashes[i] - prev);
    }

    free(hashes);
    return (! buf || nLen + dataLen <= bufLen) ? nLen + dataLen : 0;
}

UInt256 BWCompactBlockFilterHash(const uint8_t *filter, size_t filterLen)
{
    UInt256 hash = UINT256_ZERO;

    assert(filter != NULL || filterLen == 0);
    BRSHA256_2(&hash, filter, filterLen);
    return hash;
}

UInt256 BWCompactBlockFilterHeader(UInt256 filterHash, UInt256 prevHeader)
{
    uint8_t data[sizeof(UInt256)*2];
    UInt256 header = UINT256_ZERO;

    UInt256Set(data, filterHash);
    UInt256Set(&data[sizeof(UInt256)], prevHeader);
    BRSHA256_2(&header, data, sizeof(data));
    return header;
}
