//
//  BWCompactFilterSync.c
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

#include "BWCompactFilterSync.h"
#include "BWCompactBlockFilter.h"
#include <assert.h>

void BWFilterHeadersFromHashes(UInt256 prevHeader, const UInt256 filterHashes[], size_t count, UInt256 headers[])
{
    assert(filterHashes != NULL || count == 0);
    assert(headers != NULL || count == 0);

    for (size_t i = 0; i < count; i++) {
        prevHeader = BWCompactBlockFilterHeader(filterHashes[i], prevHeader);
        headers[i] = prevHeader;
    }
}

size_t BWFilterCheckpointsContradiction(const BWFilterCheckPoint table[], size_t tableCount,
                                        const UInt256 checkpoints[], size_t count)
{
    assert(table != NULL || tableCount == 0);
    assert(checkpoints != NULL || count == 0);

    for (size_t i = 0; i < tableCount; i++) {
        uint32_t height = table[i].height;
        size_t index;

        if (height == 0 || height % BW_FILTER_CHECKPOINT_INTERVAL != 0) continue;
        index = height/BW_FILTER_CHECKPOINT_INTERVAL - 1;
        if (index >= count) break; // table is sorted by height
        if (! UInt256Eq(checkpoints[index], UInt256Reverse(table[i].filterHeader))) return index;
    }

    return SIZE_MAX;
}

size_t BWFilterListsFirstDifference(const UInt256 *const lists[], const size_t counts[], size_t listsCount)
{
    size_t longest = 0;

    assert(lists != NULL || listsCount == 0);
    assert(counts != NULL || listsCount == 0);
    for (size_t i = 0; i < listsCount; i++) if (counts[i] > longest) longest = counts[i];

    for (size_t index = 0; index < longest; index++) {
        const UInt256 *first = NULL;

        for (size_t i = 0; i < listsCount; i++) {
            if (counts[i] <= index) continue;
            if (! first) first = &lists[i][index];
            else if (! UInt256Eq(*first, lists[i][index])) return index;
        }
    }

    return SIZE_MAX;
}

int BWFilterMissesBlockScripts(const uint8_t *filter, size_t filterLen, const BWFullBlock *block)
{
    UInt256 blockHash;

    assert(block != NULL);
    blockHash = block->header->blockHash;

    for (size_t i = 0; i < block->txCount; i++) {
        size_t n = BWFullBlockOutputScripts(block, i, NULL, NULL, 0);
        const uint8_t *scripts[n ? n : 1];
        size_t lens[n ? n : 1];

        n = BWFullBlockOutputScripts(block, i, scripts, lens, n);

        for (size_t j = 0; j < n; j++) {
            int match;

            if (lens[j] == 0 || scripts[j][0] == 0x6a) continue; // empty or OP_RETURN, not in the filter
            match = BWCompactBlockFilterMatchAny(filter, filterLen, blockHash, &scripts[j], &lens[j], 1);
            if (match < 0) return -1;
            if (match == 0) return 1;
        }
    }

    return 0;
}

size_t BWStrictMajority(const UInt256 values[], size_t count)
{
    assert(values != NULL || count == 0);

    for (size_t i = 0; i < count; i++) {
        size_t n = 0;

        for (size_t j = 0; j < count; j++) if (UInt256Eq(values[i], values[j])) n++;
        if (n >= (count + 2)/2) return i;
    }

    return SIZE_MAX;
}
