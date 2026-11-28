//
//  BWFullBlock.c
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

#include "BWFullBlock.h"
#include "BRCrypto.h"
#include "BRAddress.h"
#include "BRArray.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define BLOCK_HEADER_LENGTH 80

// reads a CompactSize at *off, returns 0 if it runs past len
static int _readVarInt(const uint8_t *buf, size_t len, size_t *off, uint64_t *value)
{
    size_t intLen = 0;

    if (*off >= len) return 0;
    *value = BRVarInt(&buf[*off], len - *off, &intLen);
    if (intLen == 0 || *off + intLen > len) return 0;
    *off += intLen;
    return 1;
}

// walks one non-segwit serialized transaction starting at *off, leaving *off at its end
// if tx is not NULL, the inputs and outputs are added to it. returns 0 if malformed
static int _walkTx(const uint8_t *buf, size_t len, size_t *off, BRTransaction *tx)
{
    uint64_t inCount, outCount, sLen;

    if (len - *off < sizeof(uint32_t)) return 0;
    if (tx) tx->version = UInt32GetLE(&buf[*off]);
    *off += sizeof(uint32_t);
    if (! _readVarInt(buf, len, off, &inCount)) return 0;
    if (inCount == 0) return 0; // segwit marker, or a transaction without inputs

    for (uint64_t i = 0; i < inCount; i++) {
        BRTxInput input = { UINT256_ZERO, 0, "", 0, NULL, 0, NULL, 0, 0 };

        if (len - *off < sizeof(UInt256) + sizeof(uint32_t)) return 0;
        input.txHash = UInt256Get(&buf[*off]);
        input.index = UInt32GetLE(&buf[*off + sizeof(UInt256)]);
        *off += sizeof(UInt256) + sizeof(uint32_t);
        if (! _readVarInt(buf, len, off, &sLen) || sLen > len - *off) return 0;
        if (tx) BRTxInputSetSignature(&input, &buf[*off], (size_t)sLen);
        *off += (size_t)sLen;

        if (len - *off < sizeof(uint32_t)) {
            if (tx) BRTxInputSetSignature(&input, NULL, 0);
            return 0;
        }

        input.sequence = UInt32GetLE(&buf[*off]);
        *off += sizeof(uint32_t);

        if (tx) {
            array_add(tx->inputs, input);
            tx->inCount = array_count(tx->inputs);
        }
    }

    if (! _readVarInt(buf, len, off, &outCount)) return 0;

    for (uint64_t i = 0; i < outCount; i++) {
        uint64_t amount;

        if (len - *off < sizeof(uint64_t)) return 0;
        amount = UInt64GetLE(&buf[*off]);
        *off += sizeof(uint64_t);
        if (! _readVarInt(buf, len, off, &sLen) || sLen > len - *off) return 0;
        if (tx) BRTransactionAddOutput(tx, amount, &buf[*off], (size_t)sLen);
        *off += (size_t)sLen;
    }

    if (len - *off < sizeof(uint32_t)) return 0;
    if (tx) tx->lockTime = UInt32GetLE(&buf[*off]);
    *off += sizeof(uint32_t);
    return 1;
}

// bitcoin merkle root, duplicating the last hash of odd levels. sets *mutated if two identical hashes are paired
// (CVE-2012-2459: such a tree has the same root as one with a duplicated transaction)
static UInt256 _merkleRoot(const UInt256 hashes[], size_t count, int *mutated)
{
    UInt256 *level, root = UINT256_ZERO;
    uint8_t pair[sizeof(UInt256)*2];

    *mutated = 0;
    if (count == 0) return root;
    level = malloc(count*sizeof(*level));
    assert(level != NULL);
    memcpy(level, hashes, count*sizeof(*level));

    while (count > 1) {
        size_t n = 0;

        for (size_t i = 0; i < count; i += 2) {
            size_t j = (i + 1 < count) ? i + 1 : i;

            if (j != i && UInt256Eq(level[i], level[j])) *mutated = 1;
            UInt256Set(pair, level[i]);
            UInt256Set(&pair[sizeof(UInt256)], level[j]);
            BRSHA256_2(&level[n++], pair, sizeof(pair));
        }

        count = n;
    }

    root = level[0];
    free(level);
    return root;
}

BWFullBlock *BWFullBlockParse(const uint8_t *buf, size_t bufLen)
{
    BWFullBlock *block;
    size_t off = BLOCK_HEADER_LENGTH;
    uint64_t txCount;
    int mutated = 0;

    assert(buf != NULL || bufLen == 0);
    if (! buf || bufLen < BLOCK_HEADER_LENGTH) return NULL;
    if (! _readVarInt(buf, bufLen, &off, &txCount) || txCount == 0) return NULL;
    // a transaction is at least 51 bytes (one input, no outputs), this bounds the allocations below
    if (txCount > (bufLen - off)/51) return NULL;

    block = calloc(1, sizeof(*block));
    assert(block != NULL);
    block->txCount = (size_t)txCount;
    block->txOffsets = malloc(block->txCount*sizeof(*block->txOffsets));
    block->txLens = malloc(block->txCount*sizeof(*block->txLens));
    block->txHashes = malloc(block->txCount*sizeof(*block->txHashes));
    assert(block->txOffsets != NULL && block->txLens != NULL && block->txHashes != NULL);

    for (size_t i = 0; i < block->txCount; i++) {
        size_t start = off;

        if (! _walkTx(buf, bufLen, &off, NULL)) { BWFullBlockFree(block); return NULL; }
        block->txOffsets[i] = start;
        block->txLens[i] = off - start;
        BRSHA256_2(&block->txHashes[i], &buf[start], off - start);
    }

    if (off != bufLen) { BWFullBlockFree(block); return NULL; } // trailing data, e.g. an MWEB extension block

    block->header = BRMerkleBlockParse(buf, BLOCK_HEADER_LENGTH);

    if (! block->header ||
        ! UInt256Eq(_merkleRoot(block->txHashes, block->txCount, &mutated), block->header->merkleRoot) || mutated) {
        BWFullBlockFree(block);
        return NULL;
    }

    block->data = malloc(bufLen);
    assert(block->data != NULL);
    memcpy(block->data, buf, bufLen);
    block->dataLen = bufLen;
    return block;
}

BRTransaction *BWFullBlockTransaction(const BWFullBlock *block, size_t index)
{
    BRTransaction *tx;
    size_t off, end;

    assert(block != NULL);
    if (index >= block->txCount) return NULL;
    off = block->txOffsets[index];
    end = off + block->txLens[index];
    tx = BRTransactionNew();

    if (! _walkTx(block->data, end, &off, tx)) { // can't happen, the block was walked when parsed
        BRTransactionFree(tx);
        return NULL;
    }

    tx->txHash = block->txHashes[index];
    return tx;
}

size_t BWFullBlockOutputScripts(const BWFullBlock *block, size_t index, const uint8_t *scripts[],
                                size_t scriptLens[], size_t scriptsCount)
{
    const uint8_t *buf;
    size_t off, len, n = 0;
    uint64_t count, sLen;

    assert(block != NULL);
    assert(scripts == NULL || scriptLens != NULL);
    if (index >= block->txCount) return 0;
    buf = block->data;
    off = block->txOffsets[index] + sizeof(uint32_t);
    len = block->txOffsets[index] + block->txLens[index];

    // the block was validated when parsed, so the reads below stay in range
    _readVarInt(buf, len, &off, &count);

    for (uint64_t i = 0; i < count; i++) { // skip inputs
        off += sizeof(UInt256) + sizeof(uint32_t);
        _readVarInt(buf, len, &off, &sLen);
        off += (size_t)sLen + sizeof(uint32_t);
    }

    _readVarInt(buf, len, &off, &count);
    if (! scripts) return (size_t)count;

    for (uint64_t i = 0; i < count && n < scriptsCount; i++) {
        off += sizeof(uint64_t);
        _readVarInt(buf, len, &off, &sLen);
        scripts[n] = &buf[off], scriptLens[n] = (size_t)sLen, n++;
        off += (size_t)sLen;
    }

    return n;
}

void BWFullBlockFree(BWFullBlock *block)
{
    if (! block) return;
    if (block->header) BRMerkleBlockFree(block->header);
    free(block->data);
    free(block->txOffsets);
    free(block->txLens);
    free(block->txHashes);
    free(block);
}
