//
//  BWFullBlock.h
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

#ifndef BWFullBlock_h
#define BWFullBlock_h

#include "BRMerkleBlock.h"
#include "BRTransaction.h"
#include "BRInt.h"
#include <stddef.h>
#include <inttypes.h>

#ifdef __cplusplus
extern "C" {
#endif

// A full block as sent in a "block" message, used by compact filter (BIP157) sync after a filter matches.
// Blocks must be requested with inv type MSG_BLOCK (2), which litecoin nodes send without segwit witness data and
// without MWEB extension data. Transaction ids and output scripts don't depend on either, so a wallet loses nothing.
// Transactions are parsed lazily: the block keeps the raw bytes and the byte range and id of each transaction.

typedef struct {
    BRMerkleBlock *header;  // header only (no merkle branch), owned by the block
    uint8_t *data;          // raw serialized block
    size_t dataLen;
    size_t txCount;
    size_t *txOffsets;      // byte offset of each transaction in data
    size_t *txLens;         // serialized length of each transaction
    UInt256 *txHashes;      // transaction ids, in block order
} BWFullBlock;

// parses a serialized block. returns NULL if it's malformed, contains segwit-serialized transactions, has trailing
// data, or its transactions don't hash to the header's merkle root (including the CVE-2012-2459 duplicate-transaction
// mutation). proof-of-work is checked separately with BRMerkleBlockIsValid(block->header, ...)
// the result must be freed by calling BWFullBlockFree()
BWFullBlock *BWFullBlockParse(const uint8_t *buf, size_t bufLen);

// returns a newly allocated transaction for the transaction at index, or NULL if index is out of range
// the result must be freed by calling BRTransactionFree()
BRTransaction *BWFullBlockTransaction(const BWFullBlock *block, size_t index);

// writes the output scripts of the transaction at index to scripts/scriptLens (pointing into block->data)
// returns the number of outputs, or the total number available if scripts is NULL
size_t BWFullBlockOutputScripts(const BWFullBlock *block, size_t index, const uint8_t *scripts[],
                                size_t scriptLens[], size_t scriptsCount);

// frees the block and its header
void BWFullBlockFree(BWFullBlock *block);

#ifdef __cplusplus
}
#endif

#endif // BWFullBlock_h
