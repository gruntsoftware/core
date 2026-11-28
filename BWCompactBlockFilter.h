//
//  BWCompactBlockFilter.h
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

#ifndef BWCompactBlockFilter_h
#define BWCompactBlockFilter_h

#include "BRInt.h"
#include <stddef.h>
#include <inttypes.h>

#ifdef __cplusplus
extern "C" {
#endif

// BIP158 compact block filters: https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki
// A filter is a CompactSize element count N followed by a Golomb-Rice coded set (GCS) of the elements' hashes.
// Only the "basic" filter type is supported. Its elements are the block's output scripts (excluding empty scripts
// and scripts starting with OP_RETURN) and the scripts of the outputs spent by the block's inputs, excluding the
// coinbase input.

#define BW_COMPACT_BLOCK_FILTER_BASIC 0x00   // filter type byte used in getcfilters/getcfheaders/getcfcheckpt
#define BW_COMPACT_BLOCK_FILTER_P     19     // Golomb-Rice parameter for basic filters
#define BW_COMPACT_BLOCK_FILTER_M     784931 // inverse false-positive rate for basic filters

// returns 1 if any of the given items is in the filter for the block with blockHash, 0 if none are, or -1 if the
// filter is malformed. empty items are ignored. a match can be a false positive, about 1 in 784931 per item
int BWCompactBlockFilterMatchAny(const uint8_t *filter, size_t filterLen, UInt256 blockHash,
                                 const uint8_t *const items[], const size_t itemLens[], size_t itemsCount);

// builds a filter from the given items for the block with blockHash; duplicate and empty items are dropped
// returns number of bytes written to buf, or total bufLen needed if buf is NULL
size_t BWCompactBlockFilterBuild(uint8_t *buf, size_t bufLen, UInt256 blockHash,
                                 const uint8_t *const items[], const size_t itemLens[], size_t itemsCount);

// number of elements in the filter, or 0 if the filter is empty or malformed
uint64_t BWCompactBlockFilterElementCount(const uint8_t *filter, size_t filterLen);

// double-sha256 of the serialized filter, as committed to by the filter header chain
UInt256 BWCompactBlockFilterHash(const uint8_t *filter, size_t filterLen);

// filter header: double-sha256(filterHash || prevHeader); prevHeader is UINT256_ZERO for the genesis block
UInt256 BWCompactBlockFilterHeader(UInt256 filterHash, UInt256 prevHeader);

#ifdef __cplusplus
}
#endif

#endif // BWCompactBlockFilter_h
