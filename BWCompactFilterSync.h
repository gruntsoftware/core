//
//  BWCompactFilterSync.h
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

#ifndef BWCompactFilterSync_h
#define BWCompactFilterSync_h

#include "BRChainParams.h"
#include "BWFullBlock.h"
#include "BRInt.h"
#include <stddef.h>
#include <inttypes.h>

#ifdef __cplusplus
extern "C" {
#endif

// The rules BRPeerManager uses to decide which compact filter peers to trust, kept separate from its peer state so
// they can be tested on their own. They follow ltcsuite/neutrino's blockmanager.go and verification.go.

#define BW_FILTER_CHECKPOINT_INTERVAL 1000 // getcfcheckpt reports the filter header at every 1000th block

// writes to headers the filter header chain that filterHashes extend from prevHeader: headers[i] is the filter header
// of the block at the height of filterHashes[i]
void BWFilterHeadersFromHashes(UInt256 prevHeader, const UInt256 filterHashes[], size_t count, UInt256 headers[]);

// checks a cfcheckpt list, where checkpoints[i] is the filter header at height (i + 1)*1000, against the hardcoded
// filter checkpoints in table. returns the index of the first entry that contradicts table, or SIZE_MAX if none do
size_t BWFilterCheckpointsContradiction(const BWFilterCheckPoint table[], size_t tableCount,
                                        const UInt256 checkpoints[], size_t count);

// first index where any two of the lists that are long enough to have it differ, or SIZE_MAX if they all agree as
// far as they go. lists[i] has counts[i] entries
size_t BWFilterListsFirstDifference(const UInt256 *const lists[], const size_t counts[], size_t listsCount);

// checks a filter against the block it's for. every non-empty output script that doesn't start with OP_RETURN must
// match a correct basic filter. returns 1 if one doesn't, 0 if they all do, or -1 if the filter is malformed. the
// scripts the inputs spend aren't checked: the block has no witness data and the spent outputs aren't known
int BWFilterMissesBlockScripts(const uint8_t *filter, size_t filterLen, const BWFullBlock *block);

// index of a value held by a strict majority, at least (count + 2)/2 of count values, or SIZE_MAX if there isn't one
// (the threshold neutrino's resolveFilterMismatchFromBlock() uses)
size_t BWStrictMajority(const UInt256 values[], size_t count);

#ifdef __cplusplus
}
#endif

#endif // BWCompactFilterSync_h
