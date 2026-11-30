//
//  BRPeer.h
//
//  Created by Aaron Voisine on 9/2/15.
//  Copyright (c) 2015 breadwallet LLC.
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

#ifndef BRPeer_h
#define BRPeer_h

#include "BRTransaction.h"
#include "BRMerkleBlock.h"
#include "BWFullBlock.h"
#include "BRAddress.h"
#include "BRInt.h"
#include <stddef.h>
#include <inttypes.h>

#define peer_log(peer, ...) _peer_log("%s:%"PRIu16" " _va_first(__VA_ARGS__, NULL) "\n", BRPeerHost(peer),\
                                      (peer)->port, _va_rest(__VA_ARGS__, NULL))
#define _va_first(first, ...) first
#define _va_rest(first, ...) __VA_ARGS__

#if defined(TARGET_OS_MAC) && defined(__OBJC__)
#import <Foundation/Foundation.h>
#define _peer_log(...) NSLog(__VA_ARGS__)
#elif defined(__ANDROID__)
#include <android/log.h>
#define _peer_log(...) __android_log_print(ANDROID_LOG_INFO, "bread", __VA_ARGS__)
#else
#include <stdio.h>
#define _peer_log(...) printf(__VA_ARGS__)
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define SERVICES_NODE_NETWORK 0x01 // services value indicating a node carries full blocks, not just headers
#define SERVICES_NODE_BLOOM   0x04 // BIP111: https://github.com/bitcoin/bips/blob/master/bip-0111.mediawiki
#define BW_SERVICES_NODE_COMPACT_FILTERS 0x40 // BIP157: https://github.com/bitcoin/bips/blob/master/bip-0157.mediawiki

#define BW_VERSION "2.1"
#define USER_AGENT "/brainwallet-core:" BW_VERSION "/"

// explanation of message types at: https://en.bitcoin.it/wiki/Protocol_specification
#define MSG_VERSION     "version"
#define MSG_VERACK      "verack"
#define MSG_ADDR        "addr"
#define MSG_INV         "inv"
#define MSG_GETDATA     "getdata"
#define MSG_NOTFOUND    "notfound"
#define MSG_GETBLOCKS   "getblocks"
#define MSG_GETHEADERS  "getheaders"
#define MSG_TX          "tx"
#define MSG_BLOCK       "block"
#define MSG_HEADERS     "headers"
#define MSG_GETADDR     "getaddr"
#define MSG_MEMPOOL     "mempool"
#define MSG_PING        "ping"
#define MSG_PONG        "pong"
#define MSG_FILTERLOAD  "filterload"
#define MSG_FILTERADD   "filteradd"
#define MSG_FILTERCLEAR "filterclear"
#define MSG_MERKLEBLOCK "merkleblock"
#define MSG_ALERT       "alert"
#define MSG_REJECT      "reject"   // described in BIP61: https://github.com/bitcoin/bips/blob/master/bip-0061.mediawiki
#define MSG_FEEFILTER   "feefilter"// described in BIP133 https://github.com/bitcoin/bips/blob/master/bip-0133.mediawiki

// BIP157 compact block filter messages, and BIP130 sendheaders
#define BW_MSG_GETCFILTERS  "getcfilters"
#define BW_MSG_CFILTER      "cfilter"
#define BW_MSG_GETCFHEADERS "getcfheaders"
#define BW_MSG_CFHEADERS    "cfheaders"
#define BW_MSG_GETCFCHECKPT "getcfcheckpt"
#define BW_MSG_CFCHECKPT    "cfcheckpt"
#define BW_MSG_SENDHEADERS  "sendheaders"

#define BW_MAX_CFILTERS_REQUEST  1000 // BIP157 limit on blocks per getcfilters
#define BW_MAX_CFHEADERS_REQUEST 2000 // BIP157 limit on blocks per getcfheaders

#define REJECT_INVALID     0x10 // transaction is invalid for some reason (invalid signature, output value > input, etc)
#define REJECT_SPENT       0x12 // an input is already spent
#define REJECT_NONSTANDARD 0x40 // not mined/relayed because it is "non-standard" (type or version unknown by server)
#define REJECT_DUST        0x41 // one or more output amounts are below the 'dust' threshold
#define REJECT_LOWFEE      0x42 // transaction does not have enough fee/priority to be relayed or mined

typedef enum {
    BRPeerStatusDisconnected = 0,
    BRPeerStatusConnecting,
    BRPeerStatusConnected
} BRPeerStatus;

typedef struct {
    UInt128 address; // IPv6 address of peer
    uint16_t port; // port number for peer connection
    uint64_t services; // bitcoin network services supported by peer
    uint64_t timestamp; // timestamp reported by peer
    uint8_t flags; // scratch variable
} BRPeer;

#define BR_PEER_NONE ((BRPeer) { UINT128_ZERO, 0, 0, 0, 0 })

// NOTE: BRPeer functions are not thread-safe

// returns a newly allocated BRPeer struct that must be freed by calling BRPeerFree()
BRPeer *BRPeerNew(uint32_t magicNumber);

// info is a void pointer that will be passed along with each callback call
// void connected(void *) - called when peer handshake completes successfully
// void disconnected(void *, int) - called when peer connection is closed, error is an errno.h code
// void relayedPeers(void *, const BRPeer[], size_t) - called when an "addr" message is received from peer
// void relayedTx(void *, BRTransaction *) - called when a "tx" message is received from peer
// void hasTx(void *, UInt256 txHash) - called when an "inv" message with an already-known tx hash is received from peer
// void rejectedTx(void *, UInt256 txHash, uint8_t) - called when a "reject" message is received from peer
// void relayedBlock(void *, BRMerkleBlock *) - called when a "merkleblock" or "headers" message is received from peer
// void notfound(void *, const UInt256[], size_t, const UInt256[], size_t) - called when "notfound" message is received
// BRTransaction *requestedTx(void *, UInt256) - called when "getdata" message with a tx hash is received from peer
// int networkIsReachable(void *) - must return true when networking is available, false otherwise
// void threadCleanup(void *) - called before a thread terminates to faciliate any needed cleanup
void BRPeerSetCallbacks(BRPeer *peer, void *info,
                        void (*connected)(void *info),
                        void (*disconnected)(void *info, int error),
                        void (*relayedPeers)(void *info, const BRPeer peers[], size_t peersCount),
                        void (*relayedTx)(void *info, BRTransaction *tx),
                        void (*hasTx)(void *info, UInt256 txHash),
                        void (*rejectedTx)(void *info, UInt256 txHash, uint8_t code),
                        void (*relayedBlock)(void *info, BRMerkleBlock *block),
                        void (*notfound)(void *info, const UInt256 txHashes[], size_t txCount,
                                         const UInt256 blockHashes[], size_t blockCount),
                        void (*setFeePerKb)(void *info, uint64_t feePerKb),
                        BRTransaction *(*requestedTx)(void *info, UInt256 txHash),
                        int (*networkIsReachable)(void *info),
                        void (*threadCleanup)(void *info));

// set earliestKeyTime to wallet creation time in order to speed up initial sync
void BRPeerSetEarliestKeyTime(BRPeer *peer, uint32_t earliestKeyTime);

// call this when local best block height changes (helps detect tarpit nodes)
void BRPeerSetCurrentBlockHeight(BRPeer *peer, uint32_t currentBlockHeight);

// current connection status
BRPeerStatus BRPeerConnectStatus(BRPeer *peer);

// true if BRPeerConnect() deferred connecting until the network is reachable, meaning no peer thread is running yet
// (BRPeerStatusConnecting alone doesn't distinguish this from a live thread that hasn't finished its handshake)
int BRPeerIsWaitingForNetwork(BRPeer *peer);

// open connection to peer and perform handshake
void BRPeerConnect(BRPeer *peer);

// close connection to peer
void BRPeerDisconnect(BRPeer *peer);

// call this to (re)schedule a disconnect in the given number of seconds, or < 0 to cancel (useful for sync timeout)
void BRPeerScheduleDisconnect(BRPeer *peer, double seconds);

// set this to true when wallet addresses need to be added to bloom filter
void BRPeerSetNeedsFilterUpdate(BRPeer *peer, int needsFilterUpdate);

// display name of peer address
const char *BRPeerHost(BRPeer *peer);

// connected peer version number
uint32_t BRPeerVersion(BRPeer *peer);

// connected peer user agent string
const char *BRPeerUserAgent(BRPeer *peer);

// best block height reported by connected peer
uint32_t BRPeerLastBlock(BRPeer *peer);

// minimum tx fee rate peer will accept
uint64_t BRPeerFeePerKb(BRPeer *peer);

// average ping time for connected peer
double BRPeerPingTime(BRPeer *peer);

// sends a bitcoin protocol message to peer
void BRPeerSendMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen, const char *type);
void BRPeerSendFilterload(BRPeer *peer, const uint8_t *filter, size_t filterLen);
void BRPeerSendMempool(BRPeer *peer, const UInt256 knownTxHashes[], size_t knownTxCount, void *info,
                       void (*completionCallback)(void *info, int success));
void BRPeerSendGetheaders(BRPeer *peer, const UInt256 locators[], size_t locatorsCount, UInt256 hashStop);
void BRPeerSendGetblocks(BRPeer *peer, const UInt256 locators[], size_t locatorsCount, UInt256 hashStop);
void BRPeerSendInv(BRPeer *peer, const UInt256 txHashes[], size_t txCount);
void BRPeerSendGetdata(BRPeer *peer, const UInt256 txHashes[], size_t txCount, const UInt256 blockHashes[],
                       size_t blockCount);
void BRPeerSendGetaddr(BRPeer *peer);
void BRPeerSendPing(BRPeer *peer, void *info, void (*pongCallback)(void *info, int success));

// useful to get additional tx after a bloom filter update
void BRPeerRerequestBlocks(BRPeer *peer, UInt256 fromBlock);

// ---- compact block filters (BIP157/158) ----

// compact filter mode replaces bloom filter (BIP37) behaviour for this peer, set it before BRPeerConnect():
// - the version message asks the peer to relay all transactions (needed to see unconfirmed wallet transactions)
// - after the handshake, sendheaders asks the peer to announce new blocks with headers messages
// - headers messages are passed to relayedBlock in batches of up to 2000, requesting the next batch automatically,
//   without switching to merkleblock download
// - block announcements in inv messages trigger getheaders, and every unknown transaction in an inv is requested
// - cfilter, cfheaders, cfcheckpt and block messages are accepted (they are rejected otherwise)
void BWPeerSetCompactFilterMode(BRPeer *peer, int enabled);
int BWPeerCompactFilterMode(BRPeer *peer);

// in compact filter mode, while paused the peer doesn't request the next batch of headers after a full one, and block
// announcements in inv messages don't trigger getheaders. resuming requests the batch skipped while paused, and returns
// true if there was one. otherwise the caller requests headers with BRPeerSendGetheaders(). used to keep the headers
// waiting for filter checks to a bounded window. may be called from any thread
int BWPeerSetHeaderSyncPaused(BRPeer *peer, int paused);

// highest difficulty target a header from this peer may have, see BRChainParams powLimit. 0 (the default) is Litecoin's
// mainnet and testnet limit
void BWPeerSetPowLimit(BRPeer *peer, uint32_t powLimit);

// info is the info pointer given to BRPeerSetCallbacks()
// void relayedCfcheckpt(void *, UInt256, const UInt256[], size_t) - called when a "cfcheckpt" message is received,
//   with the stop hash and the filter headers at every 1000th block up to it
// void relayedCfheaders(void *, UInt256, UInt256, const UInt256[], size_t) - called when a "cfheaders" message is
//   received, with the stop hash, the filter header of the block before the first one, and the filter hashes
// void relayedCfilter(void *, UInt256, const uint8_t *, size_t) - called when a "cfilter" message is received, with
//   the block hash and the serialized filter
// void relayedFullBlock(void *, BWFullBlock *) - called when a "block" message is received and its merkle root and
//   proof-of-work are valid. the callee owns the block and must free it with BWFullBlockFree()
void BWPeerSetCompactFilterCallbacks(BRPeer *peer,
                                     void (*relayedCfcheckpt)(void *info, UInt256 stopHash,
                                                              const UInt256 filterHeaders[], size_t count),
                                     void (*relayedCfheaders)(void *info, UInt256 stopHash, UInt256 prevFilterHeader,
                                                              const UInt256 filterHashes[], size_t count),
                                     void (*relayedCfilter)(void *info, UInt256 blockHash, const uint8_t *filter,
                                                            size_t filterLen),
                                     void (*relayedFullBlock)(void *info, BWFullBlock *block));

// in compact filter mode, called when an inv message announces a block and no header download is under way or paused,
// instead of the peer requesting headers itself. the peer's own request uses the last header it received as the only
// locator, which a node can't find in its chain after a reorg: it then sends headers from the genesis block. the
// callee requests headers with BRPeerSendGetheaders() and its chain's block locators. info is the info pointer given
// to BRPeerSetCallbacks()
void BWPeerSetBlockAnnouncedCallback(BRPeer *peer, void (*blockAnnounced)(void *info));

// requests basic filter headers at every 1000th block up to stopHash
void BWPeerSendGetcfcheckpt(BRPeer *peer, UInt256 stopHash);

// requests basic filter hashes for blocks startHeight through stopHash (at most BW_MAX_CFHEADERS_REQUEST blocks)
void BWPeerSendGetcfheaders(BRPeer *peer, uint32_t startHeight, UInt256 stopHash);

// requests basic filters for blocks startHeight through stopHash (at most BW_MAX_CFILTERS_REQUEST blocks)
void BWPeerSendGetcfilters(BRPeer *peer, uint32_t startHeight, UInt256 stopHash);

// requests full blocks (inv type MSG_BLOCK, sent without witness and MWEB data)
void BWPeerSendGetFullBlocks(BRPeer *peer, const UInt256 blockHashes[], size_t blockCount);

// returns a hash value for peer suitable for use in a hashtable
inline static size_t BRPeerHash(const void *peer)
{
    uint32_t address = ((const BRPeer *)peer)->address.u32[3], port = ((const BRPeer *)peer)->port;

    // (((FNV_OFFSET xor address)*FNV_PRIME) xor port)*FNV_PRIME
    return (size_t)((((0x811C9dc5 ^ address)*0x01000193) ^ port)*0x01000193);
}

// true if a and b have the same address and port
inline static int BRPeerEq(const void *peer, const void *otherPeer)
{
    return (peer == otherPeer ||
            (UInt128Eq(((const BRPeer *)peer)->address, ((const BRPeer *)otherPeer)->address) &&
             ((const BRPeer *)peer)->port == ((const BRPeer *)otherPeer)->port));
}

// frees memory allocated for peer
void BRPeerFree(BRPeer *peer);

#ifdef __cplusplus
}
#endif

#endif // BRPeer_h
