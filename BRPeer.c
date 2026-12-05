//
//  BRPeer.c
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

#include "BRPeer.h"
#include "BRMerkleBlock.h"
#include "BRAddress.h"
#include "BRSet.h"
#include "BRArray.h"
#include "BRCrypto.h"
#include "BWCompactBlockFilter.h"
#include "BRInt.h"
#include <stdlib.h>
#include <float.h>
#include <inttypes.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <netdb.h>
#include <sys/socket.h>
#include <poll.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#define HEADER_LENGTH      24
#define MAX_MSG_LENGTH     0x02000000
#define MAX_GETDATA_HASHES 50000
#define ENABLED_SERVICES   0ULL  // we don't provide full blocks to remote nodes
#define PROTOCOL_VERSION   70015
#define MIN_PROTO_VERSION  70002 // peers earlier than this protocol version not supported (need v0.9 txFee relay rules)
#define LOCAL_HOST         ((UInt128) { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x7f, 0x00, 0x00, 0x01 })
#define CONNECT_TIMEOUT    3.0
#define MESSAGE_TIMEOUT    10.0

// the standard blockchain download protocol works as follows (for SPV mode):
// - local peer sends getblocks
// - remote peer reponds with inv containing up to 500 block hashes
// - local peer sends getdata with the block hashes
// - remote peer responds with multiple merkleblock and tx messages
// - remote peer sends inv containg 1 hash, of the most recent block
// - local peer sends getdata with the most recent block hash
// - remote peer responds with merkleblock
// - if local peer can't connect the most recent block to the chain (because it started more than 500 blocks behind), go
//   back to first step and repeat until entire chain is downloaded
//
// we modify this sequence to improve sync performance and handle adding bip32 addresses to the bloom filter as needed:
// - local peer sends getheaders
// - remote peer responds with up to 2000 headers
// - local peer immediately sends getheaders again and then processes the headers
// - previous two steps repeat until a header within a week of earliestKeyTime is reached (further headers are ignored)
// - local peer sends getblocks
// - remote peer responds with inv containing up to 500 block hashes
// - local peer sends getdata with the block hashes
// - if there were 500 hashes, local peer sends getblocks again without waiting for remote peer
// - remote peer responds with multiple merkleblock and tx messages, followed by inv containing up to 500 block hashes
// - previous two steps repeat until an inv with fewer than 500 block hashes is received
// - local peer sends just getdata for the final set of fewer than 500 block hashes
// - remote peer responds with multiple merkleblock and tx messages
// - if at any point tx messages consume enough wallet addresses to drop below the bip32 chain gap limit, more addresses
//   are generated and local peer sends filterload with an updated bloom filter
// - after filterload is sent, getdata is sent to re-request recent blocks that may contain new tx matching the filter

typedef enum {
    inv_undefined = 0,
    inv_tx = 1,
    inv_block = 2,
    inv_filtered_block = 3
} inv_type;

typedef struct {
    BRPeer peer; // superstruct on top of BRPeer
    uint32_t magicNumber;
    char host[INET6_ADDRSTRLEN];
    BRPeerStatus status;
    int waitingForNetwork;
    volatile int needsFilterUpdate;
    uint64_t nonce, feePerKb;
    char *useragent;
    uint32_t version, lastblock, earliestKeyTime, currentBlockHeight;
    double startTime, pingTime;
    volatile double disconnectTime, mempoolTime;
    int sentVerack, gotVerack, sentGetaddr, sentFilter, sentGetdata, sentMempool, sentGetblocks;
    UInt256 lastBlockHash;
    BRMerkleBlock *currentBlock;
    UInt256 *currentBlockTxHashes, *knownBlockHashes, *knownTxHashes;
    BRSet *knownTxHashSet;
    volatile int socket;
    void *info;
    void (*connected)(void *info);
    void (*disconnected)(void *info, int error);
    void (*relayedPeers)(void *info, const BRPeer peers[], size_t peersCount);
    void (*relayedTx)(void *info, BRTransaction *tx);
    void (*hasTx)(void *info, UInt256 txHash);
    void (*rejectedTx)(void *info, UInt256 txHash, uint8_t code);
    void (*relayedBlock)(void *info, BRMerkleBlock *block);
    void (*notfound)(void *info, const UInt256 txHashes[], size_t txCount, const UInt256 blockHashes[],
                     size_t blockCount);
    void (*setFeePerKb)(void *info, uint64_t feePerKb);
    BRTransaction *(*requestedTx)(void *info, UInt256 txHash);
    int (*networkIsReachable)(void *info);
    void (*threadCleanup)(void *info);
    int cfMode; // compact filter (BIP157) mode, see BWPeerSetCompactFilterMode()
    volatile int cfHeadersPaused; // see BWPeerSetHeaderSyncPaused()
    int cfHeadersSkipped; // a full batch arrived while paused, its next batch wasn't requested
    UInt256 cfSkippedLocators[2]; // the getheaders locators that next batch needs
    volatile int cfHeadersRequested; // a getheaders is unanswered or skipped, its reply chains on to the chain tip
    pthread_mutex_t cfHeaderLock; // for cfHeadersPaused and the skipped batch, the caller pauses from any thread
    uint32_t powLimit; // see BWPeerSetPowLimit(), 0 for BRMerkleBlockIsValid()'s limit
    UInt256 lastHeaderHash; // last header passed to relayedBlock in compact filter mode, used as getheaders locator
    void (*relayedCfcheckpt)(void *info, UInt256 stopHash, const UInt256 filterHeaders[], size_t count);
    void (*relayedCfheaders)(void *info, UInt256 stopHash, UInt256 prevFilterHeader, const UInt256 filterHashes[],
                             size_t count);
    void (*relayedCfilter)(void *info, UInt256 blockHash, const uint8_t *filter, size_t filterLen);
    void (*relayedFullBlock)(void *info, BWFullBlock *block);
    void (*blockAnnounced)(void *info); // see BWPeerSetBlockAnnouncedCallback()
    void **volatile pongInfo;
    void (**volatile pongCallback)(void *info, int success);
    void *volatile mempoolInfo;
    void (*volatile mempoolCallback)(void *info, int success);
    pthread_t thread;
    uint8_t *readAhead; // bytes read from the socket while a headers batch was hashed, see _BWPeerParseHeaders()
    size_t readAheadLen, readAheadOff; // bytes held, and how many of them the message reader has taken
} BRPeerContext;

void BRPeerSendVersionMessage(BRPeer *peer);
void BRPeerSendVerackMessage(BRPeer *peer);
void BRPeerSendAddr(BRPeer *peer);

inline static int _BRPeerIsIPv4(const BRPeer *peer)
{
    return (peer->address.u64[0] == 0 && peer->address.u16[4] == 0 && peer->address.u16[5] == 0xffff);
}

static void _BRPeerAddKnownTxHashes(const BRPeer *peer, const UInt256 txHashes[], size_t txCount)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    UInt256 *knownTxHashes = ctx->knownTxHashes;
    size_t i, j;
    
    for (i = 0; i < txCount; i++) {
        if (! BRSetContains(ctx->knownTxHashSet, &txHashes[i])) {
            array_add(knownTxHashes, txHashes[i]);
            
            if (ctx->knownTxHashes != knownTxHashes) { // check if knownTxHashes was moved to a new memory location
                ctx->knownTxHashes = knownTxHashes;
                BRSetClear(ctx->knownTxHashSet);
                for (j = array_count(knownTxHashes); j > 0; j--) BRSetAdd(ctx->knownTxHashSet, &knownTxHashes[j - 1]);
            }
            else BRSetAdd(ctx->knownTxHashSet, &knownTxHashes[array_count(knownTxHashes) - 1]);
        }
    }
}

static void _BRPeerDidConnect(BRPeer *peer)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    
    if (ctx->status == BRPeerStatusConnecting && ctx->sentVerack && ctx->gotVerack) {
        peer_log(peer, "handshake completed");
        ctx->disconnectTime = DBL_MAX;
        ctx->status = BRPeerStatusConnected;
        peer_log(peer, "connected with lastblock: %"PRIu32, ctx->lastblock);
        if (ctx->cfMode) BRPeerSendMessage(peer, NULL, 0, BW_MSG_SENDHEADERS); // BIP130
        if (ctx->connected) ctx->connected(ctx->info);
    }
}

static int _BRPeerAcceptVersionMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t off = 0, strLen = 0, len = 0;
    uint64_t recvServices, fromServices, nonce;
    UInt128 recvAddr, fromAddr;
    uint16_t recvPort, fromPort;
    int r = 1;
    
    if (85 > msgLen) {
        peer_log(peer, "malformed version message, length is %zu, should be >= 85", msgLen);
        r = 0;
    }
    else {
        ctx->version = UInt32GetLE(&msg[off]);
        off += sizeof(uint32_t);
        peer->services = UInt64GetLE(&msg[off]);
        off += sizeof(uint64_t);
        peer->timestamp = UInt64GetLE(&msg[off]);
        off += sizeof(uint64_t);
        recvServices = UInt64GetLE(&msg[off]);
        off += sizeof(uint64_t);
        recvAddr = UInt128Get(&msg[off]);
        off += sizeof(UInt128);
        recvPort = UInt16GetBE(&msg[off]);
        off += sizeof(uint16_t);
        fromServices = UInt64GetLE(&msg[off]);
        off += sizeof(uint64_t);
        fromAddr = UInt128Get(&msg[off]);
        off += sizeof(UInt128);
        fromPort = UInt16GetBE(&msg[off]);
        off += sizeof(uint16_t);
        nonce = UInt64GetLE(&msg[off]);
        off += sizeof(uint64_t);
        strLen = (size_t)BRVarInt(&msg[off], (off <= msgLen ? msgLen - off : 0), &len);
        off += len;

        if (off + strLen + sizeof(uint32_t) > msgLen) {
            peer_log(peer, "malformed version message, length is %zu, should be %zu", msgLen,
                     off + strLen + sizeof(uint32_t));
            r = 0;
        }
        else if (ctx->version < MIN_PROTO_VERSION) {
            peer_log(peer, "protocol version %"PRIu32" not supported", ctx->version);
            r = 0;
        }
        else {
            array_clear(ctx->useragent);
            array_add_array(ctx->useragent, &msg[off], strLen);
            array_add(ctx->useragent, '\0');
            off += strLen;
            ctx->lastblock = UInt32GetLE(&msg[off]);
            off += sizeof(uint32_t);
            peer_log(peer, "got version %"PRIu32", services %"PRIx64", useragent:\"%s\"", ctx->version, peer->services,
                     ctx->useragent);
            BRPeerSendVerackMessage(peer);
        }
    }
    
    return r;
}

static int _BRPeerAcceptVerackMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    struct timeval tv;
    int r = 1;
    
    if (ctx->gotVerack) {
        peer_log(peer, "got unexpected verack");
    }
    else {
        gettimeofday(&tv, NULL);
        ctx->pingTime = tv.tv_sec + (double)tv.tv_usec/1000000 - ctx->startTime; // use verack time as initial ping time
        ctx->startTime = 0;
        peer_log(peer, "got verack in %fs", ctx->pingTime);
        ctx->gotVerack = 1;
        _BRPeerDidConnect(peer);
    }
    
    return r;
}

// TODO: relay addresses
static int _BRPeerAcceptAddrMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t off = 0, count = (size_t)BRVarInt(msg, msgLen, &off);
    int r = 1;
    
    if (off == 0 || off + count*30 > msgLen) {
        peer_log(peer, "malformed addr message, length is %zu, should be %zu for %zu address(es)", msgLen,
                 BRVarIntSize(count) + 30*count, count);
        r = 0;
    }
    else if (count > 1000) {
        peer_log(peer, "dropping addr message, %zu is too many addresses, max is 1000", count);
    }
    else if (ctx->sentGetaddr) { // simple anti-tarpitting tactic, don't accept unsolicited addresses
        BRPeer peers[count], p;
        size_t peersCount = 0;
        time_t now = time(NULL);
        
        peer_log(peer, "got addr with %zu address(es)", count);

        for (size_t i = 0; i < count; i++) {
            p.timestamp = UInt32GetLE(&msg[off]);
            off += sizeof(uint32_t);
            p.services = UInt64GetLE(&msg[off]);
            off += sizeof(uint64_t);
            p.address = UInt128Get(&msg[off]);
            off += sizeof(UInt128);
            p.port = UInt16GetBE(&msg[off]);
            off += sizeof(uint16_t);

            if (! (p.services & SERVICES_NODE_NETWORK)) continue; // skip peers that don't carry full blocks
            if (! _BRPeerIsIPv4(&p)) continue; // ignore IPv6 for now
        
            // if address time is more than 10 min in the future or unknown, set to 5 days old
            if (p.timestamp > now + 10*60 || p.timestamp == 0) p.timestamp = now - 5*24*60*60;
            p.timestamp -= 2*60*60; // subtract two hours
            peers[peersCount++] = p; // add it to the list
        }

        if (peersCount > 0 && ctx->relayedPeers) ctx->relayedPeers(ctx->info, peers, peersCount);
    }

    return r;
}

static int _BRPeerAcceptInvMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t off = 0, count = (size_t)BRVarInt(msg, msgLen, &off);
    int r = 1;
    
    if (off == 0 || off + count*36 > msgLen) {
        peer_log(peer, "malformed inv message, length is %zu, should be %zu for %zu item(s)", msgLen,
                 BRVarIntSize(count) + 36*count, count);
        r = 0;
    }
    else if (count > MAX_GETDATA_HASHES) {
        peer_log(peer, "dropping inv message, %zu is too many items, max is %d", count, MAX_GETDATA_HASHES);
    }
    else {
        inv_type type;
        const uint8_t *transactions[count], *blocks[count];
        size_t i, j, txCount = 0, blockCount = 0;
        
        peer_log(peer, "got inv with %zu item(s)", count);

        for (i = 0; i < count; i++) {
            type = UInt32GetLE(&msg[off]);
            
            switch (type) { // inv messages only use inv_tx or inv_block
                case inv_tx: transactions[txCount++] = &msg[off + sizeof(uint32_t)]; break;
                case inv_block: blocks[blockCount++] = &msg[off + sizeof(uint32_t)]; break;
                default: break;
            }

            off += 36;
        }

        if (txCount > 0 && ! ctx->cfMode && ! ctx->sentFilter && ! ctx->sentMempool && ! ctx->sentGetblocks) {
            peer_log(peer, "got inv message before loading a filter");
            r = 0;
        }
        else if (txCount > 10000) { // sanity check
            peer_log(peer, "too many transactions, disconnecting");
            r = 0;
        }
        else if (ctx->currentBlockHeight > 0 && blockCount > 2 && blockCount < 500 &&
                 ctx->currentBlockHeight + array_count(ctx->knownBlockHashes) + blockCount < ctx->lastblock) {
            peer_log(peer, "non-standard inv, %zu is fewer block hash(es) than expected", blockCount);
            r = 0;
        }
        else {
            if (ctx->cfMode) { // new blocks are fetched as headers, then filters, see BWPeerSetCompactFilterMode()
                // a header download that's still under way reaches the new block itself, a second getheaders from
                // lastHeaderHash would start another stream of the same batches
                if (blockCount > 0 && ctx->blockAnnounced && ! ctx->cfHeadersPaused && ! ctx->cfHeadersRequested) {
                    ctx->blockAnnounced(ctx->info); // requested with the caller's chain locators
                }
                else if (blockCount > 0 && ! UInt256IsZero(ctx->lastHeaderHash) && ! ctx->cfHeadersPaused &&
                         ! ctx->cfHeadersRequested) {
                    BRPeerSendGetheaders(peer, &ctx->lastHeaderHash, 1, UINT256_ZERO);
                }

                blockCount = 0;
            }

            if (! ctx->sentFilter && ! ctx->sentGetblocks) blockCount = 0;
            if (blockCount == 1 && UInt256Eq(ctx->lastBlockHash, UInt256Get(blocks[0]))) blockCount = 0;
            if (blockCount == 1) ctx->lastBlockHash = UInt256Get(blocks[0]);

            UInt256 hash, blockHashes[blockCount], txHashes[txCount];

            for (i = 0; i < blockCount; i++) {
                blockHashes[i] = UInt256Get(blocks[i]);
                // remember blockHashes in case we need to re-request them with an updated bloom filter
                array_add(ctx->knownBlockHashes, blockHashes[i]);
            }
        
            while (array_count(ctx->knownBlockHashes) > MAX_GETDATA_HASHES) {
                array_rm_range(ctx->knownBlockHashes, 0, array_count(ctx->knownBlockHashes)/3);
            }
        
            if (ctx->needsFilterUpdate) blockCount = 0;
        
            for (i = 0, j = 0; i < txCount; i++) {
                hash = UInt256Get(transactions[i]);
                
                if (BRSetContains(ctx->knownTxHashSet, &hash)) {
                    if (ctx->hasTx) ctx->hasTx(ctx->info, hash);
                }
                else txHashes[j++] = hash;
            }
            
            _BRPeerAddKnownTxHashes(peer, txHashes, j);
            if (j > 0 || blockCount > 0) BRPeerSendGetdata(peer, txHashes, j, blockHashes, blockCount);
    
            // to improve chain download performance, if we received 500 block hashes, request the next 500 block hashes
            if (blockCount >= 500) {
                UInt256 locators[] = { blockHashes[blockCount - 1], blockHashes[0] };
            
                BRPeerSendGetblocks(peer, locators, 2, UINT256_ZERO);
            }
            
            if (txCount > 0 && ctx->mempoolCallback) {
                peer_log(peer, "got initial mempool response");
                BRPeerSendPing(peer, ctx->mempoolInfo, ctx->mempoolCallback);
                ctx->mempoolCallback = NULL;
                ctx->mempoolTime = DBL_MAX;
            }
        }
    }
    
    return r;
}

static int _BRPeerAcceptTxMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    BRTransaction *tx = BRTransactionParse(msg, msgLen);
    UInt256 txHash;
    int r = 1;

    if (! tx && ctx->cfMode && msgLen == 10 && msg[4] == 0x00 && msg[5] == 0x00) {
        // version, no inputs, no outputs, locktime: an MWEB-only transaction with its MWEB data stripped, which is
        // how litecoin nodes send one to a peer that doesn't support MWEB. compact filter peers relay every mempool
        // transaction (bloom filters never match these), and there's nothing in it for this wallet
        peer_log(peer, "ignoring MWEB-only tx");
    }
    else if (! tx) {
        peer_log(peer, "malformed tx message with length: %zu", msgLen);
        r = 0;
    }
    else if (! ctx->sentFilter && ! ctx->sentGetdata) {
        peer_log(peer, "got tx message before loading filter");
        BRTransactionFree(tx);
        r = 0;
    }
    else {
        txHash = tx->txHash;
        peer_log(peer, "got tx: %s", u256hex(txHash));

        if (ctx->relayedTx) {
            ctx->relayedTx(ctx->info, tx);
        }
        else BRTransactionFree(tx);

        if (ctx->currentBlock) { // we're collecting tx messages for a merkleblock
            for (size_t i = array_count(ctx->currentBlockTxHashes); i > 0; i--) {
                if (! UInt256Eq(txHash, ctx->currentBlockTxHashes[i - 1])) continue;
                array_rm(ctx->currentBlockTxHashes, i - 1);
                break;
            }
        
            if (array_count(ctx->currentBlockTxHashes) == 0) { // we received the entire block including all matched tx
                BRMerkleBlock *block = ctx->currentBlock;
            
                ctx->currentBlock = NULL;
                if (ctx->relayedBlock) ctx->relayedBlock(ctx->info, block);
            }
        }
    }
    
    return r;
}

// ---- parsing a headers batch on every core ----
//
// BRMerkleBlockParse() computes each header's scrypt proof of work hash, nearly all the time a header sync takes. the
// hashes don't depend on each other, so a batch is split into one contiguous range per core and parsed on that many
// threads. the headers are still checked and passed on one at a time, in order, after all of them are parsed

#define BW_HEADER_THREADS_MAX 8   // more threads than this stop paying for themselves, even on larger phones
#define BW_HEADER_THREADS_MIN 64  // headers per thread at least, smaller batches parse on the calling thread
#define BW_READ_AHEAD_MAX 0x80000 // bytes read ahead while hashing at most, about three full headers messages
#define BW_READ_AHEAD_POLL_MS 10  // how often the hashing threads are checked while no data arrives

typedef struct {
    const uint8_t *headers; // 81 bytes apart: an 80-byte header and a 0 tx count
    BRMerkleBlock **blocks;
    size_t start, end;
    pthread_mutex_t *lock; // for done
    size_t *done; // ranges parsed so far
} BWHeaderRange;

static void *_BWHeaderRangeParse(void *arg)
{
    BWHeaderRange *range = arg;

    for (size_t i = range->start; i < range->end; i++) range->blocks[i] = BRMerkleBlockParse(&range->headers[81*i], 81);
    pthread_mutex_lock(range->lock);
    (*range->done)++;
    pthread_mutex_unlock(range->lock);
    return NULL;
}

// the peer thread's reads: bytes read ahead while hashing come first, in order, then the socket
static ssize_t _BRPeerRead(BRPeerContext *ctx, int socket, void *buf, size_t len)
{
    size_t held = ctx->readAheadLen - ctx->readAheadOff;

    if (held == 0) return read(socket, buf, len);
    if (len > held) len = held;
    memcpy(buf, &ctx->readAhead[ctx->readAheadOff], len);
    ctx->readAheadOff += len;
    if (ctx->readAheadOff == ctx->readAheadLen) ctx->readAheadOff = ctx->readAheadLen = 0;
    return (ssize_t)len;
}

// reads what has arrived on the socket into readAhead without waiting. returns 0 once there's no point reading more:
// the buffer is full, or the connection closed or failed, which the message reader then finds on its next read
static int _BWPeerReadAhead(BRPeerContext *ctx, int socket)
{
    ssize_t n;

    if (ctx->readAheadOff > 0) { // move what the reader hasn't taken to the front
        memmove(ctx->readAhead, &ctx->readAhead[ctx->readAheadOff], ctx->readAheadLen - ctx->readAheadOff);
        ctx->readAheadLen -= ctx->readAheadOff;
        ctx->readAheadOff = 0;
    }

    if (! ctx->readAhead) ctx->readAhead = malloc(BW_READ_AHEAD_MAX);
    if (! ctx->readAhead) return 0;

    while (ctx->readAheadLen < BW_READ_AHEAD_MAX) {
        n = recv(socket, &ctx->readAhead[ctx->readAheadLen], BW_READ_AHEAD_MAX - ctx->readAheadLen, MSG_DONTWAIT);
        if (n > 0) ctx->readAheadLen += n;
        else if (n < 0 && errno == EINTR) continue;
        else return (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)); // nothing more yet, or closed or failed
    }

    return 0;
}

// parses count headers into blocks, on up to one thread per online core. returns the number of threads used.
// with a peer whose socket is open, every range is parsed on a new thread and this one reads what the peer sends
// meanwhile, so the next batch, requested before this one is hashed, isn't held up behind a full receive buffer
static size_t _BWPeerParseHeaders(BRPeerContext *ctx, const uint8_t *headers, size_t count, BRMerkleBlock *blocks[])
{
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    size_t n = (cores > 1) ? (size_t)cores : 1, started = 0, done = 0, used = 0;
    int socket = (ctx) ? ctx->socket : -1, reading = (socket >= 0);

    if (n > BW_HEADER_THREADS_MAX) n = BW_HEADER_THREADS_MAX;
    if (n > count/BW_HEADER_THREADS_MIN) n = count/BW_HEADER_THREADS_MIN;
    if (n < 1) n = 1;

    BWHeaderRange ranges[BW_HEADER_THREADS_MAX];
    pthread_t threads[BW_HEADER_THREADS_MAX];
    pthread_mutex_t lock;
    pthread_attr_t attr;
    size_t first = (reading) ? 0 : 1; // the first range on a new thread, range 0 is parsed here without a socket

    pthread_mutex_init(&lock, NULL);

    for (size_t t = 0; t < n; t++) {
        ranges[t] = (BWHeaderRange) { headers, blocks, count*t/n, count*(t + 1)/n, &lock, &done };
    }

    if (n > 1 && pthread_attr_init(&attr) == 0) {
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE);
        pthread_attr_setstacksize(&attr, 256*1024); // scrypt's 128k scratch is on the heap

        for (size_t t = first; t < n; t++) {
            if (pthread_create(&threads[t], &attr, _BWHeaderRangeParse, &ranges[t]) == 0) started |= (size_t)1 << t;
        }

        pthread_attr_destroy(&attr);
    }

    for (size_t t = 0; t < n; t++) { // a range without a thread, including any that couldn't start, is parsed here
        if (! (started & ((size_t)1 << t))) _BWHeaderRangeParse(&ranges[t]);
    }

    while (reading && started) { // read the socket until every range is parsed
        struct pollfd pfd = { socket, POLLIN, 0 };

        if (poll(&pfd, 1, BW_READ_AHEAD_POLL_MS) > 0) reading = _BWPeerReadAhead(ctx, socket);
        pthread_mutex_lock(&lock);
        if (done == n) reading = 0;
        pthread_mutex_unlock(&lock);
        if (ctx->socket != socket) reading = 0; // disconnected
    }

    for (size_t t = 0; t < n; t++) {
        if (started & ((size_t)1 << t)) pthread_join(threads[t], NULL), used++;
    }

    pthread_mutex_destroy(&lock);
    return (used > 0) ? used : 1;
}

// compact filter mode: asks for the batch after a full one, starting from its last header. while the manager has paused
// the header download, the request waits until it resumes, see BWPeerSetHeaderSyncPaused()
static void _BWPeerRequestNextHeaders(BRPeer *peer, const uint8_t *headers, size_t count)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    UInt256 locators[2];

    BRSHA256_2(&locators[0], &headers[81*(count - 1)], 80);
    BRSHA256_2(&locators[1], &headers[0], 80);
    pthread_mutex_lock(&ctx->cfHeaderLock);

    if (ctx->cfHeadersPaused) {
        ctx->cfHeadersSkipped = ctx->cfHeadersRequested = 1;
        memcpy(ctx->cfSkippedLocators, locators, sizeof(locators));
    }
    else BRPeerSendGetheaders(peer, locators, 2, UINT256_ZERO);

    pthread_mutex_unlock(&ctx->cfHeaderLock);
}

// for test.c: parses headers as _BRPeerAcceptHeadersMessage() does, returns the threads used
size_t BWPeerParseHeadersTest(const uint8_t *headers, size_t count, BRMerkleBlock *blocks[])
{
    return _BWPeerParseHeaders(NULL, headers, count, blocks);
}

// for test.c: parses headers with socket as the peer's connection, sets held to the bytes read from it meanwhile, then
// reads up to len bytes into buf as the peer thread's message reader would. returns the bytes read into buf
size_t BWPeerReadAheadTest(BRPeer *peer, int socket, const uint8_t *headers, size_t count, BRMerkleBlock *blocks[],
                           uint8_t *buf, size_t len, size_t *held)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t got = 0;
    ssize_t n = 1;

    ctx->socket = socket;
    _BWPeerParseHeaders(ctx, headers, count, blocks);
    *held = ctx->readAheadLen - ctx->readAheadOff;
    while (got < len && (n = _BRPeerRead(ctx, socket, &buf[got], len - got)) > 0) got += n;
    ctx->socket = -1;
    free(ctx->readAhead);
    ctx->readAhead = NULL;
    ctx->readAheadLen = ctx->readAheadOff = 0;
    return got;
}

static int _BRPeerAcceptHeadersMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t off = 0, count = (size_t)BRVarInt(msg, msgLen, &off);
    int r = 1;

    if (off == 0 || off + 81*count > msgLen) {
        peer_log(peer, "malformed headers message, length is %zu, should be %zu for %zu header(s)", msgLen,
                 BRVarIntSize(count) + 81*count, count);
        r = 0;
    }
    else if (ctx->cfMode) { // pass every header on, and request the next batch after a full one
        time_t now = time(NULL);
        uint32_t timestamp = (count > 0) ? UInt32GetLE(&msg[off + 81*(count - 1) + 68]) : 0;
        // the whole batch is over a week before earliestKeyTime, so it joins the chain directly and never fills the
        // manager's header window: the next batch can be requested now, and arrives while this one is hashed
        int early = (count >= BW_MAX_CFHEADERS_REQUEST && timestamp > 0 &&
                     timestamp + 7*24*60*60 + BLOCK_MAX_TIME_DRIFT < ctx->earliestKeyTime);
        BRMerkleBlock **blocks = (count > 0) ? malloc(count*sizeof(*blocks)) : NULL;
        size_t i = 0;

        peer_log(peer, "got %zu header(s)", count);
        assert(blocks != NULL || count == 0);
        if (early) _BWPeerRequestNextHeaders(peer, &msg[off], count);
        if (count > 0) _BWPeerParseHeaders(ctx, &msg[off], count, blocks);

        for (i = 0; r && i < count; i++) {
            BRMerkleBlock *block = blocks[i];

            if (! BWMerkleBlockIsValidPow(block, (uint32_t)now, ctx->powLimit)) {
                peer_log(peer, "invalid block header: %s", u256hex(block->blockHash));
                BRMerkleBlockFree(block);
                r = 0;
            }
            else {
                ctx->lastHeaderHash = block->blockHash;
                if (ctx->relayedBlock) ctx->relayedBlock(ctx->info, block);
                else BRMerkleBlockFree(block);
            }
        }

        while (i < count) BRMerkleBlockFree(blocks[i++]); // the rest of a batch with an invalid header
        free(blocks);
        if (r && count < BW_MAX_CFHEADERS_REQUEST) ctx->cfHeadersRequested = 0; // caught up with this peer's chain
        if (r && count >= BW_MAX_CFHEADERS_REQUEST && ! early) _BWPeerRequestNextHeaders(peer, &msg[off], count);
    }
    else {
        peer_log(peer, "got %zu header(s)", count);
    
        // To improve chain download performance, if this message contains 2000 headers then request the next 2000
        // headers immediately, and switch to requesting blocks when we receive a header newer than earliestKeyTime
        uint32_t timestamp = (count > 0) ? UInt32GetLE(&msg[off + 81*(count - 1) + 68]) : 0;
    
        if (count >= 2000 || (timestamp > 0 && timestamp + 7*24*60*60 + BLOCK_MAX_TIME_DRIFT >= ctx->earliestKeyTime)) {
            size_t last = 0;
            time_t now = time(NULL);
            UInt256 locators[2];
            
            BRSHA256_2(&locators[0], &msg[off + 81*(count - 1)], 80);
            BRSHA256_2(&locators[1], &msg[off], 80);

            if (timestamp > 0 && timestamp + 7*24*60*60 + BLOCK_MAX_TIME_DRIFT >= ctx->earliestKeyTime) {
                // request blocks for the remainder of the chain
                timestamp = (++last < count) ? UInt32GetLE(&msg[off + 81*last + 68]) : 0;

                while (timestamp > 0 && timestamp + 7*24*60*60 + BLOCK_MAX_TIME_DRIFT < ctx->earliestKeyTime) {
                    timestamp = (++last < count) ? UInt32GetLE(&msg[off + 81*last + 68]) : 0;
                }
                
                BRSHA256_2(&locators[0], &msg[off + 81*(last - 1)], 80);
                BRPeerSendGetblocks(peer, locators, 2, UINT256_ZERO);
            }
            else BRPeerSendGetheaders(peer, locators, 2, UINT256_ZERO);

            BRMerkleBlock **blocks = (count > 0) ? malloc(count*sizeof(*blocks)) : NULL;
            size_t i = 0;

            assert(blocks != NULL || count == 0);
            if (count > 0) _BWPeerParseHeaders(ctx, &msg[off], count, blocks); // the request above arrives meanwhile

            for (i = 0; r && i < count; i++) {
                BRMerkleBlock *block = blocks[i];

                if (! BWMerkleBlockIsValidPow(block, (uint32_t)now, ctx->powLimit)) {
                    peer_log(peer, "invalid block header: %s", u256hex(block->blockHash));
                    BRMerkleBlockFree(block);
                    r = 0;
                }
                else if (ctx->relayedBlock) {
                    ctx->relayedBlock(ctx->info, block);
                }
                else BRMerkleBlockFree(block);
            }

            while (i < count) BRMerkleBlockFree(blocks[i++]); // the rest of a batch with an invalid header
            free(blocks);
        }
        else {
            peer_log(peer, "non-standard headers message, %zu is fewer header(s) than expected", count);
            r = 0;
        }
    }
    
    return r;
}

static int _BRPeerAcceptGetaddrMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    peer_log(peer, "got getaddr");
    BRPeerSendAddr(peer);
    return 1;
}

static int _BRPeerAcceptGetdataMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t off = 0, count = (size_t)BRVarInt(msg, msgLen, &off);
    int r = 1;
    
    if (off == 0 || off + 36*count > msgLen) {
        peer_log(peer, "malformed getdata message, length is %zu, should %zu for %zu item(s)", msgLen,
                 BRVarIntSize(count) + 36*count, count);
        r = 0;
    }
    else if (count > MAX_GETDATA_HASHES) {
        peer_log(peer, "dropping getdata message, %zu is too many items, max is %d", count, MAX_GETDATA_HASHES);
    }
    else {
        struct inv_item { uint8_t item[36]; } *notfound = NULL;
        BRTransaction *tx = NULL;
        
        peer_log(peer, "got getdata with %zu item(s)", count);
        
        for (size_t i = 0; i < count; i++) {
            inv_type type = UInt32GetLE(&msg[off]);
            UInt256 hash = UInt256Get(&msg[off + sizeof(uint32_t)]);
            
            switch (type) {
                case inv_tx:
                    if (ctx->requestedTx) tx = ctx->requestedTx(ctx->info, hash);

                    if (tx && BRTransactionSize(tx) < TX_MAX_SIZE) {
                        uint8_t buf[BRTransactionSerialize(tx, NULL, 0)];
                        size_t bufLen = BRTransactionSerialize(tx, buf, sizeof(buf));
                        char txHex[bufLen*2 + 1];
                        
                        for (size_t j = 0; j < bufLen; j++) {
                            sprintf(&txHex[j*2], "%02x", buf[j]);
                        }
                        
                        peer_log(peer, "publishing tx: %s", txHex);
                        BRPeerSendMessage(peer, buf, bufLen, MSG_TX);
                        break;
                    }
                    
                    // fall through
                default:
                    if (! notfound) array_new(notfound, 1);
                    array_add(notfound, *(struct inv_item *)&msg[off]);
                    break;
            }
            
            off += 36;
        }

        if (notfound) {
            size_t bufLen = BRVarIntSize(array_count(notfound)) + 36*array_count(notfound), o = 0;
            uint8_t *buf = malloc(bufLen);
            
            assert(buf != NULL);
            o += BRVarIntSet(&buf[o], (o <= bufLen ? bufLen - o : 0), array_count(notfound));
            memcpy(&buf[o], notfound, 36*array_count(notfound));
            o += 36*array_count(notfound);
            array_free(notfound);
            BRPeerSendMessage(peer, buf, o, MSG_NOTFOUND);
            free(buf);
        }
    }

    return r;
}

static int _BRPeerAcceptNotfoundMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t off = 0, count = (size_t)BRVarInt(msg, msgLen, &off);
    int r = 1;

    if (off == 0 || off + 36*count > msgLen) {
        peer_log(peer, "malformed notfound message, length is %zu, should be %zu for %zu item(s)", msgLen,
                 BRVarIntSize(count) + 36*count, count);
        r = 0;
    }
    else if (count > MAX_GETDATA_HASHES) {
        peer_log(peer, "dropping notfound message, %zu is too many items, max is %d", count, MAX_GETDATA_HASHES);
    }
    else {
        inv_type type;
        UInt256 *txHashes, *blockHashes, hash;
        
        peer_log(peer, "got notfound with %zu item(s)", count);
        array_new(txHashes, 1);
        array_new(blockHashes, 1);
        
        for (size_t i = 0; i < count; i++) {
            type = UInt32GetLE(&msg[off]);
            hash = UInt256Get(&msg[off + sizeof(uint32_t)]);
            
            switch (type) {
                case inv_tx: array_add(txHashes, hash); break;
                case inv_filtered_block: // drop through
                case inv_block: array_add(blockHashes, hash); break;
                default: break;
            }
            
            off += 36;
        }
        
        if (ctx->notfound) {
            ctx->notfound(ctx->info, txHashes, array_count(txHashes), blockHashes, array_count(blockHashes));
        }
        
        array_free(txHashes);
        array_free(blockHashes);
    }
    
    return r;
}

static int _BRPeerAcceptPingMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    int r = 1;
    
    if (sizeof(uint64_t) > msgLen) {
        peer_log(peer, "malformed ping message, length is %zu, should be %zu", msgLen, sizeof(uint64_t));
        r = 0;
    }
    else {
        peer_log(peer, "got ping");
        BRPeerSendMessage(peer, msg, msgLen, MSG_PONG);
    }

    return r;
}

static int _BRPeerAcceptPongMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    struct timeval tv;
    double pingTime;
    int r = 1;
    
    if (sizeof(uint64_t) > msgLen) {
        peer_log(peer, "malformed pong message, length is %zu, should be %zu", msgLen, sizeof(uint64_t));
        r = 0;
    }
    else if (UInt64GetLE(msg) != ctx->nonce) {
        peer_log(peer, "pong message has wrong nonce: %"PRIu64", expected: %"PRIu64, UInt64GetLE(msg), ctx->nonce);
        r = 0;
    }
    else if (array_count(ctx->pongCallback) == 0) {
        peer_log(peer, "got unexpected pong");
        r = 0;
    }
    else {
        if (ctx->startTime > 1) {
            gettimeofday(&tv, NULL);
            pingTime = tv.tv_sec + (double)tv.tv_usec/1000000 - ctx->startTime;

            // 50% low pass filter on current ping time
            ctx->pingTime = ctx->pingTime*0.5 + pingTime*0.5;
            ctx->startTime = 0;
            peer_log(peer, "got pong in %fs", pingTime);
        }
        else peer_log(peer, "got pong");

        if (array_count(ctx->pongCallback) > 0) {
            void (*pongCallback)(void *, int) = ctx->pongCallback[0];
            void *pongInfo = ctx->pongInfo[0];

            array_rm(ctx->pongCallback, 0);
            array_rm(ctx->pongInfo, 0);
            if (pongCallback) pongCallback(pongInfo, 1);
        }
    }
    
    return r;
}

static int _BRPeerAcceptMerkleblockMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    // Bitcoin nodes don't support querying arbitrary transactions, only transactions not yet accepted in a block. After
    // a merkleblock message, the remote node is expected to send tx messages for the tx referenced in the block. When a
    // non-tx message is received we should have all the tx in the merkleblock.
    BRPeerContext *ctx = (BRPeerContext *)peer;
    BRMerkleBlock *block = BRMerkleBlockParse(msg, msgLen);
    int r = 1;
  
    if (! block) {
        peer_log(peer, "malformed merkleblock message with length: %zu", msgLen);
        r = 0;
    }
    else if (! BWMerkleBlockIsValidPow(block, (uint32_t)time(NULL), ctx->powLimit)) {
        peer_log(peer, "invalid merkleblock: %s", u256hex(block->blockHash));
        BRMerkleBlockFree(block);
        block = NULL;
        r = 0;
    }
    else if (! ctx->sentFilter && ! ctx->sentGetdata) {
        peer_log(peer, "got merkleblock message before loading a filter");
        BRMerkleBlockFree(block);
        block = NULL;
        r = 0;
    }
    else {
        size_t count = BRMerkleBlockTxHashes(block, NULL, 0);
        UInt256 _hashes[(sizeof(UInt256)*count <= 0x1000) ? count : 0],
                *hashes = (sizeof(UInt256)*count <= 0x1000) ? _hashes : malloc(count*sizeof(*hashes));
        
        assert(hashes != NULL);
        count = BRMerkleBlockTxHashes(block, hashes, count);

        for (size_t i = count; i > 0; i--) { // reverse order for more efficient removal as tx arrive
            if (BRSetContains(ctx->knownTxHashSet, &hashes[i - 1])) continue;
            array_add(ctx->currentBlockTxHashes, hashes[i - 1]);
        }

        if (hashes != _hashes) free(hashes);
    }

    if (block) {
        if (array_count(ctx->currentBlockTxHashes) > 0) { // wait til we get all tx messages before processing the block
            ctx->currentBlock = block;
        }
        else if (ctx->relayedBlock) {
            ctx->relayedBlock(ctx->info, block);
        }
        else BRMerkleBlockFree(block);
    }

    return r;
}

// described in BIP61: https://github.com/bitcoin/bips/blob/master/bip-0061.mediawiki
static int _BRPeerAcceptRejectMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t off = 0, strLen = (size_t)BRVarInt(msg, msgLen, &off);
    int r = 1;
    
    if (off + strLen + sizeof(uint8_t) > msgLen) {
        peer_log(peer, "malformed reject message, length is %zu, should be >= %zu", msgLen,
                 off + strLen + sizeof(uint8_t));
        r = 0;
    }
    else {
        char type[(strLen < 0x1000) ? strLen + 1 : 0x1000];
        uint8_t code;
        size_t len = 0, hashLen = 0;

        strncpy(type, (const char *)&msg[off], sizeof(type) - 1);
        type[sizeof(type) - 1] = '\0';
        off += strLen;
        code = msg[off++];
        strLen = (size_t)BRVarInt(&msg[off], (off <= msgLen ? msgLen - off : 0), &len);
        off += len;
        if (strncmp(type, MSG_TX, sizeof(type)) == 0) hashLen = sizeof(UInt256);
        
        if (off + strLen + hashLen > msgLen) {
            peer_log(peer, "malformed reject message, length is %zu, should be >= %zu", msgLen, off + strLen + hashLen);
            r = 0;
        }
        else {
            char reason[(strLen < 0x1000) ? strLen + 1 : 0x1000];
            UInt256 txHash = UINT256_ZERO;
            
            strncpy(reason, (const char *)&msg[off], sizeof(reason) - 1);
            reason[sizeof(reason) - 1] = '\0';
            off += strLen;
            if (hashLen == sizeof(UInt256)) txHash = UInt256Get(&msg[off]);
            off += hashLen;

            if (! UInt256IsZero(txHash)) {
                peer_log(peer, "rejected %s code: 0x%x reason: \"%s\" txid: %s", type, code, reason, u256hex(txHash));
                if (ctx->rejectedTx) ctx->rejectedTx(ctx->info, txHash, code);
            }
            else peer_log(peer, "rejected %s code: 0x%x reason: \"%s\"", type, code, reason);
        }
    }

    return r;
}

// BIP133: https://github.com/bitcoin/bips/blob/master/bip-0133.mediawiki
static int _BRPeerAcceptFeeFilterMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    int r = 1;
    
    if (sizeof(uint64_t) > msgLen) {
        peer_log(peer, "malformed feefilter message, length is %zu, should be >= %zu", msgLen, sizeof(uint64_t));
        r = 0;
    }
    else {
        ctx->feePerKb = UInt64GetLE(msg);
        peer_log(peer, "got feefilter with rate %"PRIu64, ctx->feePerKb);
        if (ctx->setFeePerKb) ctx->setFeePerKb(ctx->info, ctx->feePerKb);
    }
    
    return r;
}

// reads the filter type byte and the 32 byte hash that start every BIP157 response
static int _BWPeerReadCfPrefix(BRPeer *peer, const char *type, const uint8_t *msg, size_t msgLen, UInt256 *hash)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;

    if (! ctx->cfMode) {
        peer_log(peer, "got %s message without compact filter mode", type);
        return 0;
    }

    if (msgLen < 1 + sizeof(UInt256)) {
        peer_log(peer, "malformed %s message, length is %zu", type, msgLen);
        return 0;
    }

    if (msg[0] != BW_COMPACT_BLOCK_FILTER_BASIC) {
        peer_log(peer, "got %s message with unrequested filter type %u", type, msg[0]);
        return 0;
    }

    *hash = UInt256Get(&msg[1]);
    return 1;
}

// reads count followed by count hashes at off into a newly allocated array, returns NULL if malformed
static UInt256 *_BWPeerReadHashes(const uint8_t *msg, size_t msgLen, size_t off, size_t maxCount, size_t *count)
{
    size_t len = 0;
    uint64_t n = (off < msgLen) ? BRVarInt(&msg[off], msgLen - off, &len) : 0;
    UInt256 *hashes;

    if (len == 0 || n > maxCount || off + len + n*sizeof(UInt256) != msgLen) return NULL;
    off += len;
    hashes = malloc((n ? n : 1)*sizeof(*hashes));
    assert(hashes != NULL);
    for (size_t i = 0; i < n; i++) hashes[i] = UInt256Get(&msg[off + i*sizeof(UInt256)]);
    *count = (size_t)n;
    return hashes;
}

static int _BWPeerAcceptCfcheckptMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    UInt256 stopHash, *headers;
    size_t count = 0;

    if (! _BWPeerReadCfPrefix(peer, BW_MSG_CFCHECKPT, msg, msgLen, &stopHash)) return 0;
    // one checkpoint per 1000 blocks, this bounds it far above any real chain
    headers = _BWPeerReadHashes(msg, msgLen, 1 + sizeof(UInt256), 100000, &count);

    if (! headers) {
        peer_log(peer, "malformed cfcheckpt message, length is %zu", msgLen);
        return 0;
    }

    peer_log(peer, "got cfcheckpt with %zu filter header(s)", count);
    if (ctx->relayedCfcheckpt) ctx->relayedCfcheckpt(ctx->info, stopHash, headers, count);
    free(headers);
    return 1;
}

static int _BWPeerAcceptCfheadersMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    UInt256 stopHash, prevHeader, *hashes;
    size_t count = 0;

    if (! _BWPeerReadCfPrefix(peer, BW_MSG_CFHEADERS, msg, msgLen, &stopHash)) return 0;

    if (msgLen < 1 + 2*sizeof(UInt256) ||
        ! (hashes = _BWPeerReadHashes(msg, msgLen, 1 + 2*sizeof(UInt256), BW_MAX_CFHEADERS_REQUEST, &count))) {
        peer_log(peer, "malformed cfheaders message, length is %zu", msgLen);
        return 0;
    }

    prevHeader = UInt256Get(&msg[1 + sizeof(UInt256)]);
    peer_log(peer, "got cfheaders with %zu filter hash(es)", count);
    if (ctx->relayedCfheaders) ctx->relayedCfheaders(ctx->info, stopHash, prevHeader, hashes, count);
    free(hashes);
    return 1;
}

static int _BWPeerAcceptCfilterMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    UInt256 blockHash;
    size_t off = 1 + sizeof(UInt256), len = 0;
    uint64_t filterLen;

    if (! _BWPeerReadCfPrefix(peer, BW_MSG_CFILTER, msg, msgLen, &blockHash)) return 0;
    filterLen = (off < msgLen) ? BRVarInt(&msg[off], msgLen - off, &len) : 0;

    if (len == 0 || off + len + filterLen != msgLen) {
        peer_log(peer, "malformed cfilter message, length is %zu", msgLen);
        return 0;
    }

    if (ctx->relayedCfilter) ctx->relayedCfilter(ctx->info, blockHash, &msg[off + len], (size_t)filterLen);
    return 1;
}

static int _BWPeerAcceptBlockMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    BWFullBlock *block;

    if (! ctx->cfMode) {
        peer_log(peer, "got block message without compact filter mode");
        return 0;
    }

    block = BWFullBlockParse(msg, msgLen);

    if (! block) {
        peer_log(peer, "malformed block message with length: %zu", msgLen);
        return 0;
    }

    if (! BWMerkleBlockIsValidPow(block->header, (uint32_t)time(NULL), ctx->powLimit)) {
        peer_log(peer, "invalid block: %s", u256hex(block->header->blockHash));
        BWFullBlockFree(block);
        return 0;
    }

    peer_log(peer, "got block %s with %zu tx", u256hex(block->header->blockHash), block->txCount);
    if (ctx->relayedFullBlock) ctx->relayedFullBlock(ctx->info, block);
    else BWFullBlockFree(block);
    return 1;
}

static int _BRPeerAcceptMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen, const char *type)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    int r = 1;
    
    if (ctx->currentBlock && strncmp(MSG_TX, type, 12) != 0) { // if we receive a non-tx message, merkleblock is done
        peer_log(peer, "incomplete merkleblock %s, expected %zu more tx, got %s", u256hex(ctx->currentBlock->blockHash),
                 array_count(ctx->currentBlockTxHashes), type);
        array_clear(ctx->currentBlockTxHashes);
        ctx->currentBlock = NULL;
        r = 0;
    }
    else if (strncmp(MSG_VERSION, type, 12) == 0) r = _BRPeerAcceptVersionMessage(peer, msg, msgLen);
    else if (strncmp(MSG_VERACK, type, 12) == 0) r = _BRPeerAcceptVerackMessage(peer, msg, msgLen);
    else if (strncmp(MSG_ADDR, type, 12) == 0) r = _BRPeerAcceptAddrMessage(peer, msg, msgLen);
    else if (strncmp(MSG_INV, type, 12) == 0) r = _BRPeerAcceptInvMessage(peer, msg, msgLen);
    else if (strncmp(MSG_TX, type, 12) == 0) r = _BRPeerAcceptTxMessage(peer, msg, msgLen);
    else if (strncmp(MSG_HEADERS, type, 12) == 0) r = _BRPeerAcceptHeadersMessage(peer, msg, msgLen);
    else if (strncmp(MSG_GETADDR, type, 12) == 0) r = _BRPeerAcceptGetaddrMessage(peer, msg, msgLen);
    else if (strncmp(MSG_GETDATA, type, 12) == 0) r = _BRPeerAcceptGetdataMessage(peer, msg, msgLen);
    else if (strncmp(MSG_NOTFOUND, type, 12) == 0) r = _BRPeerAcceptNotfoundMessage(peer, msg, msgLen);
    else if (strncmp(MSG_PING, type, 12) == 0) r = _BRPeerAcceptPingMessage(peer, msg, msgLen);
    else if (strncmp(MSG_PONG, type, 12) == 0) r = _BRPeerAcceptPongMessage(peer, msg, msgLen);
    else if (strncmp(MSG_MERKLEBLOCK, type, 12) == 0) r = _BRPeerAcceptMerkleblockMessage(peer, msg, msgLen);
    else if (strncmp(MSG_REJECT, type, 12) == 0) r = _BRPeerAcceptRejectMessage(peer, msg, msgLen);
    else if (strncmp(MSG_FEEFILTER, type, 12) == 0) r = _BRPeerAcceptFeeFilterMessage(peer, msg, msgLen);
    else if (strncmp(BW_MSG_CFILTER, type, 12) == 0) r = _BWPeerAcceptCfilterMessage(peer, msg, msgLen);
    else if (strncmp(BW_MSG_CFHEADERS, type, 12) == 0) r = _BWPeerAcceptCfheadersMessage(peer, msg, msgLen);
    else if (strncmp(BW_MSG_CFCHECKPT, type, 12) == 0) r = _BWPeerAcceptCfcheckptMessage(peer, msg, msgLen);
    else if (strncmp(MSG_BLOCK, type, 12) == 0) r = _BWPeerAcceptBlockMessage(peer, msg, msgLen);
    else peer_log(peer, "dropping %s, length %zu, not implemented", type, msgLen);

    return r;
}

static int _BRPeerOpenSocket(BRPeer *peer, int domain, double timeout, int *error)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    struct sockaddr_storage addr;
    struct timeval tv;
    fd_set fds;
    socklen_t addrLen, optLen;
    int count, arg = 0, err = 0, on = 1, r = 1;

    ctx->socket = socket(domain, SOCK_STREAM, 0);
    
    if (ctx->socket < 0) {
        err = errno;
        r = 0;
    }
    else {
        tv.tv_sec = 1; // one second timeout for send/receive, so thread doesn't block for too long
        tv.tv_usec = 0;
        setsockopt(ctx->socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(ctx->socket, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(ctx->socket, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
#ifdef SO_NOSIGPIPE // BSD based systems have a SO_NOSIGPIPE socket option to supress SIGPIPE signals
        setsockopt(ctx->socket, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
        // disable Nagle's algorithm: the wire protocol is small-message/request-response heavy
        // (version/verack, ping/pong, getheaders/getdata) and batching those with Nagle plus the
        // peer's delayed ACKs adds latency to every round trip for no bandwidth benefit; doesn't
        // affect the bulk merkleblock/tx stream, which already sends full-size segments.
        setsockopt(ctx->socket, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
        arg = fcntl(ctx->socket, F_GETFL, NULL);
        if (arg < 0 || fcntl(ctx->socket, F_SETFL, arg | O_NONBLOCK) < 0) r = 0; // temporarily set socket non-blocking
        if (! r) err = errno;
    }

    if (r) {
        memset(&addr, 0, sizeof(addr));
        
        if (domain == PF_INET6) {
            ((struct sockaddr_in6 *)&addr)->sin6_family = AF_INET6;
            ((struct sockaddr_in6 *)&addr)->sin6_addr = *(struct in6_addr *)&peer->address;
            ((struct sockaddr_in6 *)&addr)->sin6_port = htons(peer->port);
            addrLen = sizeof(struct sockaddr_in6);
        }
        else {
            ((struct sockaddr_in *)&addr)->sin_family = AF_INET;
            ((struct sockaddr_in *)&addr)->sin_addr = *(struct in_addr *)&peer->address.u32[3];
            ((struct sockaddr_in *)&addr)->sin_port = htons(peer->port);
            addrLen = sizeof(struct sockaddr_in);
        }
        
        if (connect(ctx->socket, (struct sockaddr *)&addr, addrLen) < 0) err = errno;
        
        if (err == EINPROGRESS) {
            err = 0;
            optLen = sizeof(err);
            tv.tv_sec = timeout;
            tv.tv_usec = (long)(timeout*1000000) % 1000000;
            FD_ZERO(&fds);
            FD_SET(ctx->socket, &fds);
            count = select(ctx->socket + 1, NULL, &fds, NULL, &tv);

            if (count <= 0 || getsockopt(ctx->socket, SOL_SOCKET, SO_ERROR, &err, &optLen) < 0 || err) {
                if (count == 0) err = ETIMEDOUT;
                if (count < 0 || ! err) err = errno;
                r = 0;
            }
        }
        else if (err && domain == PF_INET6 && _BRPeerIsIPv4(peer)) {
            return _BRPeerOpenSocket(peer, PF_INET, timeout, error); // fallback to IPv4
        }
        else if (err) r = 0;

        if (r) peer_log(peer, "socket connected");
        fcntl(ctx->socket, F_SETFL, arg); // restore socket non-blocking status
    }

    if (! r && err) peer_log(peer, "connect error: %s", strerror(err));
    if (error && err) *error = err;
    return r;
}

static void _dummyThreadCleanup(void *info); // forward decl; defined below, also used by BRPeerNew/BRPeerSetCallbacks

static void *_peerThreadRoutine(void *arg)
{
    BRPeer *peer = arg;
    BRPeerContext *ctx = arg;
    int socket, error = 0;

    // Defensive guard (Crashlytics issue 9f86d0dd9962b0efc34252c4c41b2659): ctx->threadCleanup
    // should always be set by BRPeerNew() or BRPeerSetCallbacks(), unlike every other optional
    // callback in this function (ctx->disconnected, ctx->mempoolCallback below), which are all
    // null-checked before being invoked, pthread_cleanup_pop() at the end of this function calls
    // ctx->threadCleanup unconditionally. If it's ever unexpectedly NULL -- e.g. a BRPeerContext
    // reaching this thread's first instruction before its constructor-set default has become
    // visible across threads, or any other lifetime/initialization bug -- that's a call through a
    // null function pointer: EXC_BAD_ACCESS at address 0x0, attributed to this frame since there's
    // no callee frame for address 0. That's exactly this crash's signature.
    if (! ctx->threadCleanup) {
        peer_log(peer, "threadCleanup unexpectedly NULL, falling back to no-op");
        ctx->threadCleanup = _dummyThreadCleanup;
    }

    pthread_cleanup_push(ctx->threadCleanup, ctx->info);

    if (_BRPeerOpenSocket(peer, PF_INET6, CONNECT_TIMEOUT, &error)) {
        struct timeval tv;
        double time = 0, msgTimeout;
        uint8_t header[HEADER_LENGTH], *payload = malloc(0x1000);
        size_t len = 0, payloadLen = 0x1000;
        ssize_t n = 0;

        assert(payload != NULL);
        ctx->readAheadLen = ctx->readAheadOff = 0;
        gettimeofday(&tv, NULL);
        ctx->startTime = tv.tv_sec + (double)tv.tv_usec/1000000;
        BRPeerSendVersionMessage(peer);
        
        while (ctx->socket >= 0 && ! error) {
            len = 0;
            socket = ctx->socket;
            
            while (socket >= 0 && ! error && len < HEADER_LENGTH) {
                n = _BRPeerRead(ctx, socket, &header[len], sizeof(header) - len);
                if (n > 0) len += n;
                if (n == 0) error = ECONNRESET;
                if (n < 0 && errno != EWOULDBLOCK) error = errno;
                gettimeofday(&tv, NULL);
                time = tv.tv_sec + (double)tv.tv_usec/1000000;
                if (! error && time >= ctx->disconnectTime) error = ETIMEDOUT;

                if (! error && time >= ctx->mempoolTime) {
                    peer_log(peer, "done waiting for mempool response");
                    BRPeerSendPing(peer, ctx->mempoolInfo, ctx->mempoolCallback);
                    ctx->mempoolCallback = NULL;
                    ctx->mempoolTime = DBL_MAX;
                }
                
                while (sizeof(uint32_t) <= len && UInt32GetLE(header) != ctx->magicNumber) {
                    memmove(header, &header[1], --len); // consume one byte at a time until we find the magic number
                }
                
                socket = ctx->socket;
            }
            
            if (error) {
                peer_log(peer, "%s", strerror(error));
            }
            else if (header[15] != 0) { // verify header type field is NULL terminated
                peer_log(peer, "malformed message header: type not NULL terminated");
                error = EPROTO;
            }
            else if (len == HEADER_LENGTH) {
                const char *type = (const char *)(&header[4]);
                uint32_t msgLen = UInt32GetLE(&header[16]);
                uint32_t checksum = UInt32GetLE(&header[20]);
                UInt256 hash;
                
                if (msgLen > MAX_MSG_LENGTH) { // check message length
                    peer_log(peer, "error reading %s, message length %"PRIu32" is too long", type, msgLen);
                    error = EPROTO;
                }
                else {
                    if (msgLen > payloadLen) payload = realloc(payload, (payloadLen = msgLen));
                    assert(payload != NULL);
                    len = 0;
                    socket = ctx->socket;
                    msgTimeout = time + MESSAGE_TIMEOUT;
                    
                    while (socket >= 0 && ! error && len < msgLen) {
                        n = _BRPeerRead(ctx, socket, &payload[len], msgLen - len);
                        if (n > 0) len += n;
                        if (n == 0) error = ECONNRESET;
                        if (n < 0 && errno != EWOULDBLOCK) error = errno;
                        gettimeofday(&tv, NULL);
                        time = tv.tv_sec + (double)tv.tv_usec/1000000;
                        if (n > 0) msgTimeout = time + MESSAGE_TIMEOUT;
                        if (! error && time >= msgTimeout) error = ETIMEDOUT;
                        socket = ctx->socket;
                    }
                    
                    if (error) {
                        peer_log(peer, "%s", strerror(error));
                    }
                    else if (len == msgLen) {
                        BRSHA256_2(&hash, payload, msgLen);
                        
                        if (UInt32GetLE(&hash) != checksum) { // verify checksum
                            peer_log(peer, "error reading %s, invalid checksum %x, expected %x, payload length:%"PRIu32
                                     ", SHA256_2:%s", type, UInt32GetLE(&hash), checksum, msgLen, u256hex(hash));
                            error = EPROTO;
                        }
                        else if (! _BRPeerAcceptMessage(peer, payload, msgLen, type)) error = EPROTO;
                    }
                }
            }
        }
        
        free(payload);
        free(ctx->readAhead);
        ctx->readAhead = NULL;
        ctx->readAheadLen = ctx->readAheadOff = 0;
    }
    
    socket = ctx->socket;
    ctx->socket = -1;
    ctx->status = BRPeerStatusDisconnected;
    if (socket >= 0) close(socket);
    peer_log(peer, "disconnected");
    
    while (array_count(ctx->pongCallback) > 0) {
        void (*pongCallback)(void *, int) = ctx->pongCallback[0];
        void *pongInfo = ctx->pongInfo[0];
        
        array_rm(ctx->pongCallback, 0);
        array_rm(ctx->pongInfo, 0);
        if (pongCallback) pongCallback(pongInfo, 0);
    }

    if (ctx->mempoolCallback) ctx->mempoolCallback(ctx->mempoolInfo, 0);
    ctx->mempoolCallback = NULL;
    if (ctx->disconnected) ctx->disconnected(ctx->info, error);
    pthread_cleanup_pop(1);
    return NULL; // detached threads don't need to return a value
}

static void _dummyThreadCleanup(void *info)
{
}

// returns a newly allocated BRPeer struct that must be freed by calling BRPeerFree()
BRPeer *BRPeerNew(uint32_t magicNumber)
{
    BRPeerContext *ctx = calloc(1, sizeof(*ctx));
    
    assert(ctx != NULL);
    ctx->magicNumber = magicNumber;
    array_new(ctx->useragent, 40);
    array_new(ctx->knownBlockHashes, 10);
    array_new(ctx->currentBlockTxHashes, 10);
    array_new(ctx->knownTxHashes, 10);
    ctx->knownTxHashSet = BRSetNew(BRTransactionHash, BRTransactionEq, 10);
    array_new(ctx->pongInfo, 10);
    array_new(ctx->pongCallback, 10);
    ctx->pingTime = DBL_MAX;
    ctx->mempoolTime = DBL_MAX;
    ctx->disconnectTime = DBL_MAX;
    ctx->socket = -1;
    ctx->threadCleanup = _dummyThreadCleanup;
    pthread_mutex_init(&ctx->cfHeaderLock, NULL);
    return &ctx->peer;
}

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
                        void (*threadCleanup)(void *info))
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    
    ctx->info = info;
    ctx->connected = connected;
    ctx->disconnected = disconnected;
    ctx->relayedPeers = relayedPeers;
    ctx->relayedTx = relayedTx;
    ctx->hasTx = hasTx;
    ctx->rejectedTx = rejectedTx;
    ctx->relayedBlock = relayedBlock;
    ctx->notfound = notfound;
    ctx->setFeePerKb = setFeePerKb;
    ctx->requestedTx = requestedTx;
    ctx->networkIsReachable = networkIsReachable;
    ctx->threadCleanup = (threadCleanup) ? threadCleanup : _dummyThreadCleanup;
}

// set earliestKeyTime to wallet creation time in order to speed up initial sync
void BRPeerSetEarliestKeyTime(BRPeer *peer, uint32_t earliestKeyTime)
{
    ((BRPeerContext *)peer)->earliestKeyTime = earliestKeyTime;
}

// call this when local block height changes (helps detect tarpit nodes)
void BRPeerSetCurrentBlockHeight(BRPeer *peer, uint32_t currentBlockHeight)
{
    ((BRPeerContext *)peer)->currentBlockHeight = currentBlockHeight;
}

// current connection status
BRPeerStatus BRPeerConnectStatus(BRPeer *peer)
{
    return ((BRPeerContext *)peer)->status;
}

int BRPeerIsWaitingForNetwork(BRPeer *peer)
{
    return ((BRPeerContext *)peer)->waitingForNetwork;
}

// open connection to peer and perform handshake
void BRPeerConnect(BRPeer *peer)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    struct timeval tv;
    int error = 0;
    pthread_attr_t attr;

    if (ctx->status == BRPeerStatusDisconnected || ctx->waitingForNetwork) {
        ctx->status = BRPeerStatusConnecting;
    
        if (ctx->networkIsReachable && ! ctx->networkIsReachable(ctx->info)) { // delay until network is reachable
            if (! ctx->waitingForNetwork) peer_log(peer, "waiting for network reachability");
            ctx->waitingForNetwork = 1;
        }
        else {
            peer_log(peer, "connecting");
            ctx->waitingForNetwork = 0;
            gettimeofday(&tv, NULL);
            ctx->disconnectTime = tv.tv_sec + (double)tv.tv_usec/1000000 + CONNECT_TIMEOUT;

            if (pthread_attr_init(&attr) != 0) {
                error = ENOMEM;
                peer_log(peer, "error creating thread");
                ctx->status = BRPeerStatusDisconnected;
                //if (ctx->disconnected) ctx->disconnected(ctx->info, error);
            }
            else if (pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) != 0 ||
                     pthread_create(&ctx->thread, &attr, _peerThreadRoutine, peer) != 0) {
                error = EAGAIN;
                peer_log(peer, "error creating thread");
                pthread_attr_destroy(&attr);
                ctx->status = BRPeerStatusDisconnected;
                //if (ctx->disconnected) ctx->disconnected(ctx->info, error);
            }
        }
    }
}

// close connection to peer
void BRPeerDisconnect(BRPeer *peer)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    int socket = ctx->socket;

    if (socket >= 0) {
        ctx->socket = -1;
        if (shutdown(socket, SHUT_RDWR) < 0) peer_log(peer, "%s", strerror(errno));
        close(socket);
    }
}

// call this to (re)schedule a disconnect in the given number of seconds, or < 0 to cancel (useful for sync timeout)
void BRPeerScheduleDisconnect(BRPeer *peer, double seconds)
{
    BRPeerContext *ctx = ((BRPeerContext *)peer);
    struct timeval tv;
    
    gettimeofday(&tv, NULL);
    ctx->disconnectTime = (seconds < 0) ? DBL_MAX : tv.tv_sec + (double)tv.tv_usec/1000000 + seconds;
}

// call this when wallet addresses need to be added to bloom filter
void BRPeerSetNeedsFilterUpdate(BRPeer *peer, int needsFilterUpdate)
{
    ((BRPeerContext *)peer)->needsFilterUpdate = needsFilterUpdate;
}

// display name of peer address
const char *BRPeerHost(BRPeer *peer)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;

    if (ctx->host[0] == '\0') {
        if (_BRPeerIsIPv4(peer)) {
            inet_ntop(AF_INET, &peer->address.u32[3], ctx->host, sizeof(ctx->host));
        }
        else inet_ntop(AF_INET6, &peer->address, ctx->host, sizeof(ctx->host));
    }
    
    return ctx->host;
}

// connected peer version number
uint32_t BRPeerVersion(BRPeer *peer)
{
    return ((BRPeerContext *)peer)->version;
}

// connected peer user agent string
const char *BRPeerUserAgent(BRPeer *peer)
{
    return ((BRPeerContext *)peer)->useragent;
}

// best block height reported by connected peer
uint32_t BRPeerLastBlock(BRPeer *peer)
{
    return ((BRPeerContext *)peer)->lastblock;
}

// average ping time for connected peer
double BRPeerPingTime(BRPeer *peer)
{
    return ((BRPeerContext *)peer)->pingTime;
}

// minimum tx fee rate peer will accept
uint64_t BRPeerFeePerKb(BRPeer *peer)
{
    return ((BRPeerContext *)peer)->feePerKb;
}

#ifndef MSG_NOSIGNAL   // linux based systems have a MSG_NOSIGNAL send flag, useful for supressing SIGPIPE signals
#define MSG_NOSIGNAL 0 // set to 0 if undefined (BSD has the SO_NOSIGPIPE sockopt, and windows has no signals at all)
#endif

// sends a bitcoin protocol message to peer
void BRPeerSendMessage(BRPeer *peer, const uint8_t *msg, size_t msgLen, const char *type)
{
    if (msgLen > MAX_MSG_LENGTH) {
        peer_log(peer, "failed to send %s, length %zu is too long", type, msgLen);
    }
    else {
        BRPeerContext *ctx = (BRPeerContext *)peer;
        uint8_t buf[HEADER_LENGTH + msgLen], hash[32];
        size_t off = 0;
        ssize_t n = 0;
        struct timeval tv;
        int socket, error = 0;
        
        UInt32SetLE(&buf[off], ctx->magicNumber);
        off += sizeof(uint32_t);
        strncpy((char *)&buf[off], type, 12);
        off += 12;
        UInt32SetLE(&buf[off], (uint32_t)msgLen);
        off += sizeof(uint32_t);
        BRSHA256_2(hash, msg, msgLen);
        memcpy(&buf[off], hash, sizeof(uint32_t));
        off += sizeof(uint32_t);
        memcpy(&buf[off], msg, msgLen);
        peer_log(peer, "sending %s", type);
        msgLen = 0;
        socket = ctx->socket;
        if (socket < 0) error = ENOTCONN;
        
        while (socket >= 0 && ! error && msgLen < sizeof(buf)) {
            n = send(socket, &buf[msgLen], sizeof(buf) - msgLen, MSG_NOSIGNAL);
            if (n >= 0) msgLen += n;
            if (n < 0 && errno != EWOULDBLOCK) error = errno;
            gettimeofday(&tv, NULL);
            if (! error && tv.tv_sec + (double)tv.tv_usec/1000000 >= ctx->disconnectTime) error = ETIMEDOUT;
            socket = ctx->socket;
        }
        
        if (error) {
            peer_log(peer, "%s", strerror(error));
            BRPeerDisconnect(peer);
        }
    }
}

void BRPeerSendVersionMessage(BRPeer *peer)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t off = 0, userAgentLen = strlen(USER_AGENT);
    uint8_t msg[80 + BRVarIntSize(userAgentLen) + userAgentLen + 5];
    
    UInt32SetLE(&msg[off], PROTOCOL_VERSION); // version
    off += sizeof(uint32_t);
    UInt64SetLE(&msg[off], ENABLED_SERVICES); // services
    off += sizeof(uint64_t);
    UInt64SetLE(&msg[off], time(NULL)); // timestamp
    off += sizeof(uint64_t);
    UInt64SetLE(&msg[off], peer->services); // services of remote peer
    off += sizeof(uint64_t);
    UInt128Set(&msg[off], peer->address); // IPv6 address of remote peer
    off += sizeof(UInt128);
    UInt16SetBE(&msg[off], peer->port); // port of remote peer
    off += sizeof(uint16_t);
    UInt64SetLE(&msg[off], ENABLED_SERVICES); // services
    off += sizeof(uint64_t);
    UInt128Set(&msg[off], LOCAL_HOST); // IPv4 mapped IPv6 header
    off += sizeof(UInt128);
    UInt16SetBE(&msg[off], peer->port);
    off += sizeof(uint16_t);
    ctx->nonce = ((uint64_t)BRRand(0) << 32) | (uint64_t)BRRand(0); // random nonce
    UInt64SetLE(&msg[off], ctx->nonce);
    off += sizeof(uint64_t);
    off += BRVarIntSet(&msg[off], (off <= sizeof(msg) ? sizeof(msg) - off : 0), userAgentLen);
    strncpy((char *)&msg[off], USER_AGENT, userAgentLen); // user agent string
    off += userAgentLen;
    UInt32SetLE(&msg[off], 0); // last block received
    off += sizeof(uint32_t);
    msg[off++] = (ctx->cfMode) ? 1 : 0; // relay transactions (0 for SPV bloom filter mode, 1 for compact filters)
    BRPeerSendMessage(peer, msg, sizeof(msg), MSG_VERSION);
}

void BRPeerSendVerackMessage(BRPeer *peer)
{
    BRPeerSendMessage(peer, NULL, 0, MSG_VERACK);
    ((BRPeerContext *)peer)->sentVerack = 1;
}

void BRPeerSendAddr(BRPeer *peer)
{
    uint8_t msg[BRVarIntSize(0)];
    size_t msgLen = BRVarIntSet(msg, sizeof(msg), 0);
    
    //TODO: send peer addresses we know about
    BRPeerSendMessage(peer, msg, msgLen, MSG_ADDR);
}

void BRPeerSendFilterload(BRPeer *peer, const uint8_t *filter, size_t filterLen)
{
    ((BRPeerContext *)peer)->sentFilter = 1;
    ((BRPeerContext *)peer)->sentMempool = 0;
    BRPeerSendMessage(peer, filter, filterLen, MSG_FILTERLOAD);
}

void BRPeerSendMempool(BRPeer *peer, const UInt256 knownTxHashes[], size_t knownTxCount, void *info,
                       void (*completionCallback)(void *info, int success))
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    struct timeval tv;
    int sentMempool = ctx->sentMempool;
    
    ctx->sentMempool = 1;
    
    if (! sentMempool && ! ctx->mempoolCallback) {
        _BRPeerAddKnownTxHashes(peer, knownTxHashes, knownTxCount);
        
        if (completionCallback) {
            gettimeofday(&tv, NULL);
            ctx->mempoolTime = tv.tv_sec + (double)tv.tv_usec/1000000 + 10.0;
            ctx->mempoolInfo = info;
            ctx->mempoolCallback = completionCallback;
        }
        
        BRPeerSendMessage(peer, NULL, 0, MSG_MEMPOOL);
    }
    else {
        peer_log(peer, "mempool request already sent");
        if (completionCallback) completionCallback(info, 0);
    }
}

void BRPeerSendGetheaders(BRPeer *peer, const UInt256 locators[], size_t locatorsCount, UInt256 hashStop)
{
    size_t i, off = 0;
    size_t msgLen = sizeof(uint32_t) + BRVarIntSize(locatorsCount) + sizeof(*locators)*locatorsCount + sizeof(hashStop);
    uint8_t msg[msgLen];
    
    UInt32SetLE(&msg[off], PROTOCOL_VERSION);
    off += sizeof(uint32_t);
    off += BRVarIntSet(&msg[off], (off <= msgLen ? msgLen - off : 0), locatorsCount);

    for (i = 0; i < locatorsCount; i++) {
        UInt256Set(&msg[off], locators[i]);
        off += sizeof(UInt256);
    }

    UInt256Set(&msg[off], hashStop);
    off += sizeof(UInt256);

    if (locatorsCount > 0) {
        peer_log(peer, "calling getheaders with %zu locators: [%s,%s %s]", locatorsCount, u256hex(locators[0]),
                 (locatorsCount > 2 ? " ...," : ""), (locatorsCount > 1 ? u256hex(locators[locatorsCount - 1]) : ""));
        if (((BRPeerContext *)peer)->cfMode) ((BRPeerContext *)peer)->cfHeadersRequested = 1;
        BRPeerSendMessage(peer, msg, off, MSG_GETHEADERS);
    }
}

void BRPeerSendGetblocks(BRPeer *peer, const UInt256 locators[], size_t locatorsCount, UInt256 hashStop)
{
    size_t i, off = 0;
    size_t msgLen = sizeof(uint32_t) + BRVarIntSize(locatorsCount) + sizeof(*locators)*locatorsCount + sizeof(hashStop);
    uint8_t msg[msgLen];
    
    UInt32SetLE(&msg[off], PROTOCOL_VERSION);
    off += sizeof(uint32_t);
    off += BRVarIntSet(&msg[off], (off <= msgLen ? msgLen - off : 0), locatorsCount);
    
    for (i = 0; i < locatorsCount; i++) {
        UInt256Set(&msg[off], locators[i]);
        off += sizeof(UInt256);
    }
    
    UInt256Set(&msg[off], hashStop);
    off += sizeof(UInt256);
    
    if (locatorsCount > 0) {
        peer_log(peer, "calling getblocks with %zu locators: [%s,%s %s]", locatorsCount, u256hex(locators[0]),
                 (locatorsCount > 2 ? " ...," : ""), (locatorsCount > 1 ? u256hex(locators[locatorsCount - 1]) : ""));
        BRPeerSendMessage(peer, msg, off, MSG_GETBLOCKS);
    }
}

void BRPeerSendInv(BRPeer *peer, const UInt256 txHashes[], size_t txCount)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t knownCount = array_count(ctx->knownTxHashes);

    _BRPeerAddKnownTxHashes(peer, txHashes, txCount);
    txCount = array_count(ctx->knownTxHashes) - knownCount;

    if (txCount > 0) {
        size_t i, off = 0, msgLen = BRVarIntSize(txCount) + (sizeof(uint32_t) + sizeof(*txHashes))*txCount;
        uint8_t msg[msgLen];
        
        off += BRVarIntSet(&msg[off], (off <= msgLen ? msgLen - off : 0), txCount);
        
        for (i = 0; i < txCount; i++) {
            UInt32SetLE(&msg[off], inv_tx);
            off += sizeof(uint32_t);
            UInt256Set(&msg[off], ctx->knownTxHashes[knownCount + i]);
            off += sizeof(UInt256);
        }

        BRPeerSendMessage(peer, msg, off, MSG_INV);
    }
}

void BRPeerSendGetdata(BRPeer *peer, const UInt256 txHashes[], size_t txCount, const UInt256 blockHashes[],
                       size_t blockCount)
{
    size_t i, off = 0, count = txCount + blockCount;
    
    if (count > MAX_GETDATA_HASHES) { // limit total hash count to MAX_GETDATA_HASHES
        peer_log(peer, "couldn't send getdata, %zu is too many items, max is %d", count, MAX_GETDATA_HASHES);
    }
    else if (count > 0) {
        size_t msgLen = BRVarIntSize(count) + (sizeof(uint32_t) + sizeof(UInt256))*(count);
        uint8_t msg[msgLen];

        off += BRVarIntSet(&msg[off], (off <= msgLen ? msgLen - off : 0), count);
        
        for (i = 0; i < txCount; i++) {
            UInt32SetLE(&msg[off], inv_tx);
            off += sizeof(uint32_t);
            UInt256Set(&msg[off], txHashes[i]);
            off += sizeof(UInt256);
        }
        
        for (i = 0; i < blockCount; i++) {
            UInt32SetLE(&msg[off], inv_filtered_block);
            off += sizeof(uint32_t);
            UInt256Set(&msg[off], blockHashes[i]);
            off += sizeof(UInt256);
        }
        
        ((BRPeerContext *)peer)->sentGetdata = 1;
        BRPeerSendMessage(peer, msg, off, MSG_GETDATA);
    }
}

void BRPeerSendGetaddr(BRPeer *peer)
{
    ((BRPeerContext *)peer)->sentGetaddr = 1;
    BRPeerSendMessage(peer, NULL, 0, MSG_GETADDR);
}

void BRPeerSendPing(BRPeer *peer, void *info, void (*pongCallback)(void *info, int success))
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    uint8_t msg[sizeof(uint64_t)];
    struct timeval tv;
    
    gettimeofday(&tv, NULL);
    ctx->startTime = tv.tv_sec + (double)tv.tv_usec/1000000;
    array_add(ctx->pongInfo, info);
    array_add(ctx->pongCallback, pongCallback);
    UInt64SetLE(msg, ctx->nonce);
    BRPeerSendMessage(peer, msg, sizeof(msg), MSG_PING);
}

// useful to get additional tx after a bloom filter update
void BRPeerRerequestBlocks(BRPeer *peer, UInt256 fromBlock)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    size_t i = array_count(ctx->knownBlockHashes);
    
    while (i > 0 && ! UInt256Eq(ctx->knownBlockHashes[i - 1], fromBlock)) i--;
   
    if (i > 0) {
        array_rm_range(ctx->knownBlockHashes, 0, i - 1);
        peer_log(peer, "re-requesting %zu block(s)", array_count(ctx->knownBlockHashes));
        BRPeerSendGetdata(peer, NULL, 0, ctx->knownBlockHashes, array_count(ctx->knownBlockHashes));
    }
}

void BWPeerSetCompactFilterMode(BRPeer *peer, int enabled)
{
    ((BRPeerContext *)peer)->cfMode = (enabled != 0);
}

int BWPeerCompactFilterMode(BRPeer *peer)
{
    return ((BRPeerContext *)peer)->cfMode;
}

int BWPeerSetHeaderSyncPaused(BRPeer *peer, int paused)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    int resumed = 0;

    pthread_mutex_lock(&ctx->cfHeaderLock);
    ctx->cfHeadersPaused = (paused != 0);

    if (! paused && ctx->cfHeadersSkipped) { // request the batch that was skipped while paused
        ctx->cfHeadersSkipped = 0;
        BRPeerSendGetheaders(peer, ctx->cfSkippedLocators, 2, UINT256_ZERO);
        resumed = 1;
    }

    pthread_mutex_unlock(&ctx->cfHeaderLock);
    return resumed;
}

void BWPeerSetPowLimit(BRPeer *peer, uint32_t powLimit)
{
    ((BRPeerContext *)peer)->powLimit = powLimit;
}

void BWPeerSetCompactFilterCallbacks(BRPeer *peer,
                                     void (*relayedCfcheckpt)(void *info, UInt256 stopHash,
                                                              const UInt256 filterHeaders[], size_t count),
                                     void (*relayedCfheaders)(void *info, UInt256 stopHash, UInt256 prevFilterHeader,
                                                              const UInt256 filterHashes[], size_t count),
                                     void (*relayedCfilter)(void *info, UInt256 blockHash, const uint8_t *filter,
                                                            size_t filterLen),
                                     void (*relayedFullBlock)(void *info, BWFullBlock *block))
{
    BRPeerContext *ctx = (BRPeerContext *)peer;

    ctx->relayedCfcheckpt = relayedCfcheckpt;
    ctx->relayedCfheaders = relayedCfheaders;
    ctx->relayedCfilter = relayedCfilter;
    ctx->relayedFullBlock = relayedFullBlock;
}

void BWPeerSetBlockAnnouncedCallback(BRPeer *peer, void (*blockAnnounced)(void *info))
{
    ((BRPeerContext *)peer)->blockAnnounced = blockAnnounced;
}

void BWPeerSendGetcfcheckpt(BRPeer *peer, UInt256 stopHash)
{
    uint8_t msg[1 + sizeof(UInt256)];

    msg[0] = BW_COMPACT_BLOCK_FILTER_BASIC;
    UInt256Set(&msg[1], stopHash);
    BRPeerSendMessage(peer, msg, sizeof(msg), BW_MSG_GETCFCHECKPT);
}

// getcfheaders and getcfilters share a format: filter type, start height, stop hash
static void _BWPeerSendCfRange(BRPeer *peer, uint32_t startHeight, UInt256 stopHash, const char *type)
{
    uint8_t msg[1 + sizeof(uint32_t) + sizeof(UInt256)];

    msg[0] = BW_COMPACT_BLOCK_FILTER_BASIC;
    UInt32SetLE(&msg[1], startHeight);
    UInt256Set(&msg[1 + sizeof(uint32_t)], stopHash);
    peer_log(peer, "calling %s from height %"PRIu32" to %s", type, startHeight, u256hex(stopHash));
    BRPeerSendMessage(peer, msg, sizeof(msg), type);
}

void BWPeerSendGetcfheaders(BRPeer *peer, uint32_t startHeight, UInt256 stopHash)
{
    _BWPeerSendCfRange(peer, startHeight, stopHash, BW_MSG_GETCFHEADERS);
}

void BWPeerSendGetcfilters(BRPeer *peer, uint32_t startHeight, UInt256 stopHash)
{
    _BWPeerSendCfRange(peer, startHeight, stopHash, BW_MSG_GETCFILTERS);
}

void BWPeerSendGetFullBlocks(BRPeer *peer, const UInt256 blockHashes[], size_t blockCount)
{
    if (blockCount > MAX_GETDATA_HASHES) {
        peer_log(peer, "couldn't send getdata, %zu is too many items, max is %d", blockCount, MAX_GETDATA_HASHES);
    }
    else if (blockCount > 0) {
        size_t off = 0, msgLen = BRVarIntSize(blockCount) + (sizeof(uint32_t) + sizeof(UInt256))*blockCount;
        uint8_t msg[msgLen];

        off += BRVarIntSet(&msg[off], msgLen, blockCount);

        for (size_t i = 0; i < blockCount; i++) {
            UInt32SetLE(&msg[off], inv_block);
            off += sizeof(uint32_t);
            UInt256Set(&msg[off], blockHashes[i]);
            off += sizeof(UInt256);
        }

        ((BRPeerContext *)peer)->sentGetdata = 1;
        BRPeerSendMessage(peer, msg, off, MSG_GETDATA);
    }
}

void BRPeerFree(BRPeer *peer)
{
    BRPeerContext *ctx = (BRPeerContext *)peer;
    
    if (ctx->useragent) array_free(ctx->useragent);
    if (ctx->currentBlockTxHashes) array_free(ctx->currentBlockTxHashes);
    if (ctx->knownBlockHashes) array_free(ctx->knownBlockHashes);
    if (ctx->knownTxHashes) array_free(ctx->knownTxHashes);
    if (ctx->knownTxHashSet) BRSetFree(ctx->knownTxHashSet);
    if (ctx->pongInfo) array_free(ctx->pongInfo);
    if (ctx->pongCallback) array_free(ctx->pongCallback);
    pthread_mutex_destroy(&ctx->cfHeaderLock);
    free(ctx->readAhead);
    free(ctx);
}

void BRPeerAcceptMessageTest(BRPeer *peer, const uint8_t *msg, size_t msgLen, const char *type)
{
    _BRPeerAcceptMessage(peer, msg, msgLen, type);
}

// for tests: returns what _BRPeerAcceptMessage() returns, 0 means the peer is disconnected for a protocol error
int BRPeerAcceptMessageTestResult(BRPeer *peer, const uint8_t *msg, size_t msgLen, const char *type)
{
    return _BRPeerAcceptMessage(peer, msg, msgLen, type);
}
