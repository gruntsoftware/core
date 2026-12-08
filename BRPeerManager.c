//
//  BRPeerManager.c


#include "BRPeerManager.h"
#include "BWCompactFilterSync.h"
#include "BWCompactBlockFilter.h"
#include "BRBloomFilter.h"
#include "BRSet.h"
#include "BRArray.h"
#include "BRInt.h"
#include <stdlib.h>
#include <stdio.h>
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#include <assert.h>
#include <pthread.h>
#include <errno.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

// log without a peer, peer_log() needs a peer from BRPeerNew() and reads out of bounds if given BR_PEER_NONE
#define manager_log(...) _peer_log("peer manager: " _va_first(__VA_ARGS__, NULL) "\n", _va_rest(__VA_ARGS__, NULL))

#define PROTOCOL_TIMEOUT      20.0
#define API_PEERS_MAX         175 // ignore any api peers past this many
#define API_PEERS_RESERVED    2 // connections kept for non-api peers, so the api never picks every peer
#define API_PEERS_FAILURES    PEER_MAX_CONNECTIONS // give up on api peers after this many connect failures in a row
#define MAX_CONNECT_FAILURES  20 // notify user of network problems after this many connect failures in a row
#define PEER_FLAG_SYNCED      0x01
#define PEER_FLAG_NEEDSUPDATE 0x02
#define PEER_FLAG_API         0x04 // connection was picked from the api peers
#define PEER_FLAG_RETIRED     0x08 // disconnected on purpose once synced, not a failure

// connections kept once the wallet is synced. enough for compact filter headers past the last checkpoint to be agreed
// by BW_CF_RECENT_PEERS_MAX peers, and for an unconfirmed transaction to need relays from more than one peer before
// it's shown as verified (relayCount >= maxConnectCount). a single peer could feed the wallet a fake unconfirmed
// payment or hide new blocks, so this must stay above 1
#define BW_PEER_IDLE_CONNECTIONS 3

// Privacy shield: max blocks buffered from the verification peer awaiting cross-comparison
#define PRIVACY_BLOCK_BUFFER_CAP 64

// Privacy shield: after this many consecutive omissions by a peer, disconnect it as malicious
#define PRIVACY_MAX_OMISSIONS    3

#define genesis_block_hash(params) UInt256Reverse((params)->checkpoints[0].hash)

typedef struct {
    BRPeerManager *manager;
    const char *hostname;
    uint64_t services;
} BRFindPeersInfo;

typedef struct {
    BRPeer *peer;
    BRPeerManager *manager;
    UInt256 hash;
} BRPeerCallbackInfo;

typedef struct {
    BRTransaction *tx;
    void *info;
    void (*callback)(void *info, int error);
} BRPublishedTx;

typedef struct {
    UInt256 txHash;
    BRPeer *peers;
} BRTxPeerList;

// true if peer is contained in the list of peers associated with txHash
static int _BRTxPeerListHasPeer(const BRTxPeerList *list, UInt256 txHash, const BRPeer *peer)
{
    for (size_t i = array_count(list); i > 0; i--) {
        if (! UInt256Eq(list[i - 1].txHash, txHash)) continue;

        for (size_t j = array_count(list[i - 1].peers); j > 0; j--) {
            if (BRPeerEq(&list[i - 1].peers[j - 1], peer)) return 1;
        }

        break;
    }

    return 0;
}

// number of peers associated with txHash
static size_t _BRTxPeerListCount(const BRTxPeerList *list, UInt256 txHash)
{
    for (size_t i = array_count(list); i > 0; i--) {
        if (UInt256Eq(list[i - 1].txHash, txHash)) return array_count(list[i - 1].peers);
    }

    return 0;
}

// adds peer to the list of peers associated with txHash and returns the new total number of peers
static size_t _BRTxPeerListAddPeer(BRTxPeerList **list, UInt256 txHash, const BRPeer *peer)
{
    for (size_t i = array_count(*list); i > 0; i--) {
        if (! UInt256Eq((*list)[i - 1].txHash, txHash)) continue;

        for (size_t j = array_count((*list)[i - 1].peers); j > 0; j--) {
            if (BRPeerEq(&(*list)[i - 1].peers[j - 1], peer)) return array_count((*list)[i - 1].peers);
        }

        array_add((*list)[i - 1].peers, *peer);
        return array_count((*list)[i - 1].peers);
    }

    array_add(*list, ((BRTxPeerList) { txHash, NULL }));
    array_new((*list)[array_count(*list) - 1].peers, PEER_MAX_CONNECTIONS);
    array_add((*list)[array_count(*list) - 1].peers, *peer);
    return 1;
}

// removes peer from the list of peers associated with txHash, returns true if peer was found
static int _BRTxPeerListRemovePeer(BRTxPeerList *list, UInt256 txHash, const BRPeer *peer)
{
    for (size_t i = array_count(list); i > 0; i--) {
        if (! UInt256Eq(list[i - 1].txHash, txHash)) continue;

        for (size_t j = array_count(list[i - 1].peers); j > 0; j--) {
            if (! BRPeerEq(&list[i - 1].peers[j - 1], peer)) continue;
            array_rm(list[i - 1].peers, j - 1);
            return 1;
        }

        break;
    }

    return 0;
}

// comparator for sorting peers by timestamp, most recent first
inline static int _peerTimestampCompare(const void *peer, const void *otherPeer)
{
    if (((const BRPeer *)peer)->timestamp < ((const BRPeer *)otherPeer)->timestamp) return 1;
    if (((const BRPeer *)peer)->timestamp > ((const BRPeer *)otherPeer)->timestamp) return -1;
    return 0;
}

// returns a hash value for a block's prevBlock value suitable for use in a hashtable
inline static size_t _BRPrevBlockHash(const void *block)
{
    return (size_t)((const BRMerkleBlock *)block)->prevBlock.u32[0];
}

// true if block and otherBlock have equal prevBlock values
inline static int _BRPrevBlockEq(const void *block, const void *otherBlock)
{
    return UInt256Eq(((const BRMerkleBlock *)block)->prevBlock, ((const BRMerkleBlock *)otherBlock)->prevBlock);
}

// returns a hash value for a block's height value suitable for use in a hashtable
inline static size_t _BRBlockHeightHash(const void *block)
{
    // (FNV_OFFSET xor height)*FNV_PRIME
    return (size_t)((0x811C9dc5 ^ ((const BRMerkleBlock *)block)->height)*0x01000193);
}

// true if block and otherBlock have equal height values
inline static int _BRBlockHeightEq(const void *block, const void *otherBlock)
{
    return (((const BRMerkleBlock *)block)->height == ((const BRMerkleBlock *)otherBlock)->height);
}

// Privacy shield: holds the tx hashes relayed for a specific block by the verification peer,
// so we can cross-compare against what the primary download peer relayed for the same block.
typedef struct {
    UInt256 blockHash;
    uint32_t blockHeight;
    UInt256 *txHashes;       // array (BRArray) of tx hashes from this block
    size_t txCount;
} BRPrivacyBlockRecord;

// compact filter sync phases, see _BWPeerManagerCompactFilterProgress()
typedef enum {
    BW_CF_IDLE = 0,     // waiting for headers to sync to the download peer's tip
    BW_CF_CHECKPOINTS,  // collecting getcfcheckpt replies from every connected compact filter peer
    BW_CF_INTERVALS,    // fetching checkpointed 1000-block cfheaders intervals, one peer each
    BW_CF_RECENT,       // fetching cfheaders past the last checkpoint from at least 2 peers
    BW_CF_SYNCED,       // filter headers verified to the header tip
    BW_CF_RESOLVE       // peers disagreed, resolving at one height
} BWCfPhase;

// what the multi-peer cfheaders request in cfResponses is for
typedef enum {
    BW_CF_REQUEST_NONE = 0,
    BW_CF_REQUEST_RECENT,   // headers past the last checkpoint
    BW_CF_REQUEST_DISPUTE   // the first interval where peers' checkpoints differ
} BWCfRequest;

// a filter downloaded for matching
typedef struct {
    uint32_t height;
    uint8_t *data;   // malloc'd, NULL until received
    size_t len;
    BRPeer source;   // the peer it came from, a copy so it can be banned after disconnecting
} BWCfFilter;

// an outstanding getcfilters request
typedef struct {
    BRPeer *peer;
    uint32_t start, stop;
    uint32_t next;   // the height the next cfilter is expected for, they arrive in height order
} BWCfFilterRequest;

typedef struct {
    BRPeer *peer;
    UInt256 *hashes; // cfcheckpt headers, or cfheaders filter hashes, malloc'd
    size_t count;
    UInt256 prev;    // cfheaders previous filter header
    int answered;
} BWCfResponse;

struct BRPeerManagerStruct {
    const BRChainParams *params;
    BRWallet *wallet;
    int isConnected, connectFailureCount, misbehavinCount, dnsThreadCount, maxConnectCount, peerThreadCount;
    int syncConnectCount; // maxConnectCount while syncing, it drops to BW_PEER_IDLE_CONNECTIONS once synced
    BRPeer *peers, *downloadPeer, fixedPeer, **connectedPeers;
    BRPeer *apiPeers; // preferred peers, see BRPeerManagerSetApiPeers(), flags is non-zero once a peer has failed
    BRPeer *cfApiPeers; // preferred compact filter peers, see BWPeerManagerSetCompactFilterApiPeers(), flags as above
    BWFilterMode filterMode; // see BWPeerManagerSetFilterMode()

    // compact filter (BIP157) sync, see _BWPeerManagerCompactFilterProgress(). called with lock held throughout
    BRMerkleBlock **cfHeaders;     // headers past lastBlock in height order, not yet checked for wallet tx, owned
    BRMerkleBlock **cfFork;        // a competing branch off cfHeaders or lastBlock, owned
    int cfHeadersPaused;           // header download is paused, cfHeaders holds a full window
    size_t cfHeaderWindow;         // most headers held in cfHeaders, BW_CF_HEADER_WINDOW except in tests
    size_t cfHeadersPeak;          // most headers cfHeaders has held, for tests
    uint32_t cfTrustedHeight;      // height of a filter header verified in an earlier window, 0 if none
    UInt256 cfTrustedHeader;       // that filter header, checkpoints from peers must agree with it
    BRPeer *bannedPeers;          // peers that served bad compact filter data, skipped for the session
    int cfPhase;                   // BWCfPhase
    BWCfResponse *cfCheckptResponses; // cfcheckpt replies for the checkpoint phase
    UInt256 cfCheckptStop;         // stop hash the checkpoints were requested to
    uint32_t cfCheckptHeight;      // height of the last agreed checkpoint, 0 if not agreed yet
    UInt256 *cfCheckpoints;        // agreed checkpoints, [i] is the filter header at height (i + 1)*1000
    UInt256 *cfFilterHeaders;      // verified filter header chain, [0] is the filter header at height cfFilterBase
    uint32_t cfFilterBase;
    UInt256 **cfIntervals;         // checkpointed intervals' filter hashes, NULL until verified
    BRPeer **cfIntervalPeers;      // peer each interval is requested from, NULL if unassigned
    uint32_t cfIntervalFirst;      // interval index of cfIntervals[0], interval k covers k*1000 + 1 to (k + 1)*1000
    int cfRequest;                 // BWCfRequest, the multi-peer cfheaders request in cfResponses
    BWCfResponse *cfResponses;     // replies to the current multi-peer cfheaders request
    uint32_t cfRequestStart;       // start height of that request
    UInt256 cfRequestStop;         // stop hash of that request
    uint32_t cfRequestStopHeight;
    uint32_t cfResolveHeight;      // height being resolved after peers disagreed, 0 if none
    UInt256 cfResolveBlockHash;
    BWCfResponse *cfResolve;       // per peer: hashes[0] is the filter hash it claimed, answered once checked
    uint8_t **cfResolveFilters;    // filter each cfResolve peer sent, NULL until received
    size_t *cfResolveFilterLens;
    BRPeer *cfResolveBlockPeer;    // peer the disputed block was requested from, NULL if not requested
    int cfResolveFrom;             // BWCfRequest the resolution came from
    const char *cfWarning;         // integrity warning to send once the lock is released

    // compact filter download and matching (step 5c), in strict height order
    BWCfFilter *cfFilters;         // filters for heights cfScanHeight + 1 on, in height order, data NULL until received
    BWCfFilterRequest *cfFilterRequests; // outstanding getcfilters, at most one per peer
    uint32_t cfScanHeight;         // every block up to this height is checked, or queued in cfReady; 0 before scanning
    uint32_t cfMatchHeight;        // height whose filter matched and whose block is being fetched, 0 if none
    BRPeer *cfMatchBlockPeer;      // peer that block was requested from, NULL if it needs requesting
    BRMerkleBlock **cfReady;       // checked blocks waiting for _peerRelayedBlock(), in height order
    int cfDraining;                // true while one thread passes cfReady to _peerRelayedBlock()
    BWScriptPubKey *cfWatch;       // wallet scripts filters are matched against
    const uint8_t **cfWatchItems;
    size_t *cfWatchLens;
    int cfWatchStale;              // rebuild cfWatch before the next match
    int backupPeersAdded; // true if hardcoded backup peers were added to peers since it was last cleared
    char downloadPeerName[INET6_ADDRSTRLEN + 6];
    uint32_t earliestKeyTime, syncStartHeight, filterUpdateHeight, estimatedHeight;
    BRBloomFilter *bloomFilter;
    double fpRate, averageTxPerBlock;
    BRSet *blocks, *orphans, *checkpoints;
    BRMerkleBlock *lastBlock, *lastOrphan;
    BRTxPeerList *txRelays, *txRequests;
    BRPublishedTx *publishedTx;
    UInt256 *publishedTxHashes;
    void *info;
    void (*syncStarted)(void *info);
    void (*syncStopped)(void *info, int error);
    void (*txStatusUpdate)(void *info);
    void (*saveBlocks)(void *info, int replace, BRMerkleBlock *blocks[], size_t blocksCount);
    void (*savePeers)(void *info, int replace, const BRPeer peers[], size_t peersCount);
    int (*networkIsReachable)(void *info);
    void (*threadCleanup)(void *info);
    void (*integrityWarning)(void *info, const char *warning); // optional, see BRPeerManagerSetIntegrityWarningCallback()
    void (*reorgDetected)(void *info, const BWReorgEvent *event); // optional, see BWPeerManagerSetReorgCallback()
    BWReorgEvent *pendingReorg; // recorded with the lock held, reported once it's released, see _BWPeerManagerReorg()
    pthread_mutex_t lock;

    // --- Privacy shield (dual-peer cross-validation) ---
    BRPeer *verifyPeer;                           // second peer with a differently-tweaked bloom filter
    BRBloomFilter *verifyBloomFilter;             // separate filter for the verification peer
    int privacyShieldEnabled;                      // 1 = dual-peer verification active
    int privacyShieldRunning;                      // 1 while verifyPeer is actively downloading
    int privacyOmissionCount;                      // consecutive omissions detected from primary peer
    int privacyOmissionCountAlt;                   // consecutive omissions detected from verify peer
    BRPrivacyBlockRecord *privacyBlockBuffer;      // blocks received from verifyPeer awaiting comparison
    size_t privacyBlockBufCount;                   // number of records in buffer
    pthread_mutex_t privacyLock;                   // protects privacyBlockBuffer
};

// true when the download peer syncs with compact block filters (BIP157/158) instead of bloom filters
static int _BWPeerManagerCompactFilterActive(const BRPeerManager *manager)
{
    return (manager->downloadPeer && BWPeerCompactFilterMode(manager->downloadPeer));
}

static void _BWReorgEventFree(BWReorgEvent *event)
{
    if (event) free((void *)event->unconfirmedTxHashes);
    free(event);
}

// the chain reorganizes at forkHeight onto the branch ending at newTip: records the event for the reorg callback, and
// marks wallet transactions above forkHeight unconfirmed. called with the lock held, before lastBlock moves. the event
// is reported once the lock is released, see _peerRelayedBlock()
static void _BWPeerManagerReorg(BRPeerManager *manager, uint32_t forkHeight, const BRMerkleBlock *newTip)
{
    BWReorgEvent *event = calloc(1, sizeof(*event));
    size_t n = BRWalletTransactions(manager->wallet, NULL, 0), count = 0;
    BRTransaction **txs = malloc((n ? n : 1)*sizeof(*txs));
    UInt256 *hashes = malloc((n ? n : 1)*sizeof(*hashes));

    assert(event != NULL && txs != NULL && hashes != NULL);
    n = BRWalletTransactions(manager->wallet, txs, n);

    for (size_t i = 0; i < n; i++) {
        if (txs[i]->blockHeight != TX_UNCONFIRMED && txs[i]->blockHeight > forkHeight) hashes[count++] = txs[i]->txHash;
    }

    free(txs);
    event->forkHeight = forkHeight;
    event->oldTipHeight = manager->lastBlock->height;
    event->oldTipHash = manager->lastBlock->blockHash;
    event->newTipHeight = newTip->height;
    event->newTipHash = newTip->blockHash;
    event->depth = manager->lastBlock->height - forkHeight;
    event->filterMode = (_BWPeerManagerCompactFilterActive(manager)) ? BWFilterModeCompact : BWFilterModeBloom;
    event->isSyncing = (manager->lastBlock->height < manager->estimatedHeight);
    event->unconfirmedTxHashes = hashes;
    event->unconfirmedTxCount = count;
    _BWReorgEventFree(manager->pendingReorg); // only one reorg happens per relayed block, this is never set here
    manager->pendingReorg = event;
    manager_log("chain reorganized at height %"PRIu32", %"PRIu32" block(s) deep, %zu wallet transaction(s) unconfirmed",
                forkHeight, event->depth, count);
    BRWalletSetTxUnconfirmedAfter(manager->wallet, forkHeight);
}

// true if a new peer with the given known services should connect as a compact filter peer, see
// BWPeerManagerSetFilterMode(). services may be assumed rather than advertised (dns and backup peers assume bloom)
static int _BWPeerManagerUsesCompactFilters(const BRPeerManager *manager, uint64_t services)
{
    switch (manager->filterMode) {
        case BWFilterModeCompact: return 1;
        case BWFilterModeBoth: return ((services & BW_SERVICES_NODE_COMPACT_FILTERS) != 0);
        default: return 0;
    }
}

// true if the current filter mode uses a connected peer of this peer's mode
static int _BWPeerManagerPeerModeAllowed(const BRPeerManager *manager, BRPeer *peer)
{
    int cf = BWPeerCompactFilterMode(peer);

    switch (manager->filterMode) {
        case BWFilterModeCompact: return cf;
        case BWFilterModeBoth: return 1;
        default: return ! cf;
    }
}

// number of current connections that were picked from the api peers
static size_t _BRPeerManagerApiConnections(BRPeerManager *manager)
{
    size_t count = 0;

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        if ((manager->connectedPeers[i - 1]->flags & PEER_FLAG_API) != 0) count++;
    }

    return count;
}

// if peer came from the api, don't pick it again until the api peers are reset
static void _BRPeerManagerApiPeerFailed(BRPeerManager *manager, const BRPeer *peer)
{
    for (size_t i = array_count(manager->apiPeers); i > 0; i--) {
        if (! BRPeerEq(&manager->apiPeers[i - 1], peer)) continue;
        manager->apiPeers[i - 1].flags = 1;
        break;
    }

    for (size_t i = array_count(manager->cfApiPeers); i > 0; i--) {
        if (! BRPeerEq(&manager->cfApiPeers[i - 1], peer)) continue;
        manager->cfApiPeers[i - 1].flags = 1;
        break;
    }
}

// makes all api peers eligible again, called when starting over with an empty peer list
static void _BRPeerManagerApiPeersReset(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->apiPeers); i > 0; i--) manager->apiPeers[i - 1].flags = 0;
    for (size_t i = array_count(manager->cfApiPeers); i > 0; i--) manager->cfApiPeers[i - 1].flags = 0;
    manager->backupPeersAdded = 0;
}

// peer connected but can't be used, don't pick it again until the peer list is replenished
static void _BRPeerManagerPeerRejected(BRPeerManager *manager, BRPeer *peer)
{
    _BRPeerManagerApiPeerFailed(manager, peer);

    for (size_t i = array_count(manager->peers); i > 0; i--) {
        if (BRPeerEq(&manager->peers[i - 1], peer)) array_rm(manager->peers, i - 1);
    }

    BRPeerDisconnect(peer);
}

static void _BRPeerManagerPeerMisbehavin(BRPeerManager *manager, BRPeer *peer)
{
    _BRPeerManagerApiPeerFailed(manager, peer);

    for (size_t i = array_count(manager->peers); i > 0; i--) {
        if (BRPeerEq(&manager->peers[i - 1], peer)) array_rm(manager->peers, i - 1);
    }

    if (++manager->misbehavinCount >= 10) { // clear out stored peers so we get a fresh list from DNS for next connect
        manager->misbehavinCount = 0;
        array_clear(manager->peers);
        manager->backupPeersAdded = 0;
    }

    BRPeerDisconnect(peer);
}

static void _BRPeerManagerSyncStopped(BRPeerManager *manager)
{
    manager->syncStartHeight = 0;

    if (manager->downloadPeer) {
        // don't cancel timeout if there's a pending tx publish callback
        for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
            if (manager->publishedTx[i - 1].callback != NULL) return;
        }

        BRPeerScheduleDisconnect(manager->downloadPeer, -1); // cancel sync timeout
    }
}

// adds transaction to list of tx to be published, along with any unconfirmed inputs
static void _BRPeerManagerAddTxToPublishList(BRPeerManager *manager, BRTransaction *tx, void *info,
                                             void (*callback)(void *, int))
{
    if (tx && tx->blockHeight == TX_UNCONFIRMED) {
        for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
            if (BRTransactionEq(manager->publishedTx[i - 1].tx, tx)) return;
        }

        array_add(manager->publishedTx, ((BRPublishedTx) { tx, info, callback }));
        array_add(manager->publishedTxHashes, tx->txHash);

        for (size_t i = 0; i < tx->inCount; i++) {
            _BRPeerManagerAddTxToPublishList(manager, BRWalletTransactionForHash(manager->wallet, tx->inputs[i].txHash),
                                             NULL, NULL);
        }
    }
}

static size_t _BRPeerManagerBlockLocators(BRPeerManager *manager, UInt256 locators[], size_t locatorsCount)
{
    // append 10 most recent block hashes, decending, then continue appending, doubling the step back each time,
    // finishing with the genesis block (top, -1, -2, -3, -4, -5, -6, -7, -8, -9, -11, -15, -23, -39, -71, -135, ..., 0)
    BRMerkleBlock *block = manager->lastBlock;
    int32_t step = 1, i = 0, j;

    while (block && block->height > 0) {
        if (locators && i < locatorsCount) locators[i] = block->blockHash;
        if (++i >= 10) step *= 2;

        for (j = 0; block && j < step; j++) {
            block = BRSetGet(manager->blocks, &block->prevBlock);
        }
    }

    if (locators && i < locatorsCount) locators[i] = genesis_block_hash(manager->params);
    return ++i;
}

static void _setApplyFreeBlock(void *info, void *block)
{
    BRMerkleBlockFree(block);
}

static void _BRPeerManagerLoadBloomFilter(BRPeerManager *manager, BRPeer *peer)
{
    // every time a new wallet address is added, the bloom filter has to be rebuilt, and each address is only used
    // for one transaction, so here we generate some spare addresses to avoid rebuilding the filter each time a
    // wallet transaction is encountered during the chain sync
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1);

    BRSetApply(manager->orphans, NULL, _setApplyFreeBlock);
    BRSetClear(manager->orphans); // clear out orphans that may have been received on an old filter
    manager->lastOrphan = NULL;
    manager->filterUpdateHeight = manager->lastBlock->height;

    size_t addrsCount = BRWalletAllAddrs(manager->wallet, NULL, 0);
    BRAddress *addrs = malloc(addrsCount*sizeof(*addrs));
    size_t utxosCount = BRWalletUTXOs(manager->wallet, NULL, 0);
    BRUTXO *utxos = malloc(utxosCount*sizeof(*utxos));
    uint32_t blockHeight = (manager->lastBlock->height > 100) ? manager->lastBlock->height - 100 : 0;
    size_t txCount = BRWalletTxUnconfirmedBefore(manager->wallet, NULL, 0, blockHeight);
    BRTransaction **transactions = malloc(txCount*sizeof(*transactions));
    BRBloomFilter *filter;

    assert(addrs != NULL);
    assert(utxos != NULL);
    assert(transactions != NULL);
    addrsCount = BRWalletAllAddrs(manager->wallet, addrs, addrsCount);
    utxosCount = BRWalletUTXOs(manager->wallet, utxos, utxosCount);
    txCount = BRWalletTxUnconfirmedBefore(manager->wallet, transactions, txCount, blockHeight);
    filter = BRBloomFilterNew(manager->fpRate, addrsCount + utxosCount + txCount + 100, (uint32_t)BRPeerHash(peer),
                              BLOOM_UPDATE_ALL); // BUG: XXX txCount not the same as number of spent wallet outputs

    for (size_t i = 0; i < addrsCount; i++) { // add addresses to watch for tx receiveing money to the wallet
        UInt160 hash = UINT160_ZERO;

        BRAddressHash160(&hash, addrs[i].s);

        if (! UInt160IsZero(hash) && ! BRBloomFilterContainsData(filter, hash.u8, sizeof(hash))) {
            BRBloomFilterInsertData(filter, hash.u8, sizeof(hash));
        }
    }

    free(addrs);

    for (size_t i = 0; i < utxosCount; i++) { // add UTXOs to watch for tx sending money from the wallet
        uint8_t o[sizeof(UInt256) + sizeof(uint32_t)];

        UInt256Set(o, utxos[i].hash);
        UInt32SetLE(&o[sizeof(UInt256)], utxos[i].n);
        if (! BRBloomFilterContainsData(filter, o, sizeof(o))) BRBloomFilterInsertData(filter, o, sizeof(o));
    }

    free(utxos);

    for (size_t i = 0; i < txCount; i++) { // also add TXOs spent within the last 100 blocks
        for (size_t j = 0; j < transactions[i]->inCount; j++) {
            BRTxInput *input = &transactions[i]->inputs[j];
            BRTransaction *tx = BRWalletTransactionForHash(manager->wallet, input->txHash);
            uint8_t o[sizeof(UInt256) + sizeof(uint32_t)];

            if (tx && input->index < tx->outCount &&
                BRWalletContainsAddress(manager->wallet, tx->outputs[input->index].address)) {
                UInt256Set(o, input->txHash);
                UInt32SetLE(&o[sizeof(UInt256)], input->index);
                if (! BRBloomFilterContainsData(filter, o, sizeof(o))) BRBloomFilterInsertData(filter, o,sizeof(o));
            }
        }
    }

    free(transactions);
    if (manager->bloomFilter) BRBloomFilterFree(manager->bloomFilter);
    manager->bloomFilter = filter;
    // TODO: XXX if already synced, recursively add inputs of unconfirmed receives

    uint8_t data[BRBloomFilterSerialize(filter, NULL, 0)];
    size_t len = BRBloomFilterSerialize(filter, data, sizeof(data));

    BRPeerSendFilterload(peer, data, len);
}

static void _updateFilterRerequestDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    free(info);

    if (success) {
        pthread_mutex_lock(&manager->lock);

        if ((peer->flags & PEER_FLAG_NEEDSUPDATE) == 0) {
            UInt256 locators[_BRPeerManagerBlockLocators(manager, NULL, 0)];
            size_t count = _BRPeerManagerBlockLocators(manager, locators, sizeof(locators)/sizeof(*locators));

            BRPeerSendGetblocks(peer, locators, count, UINT256_ZERO);
        }

        pthread_mutex_unlock(&manager->lock);
    }
}

static void _updateFilterLoadDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRPeerCallbackInfo *peerInfo;

    free(info);

    if (success) {
        pthread_mutex_lock(&manager->lock);
        BRPeerSetNeedsFilterUpdate(peer, 0);
        peer->flags &= ~PEER_FLAG_NEEDSUPDATE;

        if (manager->lastBlock->height < manager->estimatedHeight) { // if syncing, rerequest blocks
            peerInfo = calloc(1, sizeof(*peerInfo));
            assert(peerInfo != NULL);
            peerInfo->peer = peer;
            peerInfo->manager = manager;
            BRPeerRerequestBlocks(manager->downloadPeer, manager->lastBlock->blockHash);
            BRPeerSendPing(manager->downloadPeer, peerInfo, _updateFilterRerequestDone);
        }
        else BRPeerSendMempool(peer, NULL, 0, NULL, NULL); // if not syncing, request mempool

        pthread_mutex_unlock(&manager->lock);
    }
}


// === PRIVACY SHIELD (dual-peer cross-validation) implementation ===

// Load a bloom filter specifically for the verification peer. Uses the same wallet data
// but a different tweak (derived from the verify peer's hash), producing a different set
// of false positives. The real wallet addresses match in both filters; the false positives diverge.
// Neither peer can determine which matches are real by looking at its own filter alone.
// Called with manager->lock held.
static void _BRPeerManagerLoadVerifyBloomFilter(BRPeerManager *manager)
{
    BRPeer *peer = manager->verifyPeer;
    if (!peer) return;

    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1);

    size_t addrsCount = BRWalletAllAddrs(manager->wallet, NULL, 0);
    BRAddress *addrs = malloc(addrsCount * sizeof(*addrs));
    size_t utxosCount = BRWalletUTXOs(manager->wallet, NULL, 0);
    BRUTXO *utxos = malloc(utxosCount * sizeof(*utxos));
    uint32_t blockHeight = (manager->lastBlock->height > 100) ? manager->lastBlock->height - 100 : 0;
    size_t txCount = BRWalletTxUnconfirmedBefore(manager->wallet, NULL, 0, blockHeight);
    BRTransaction **transactions = malloc(txCount * sizeof(*transactions));

    assert(addrs != NULL);
    assert(utxos != NULL);
    assert(transactions != NULL);
    addrsCount = BRWalletAllAddrs(manager->wallet, addrs, addrsCount);
    utxosCount = BRWalletUTXOs(manager->wallet, utxos, utxosCount);
    txCount = BRWalletTxUnconfirmedBefore(manager->wallet, transactions, txCount, blockHeight);

    // Different tweak from BRPeerHash(verifyPeer) produces different false positive set
    BRBloomFilter *filter = BRBloomFilterNew(manager->fpRate,
                                              addrsCount + utxosCount + txCount + 100,
                                              (uint32_t)BRPeerHash(peer), BLOOM_UPDATE_ALL);

    for (size_t i = 0; i < addrsCount; i++) {
        UInt160 hash = UINT160_ZERO;
        BRAddressHash160(&hash, addrs[i].s);
        if (!UInt160IsZero(hash) && !BRBloomFilterContainsData(filter, hash.u8, sizeof(hash))) {
            BRBloomFilterInsertData(filter, hash.u8, sizeof(hash));
        }
    }
    free(addrs);

    for (size_t i = 0; i < utxosCount; i++) {
        uint8_t o[sizeof(UInt256) + sizeof(uint32_t)];
        UInt256Set(o, utxos[i].hash);
        UInt32SetLE(&o[sizeof(UInt256)], utxos[i].n);
        if (!BRBloomFilterContainsData(filter, o, sizeof(o))) BRBloomFilterInsertData(filter, o, sizeof(o));
    }
    free(utxos);

    for (size_t i = 0; i < txCount; i++) {
        for (size_t j = 0; j < transactions[i]->inCount; j++) {
            BRTxInput *input = &transactions[i]->inputs[j];
            BRTransaction *tx = BRWalletTransactionForHash(manager->wallet, input->txHash);
            uint8_t o[sizeof(UInt256) + sizeof(uint32_t)];
            if (tx && input->index < tx->outCount &&
                BRWalletContainsAddress(manager->wallet, tx->outputs[input->index].address)) {
                UInt256Set(o, input->txHash);
                UInt32SetLE(&o[sizeof(UInt256)], input->index);
                if (!BRBloomFilterContainsData(filter, o, sizeof(o))) BRBloomFilterInsertData(filter, o, sizeof(o));
            }
        }
    }
    free(transactions);

    if (manager->verifyBloomFilter) BRBloomFilterFree(manager->verifyBloomFilter);
    manager->verifyBloomFilter = filter;

    uint8_t data[BRBloomFilterSerialize(filter, NULL, 0)];
    size_t len = BRBloomFilterSerialize(filter, data, sizeof(data));
    BRPeerSendFilterload(peer, data, len);
}


static void _updateFilterPingDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRPeerCallbackInfo *peerInfo;

    if (success) {
        pthread_mutex_lock(&manager->lock);
        peer_log(peer, "updating filter with newly created wallet addresses");
        if (manager->bloomFilter) BRBloomFilterFree(manager->bloomFilter);
        manager->bloomFilter = NULL;

        if (manager->lastBlock->height < manager->estimatedHeight) { // if we're syncing, only update download peer
            if (manager->downloadPeer && ! BWPeerCompactFilterMode(manager->downloadPeer)) {
                _BRPeerManagerLoadBloomFilter(manager, manager->downloadPeer);
                BRPeerSendPing(manager->downloadPeer, info, _updateFilterLoadDone); // wait for pong so filter is loaded

                // Also reload the verify peer's filter if privacy shield is active
                if (manager->privacyShieldRunning && manager->verifyPeer) {
                    _BRPeerManagerLoadVerifyBloomFilter(manager);
                }
            }
            else free(info);
        }
        else {
            free(info);

            for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
                if (BRPeerConnectStatus(manager->connectedPeers[i - 1]) != BRPeerStatusConnected) continue;
                if (BWPeerCompactFilterMode(manager->connectedPeers[i - 1])) continue; // no bloom filter to update
                peerInfo = calloc(1, sizeof(*peerInfo));
                assert(peerInfo != NULL);
                peerInfo->peer = manager->connectedPeers[i - 1];
                peerInfo->manager = manager;
                _BRPeerManagerLoadBloomFilter(manager, peerInfo->peer);
                BRPeerSendPing(peerInfo->peer, peerInfo, _updateFilterLoadDone); // wait for pong so filter is loaded
            }
        }

         pthread_mutex_unlock(&manager->lock);
    }
    else free(info);
}

static void _BRPeerManagerUpdateFilter(BRPeerManager *manager)
{
    BRPeerCallbackInfo *info;

    if (_BWPeerManagerCompactFilterActive(manager)) return; // compact filters match new addresses locally

    if (manager->downloadPeer && (manager->downloadPeer->flags & PEER_FLAG_NEEDSUPDATE) == 0) {
        BRPeerSetNeedsFilterUpdate(manager->downloadPeer, 1);
        manager->downloadPeer->flags |= PEER_FLAG_NEEDSUPDATE;
        peer_log(manager->downloadPeer, "filter update needed, waiting for pong");
        info = calloc(1, sizeof(*info));
        assert(info != NULL);
        info->peer = manager->downloadPeer;
        info->manager = manager;
        // wait for pong so we're sure to include any tx already sent by the peer in the updated filter
        BRPeerSendPing(manager->downloadPeer, info, _updateFilterPingDone);
    }
}

static void _BRPeerManagerUpdateTx(BRPeerManager *manager, const UInt256 txHashes[], size_t txCount,
                                   uint32_t blockHeight, uint32_t timestamp)
{
    if (blockHeight != TX_UNCONFIRMED) { // remove confirmed tx from publish list and relay counts
        for (size_t i = 0; i < txCount; i++) {
            for (size_t j = array_count(manager->publishedTx); j > 0; j--) {
                BRTransaction *tx = manager->publishedTx[j - 1].tx;

                if (! UInt256Eq(txHashes[i], tx->txHash)) continue;
                array_rm(manager->publishedTx, j - 1);
                array_rm(manager->publishedTxHashes, j - 1);
                if (! BRWalletTransactionForHash(manager->wallet, tx->txHash)) BRTransactionFree(tx);
            }

            for (size_t j = array_count(manager->txRelays); j > 0; j--) {
                if (! UInt256Eq(txHashes[i], manager->txRelays[j - 1].txHash)) continue;
                array_free(manager->txRelays[j - 1].peers);
                array_rm(manager->txRelays, j - 1);
            }
        }
    }

    BRWalletUpdateTransactions(manager->wallet, txHashes, txCount, blockHeight, timestamp);
}

// unconfirmed transactions that aren't in the mempools of any of connected peers have likely dropped off the network
static void _requestUnrelayedTxGetdataDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    int isPublishing;
    size_t count = 0;

    free(info);
    pthread_mutex_lock(&manager->lock);
    if (success) peer->flags |= PEER_FLAG_SYNCED;

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        peer = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(peer) == BRPeerStatusConnected) count++;
        if ((peer->flags & PEER_FLAG_SYNCED) != 0) continue;
        count = 0;
        break;
    }

    // don't remove transactions until we're connected to maxConnectCount peers, and all peers have finished
    // relaying their mempools
    if (count >= manager->maxConnectCount) {
        UInt256 hash;
        size_t txCount = BRWalletTxUnconfirmedBefore(manager->wallet, NULL, 0, TX_UNCONFIRMED);
        BRTransaction *tx[(txCount*sizeof(BRTransaction *) <= 0x1000) ? txCount : 0x1000/sizeof(BRTransaction *)];

        txCount = BRWalletTxUnconfirmedBefore(manager->wallet, tx, sizeof(tx)/sizeof(*tx), TX_UNCONFIRMED);

        for (size_t i = txCount; i > 0; i--) {
            hash = tx[i - 1]->txHash;
            isPublishing = 0;

            for (size_t j = array_count(manager->publishedTx); ! isPublishing && j > 0; j--) {
                if (BRTransactionEq(manager->publishedTx[j - 1].tx, tx[i - 1]) &&
                    manager->publishedTx[j - 1].callback != NULL) isPublishing = 1;
            }

            if (! isPublishing && _BRTxPeerListCount(manager->txRelays, hash) == 0 &&
                _BRTxPeerListCount(manager->txRequests, hash) == 0) {
                peer_log(peer, "removing tx unconfirmed at: %d, txHash: %s", manager->lastBlock->height, u256hex(hash));
                assert(tx[i - 1]->blockHeight == TX_UNCONFIRMED);
                BRWalletRemoveTransaction(manager->wallet, hash);
            }
            else if (! isPublishing && _BRTxPeerListCount(manager->txRelays, hash) < manager->maxConnectCount) {
                // set timestamp 0 to mark as unverified
                _BRPeerManagerUpdateTx(manager, &hash, 1, TX_UNCONFIRMED, 0);
            }
        }
    }

    pthread_mutex_unlock(&manager->lock);
}

static void _BRPeerManagerRequestUnrelayedTx(BRPeerManager *manager, BRPeer *peer)
{
    BRPeerCallbackInfo *info;
    size_t hashCount = 0, txCount = BRWalletTxUnconfirmedBefore(manager->wallet, NULL, 0, TX_UNCONFIRMED);
    BRTransaction *tx[txCount];
    UInt256 txHashes[txCount];

    txCount = BRWalletTxUnconfirmedBefore(manager->wallet, tx, txCount, TX_UNCONFIRMED);

    for (size_t i = 0; i < txCount; i++) {
        if (! _BRTxPeerListHasPeer(manager->txRelays, tx[i]->txHash, peer) &&
            ! _BRTxPeerListHasPeer(manager->txRequests, tx[i]->txHash, peer)) {
            txHashes[hashCount++] = tx[i]->txHash;
            _BRTxPeerListAddPeer(&manager->txRequests, tx[i]->txHash, peer);
        }
    }

    if (hashCount > 0) {
        BRPeerSendGetdata(peer, txHashes, hashCount, NULL, 0);

        if ((peer->flags & PEER_FLAG_SYNCED) == 0) {
            info = calloc(1, sizeof(*info));
            assert(info != NULL);
            info->peer = peer;
            info->manager = manager;
            BRPeerSendPing(peer, info, _requestUnrelayedTxGetdataDone);
        }
    }
    else peer->flags |= PEER_FLAG_SYNCED;
}

static void _BRPeerManagerPublishPendingTx(BRPeerManager *manager, BRPeer *peer)
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (manager->publishedTx[i - 1].callback == NULL) continue;
        BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // schedule publish timeout
        break;
    }

    BRPeerSendInv(peer, manager->publishedTxHashes, array_count(manager->publishedTxHashes));
}

// Once no publish callbacks are pending, cancels the publish timeout that _BRPeerManagerPublishPendingTx() scheduled
// on every peer the tx was sent to, not just the peer that relayed it back. Leaves the downloadPeer's sync timeout
// and the privacy-shield verifyPeer timeout alone.
static void _BRPeerManagerCancelPublishTimeouts(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (manager->publishedTx[i - 1].callback != NULL) return; // still waiting on a publish
    }

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];

        if (p == manager->verifyPeer) continue;
        if (manager->syncStartHeight > 0 && p == manager->downloadPeer) continue;
        BRPeerScheduleDisconnect(p, -1);
    }
}

static int _BWPeerManagerIsBanned(BRPeerManager *manager, const BRPeer *peer);

// marks which of count peers to keep once synced: the download peer, then peers that serve compact filters when
// preferCf is set (they agree on recent filter headers), then the lowest ping. returns how many are kept
size_t BWPeerManagerIdlePeersToKeep(size_t count, const int isCf[], const double pingTime[], size_t downloadIndex,
                                    int preferCf, size_t keepMax, int keep[])
{
    size_t kept = 0;

    for (size_t i = 0; i < count; i++) keep[i] = 0;
    if (downloadIndex < count && kept < keepMax) keep[downloadIndex] = 1, kept++;

    for (int pass = (preferCf) ? 0 : 1; pass < 2; pass++) {
        while (kept < keepMax) {
            size_t best = SIZE_MAX;

            for (size_t i = 0; i < count; i++) {
                if (keep[i] || (pass == 0 && ! isCf[i])) continue;
                if (best == SIZE_MAX || pingTime[i] < pingTime[best]) best = i;
            }

            if (best == SIZE_MAX) break;
            keep[best] = 1, kept++;
        }
    }

    return kept;
}

// once synced, keep BW_PEER_IDLE_CONNECTIONS peers and disconnect the rest. each disconnected peer's thread exits.
// every connected peer relays every new mempool transaction in compact filter mode (there's no bloom filter), so idle
// peers cost the app bandwidth, CPU and memory. the full count comes back when the next sync starts
// (BRPeerManagerConnect)
static void _BWPeerManagerRetireIdlePeers(BRPeerManager *manager)
{
    size_t n = 0, downloadIndex = SIZE_MAX, idle = BW_PEER_IDLE_CONNECTIONS;
    BRPeer *peers[PEER_MAX_CONNECTIONS];
    int isCf[PEER_MAX_CONNECTIONS], keep[PEER_MAX_CONNECTIONS];
    double pingTime[PEER_MAX_CONNECTIONS];

    if (manager->maxConnectCount == 0 || manager->syncConnectCount <= (int)idle) return; // disconnecting, fixed peer
    if (manager->verifyPeer) return; // privacy shield still cross-checking

    for (size_t i = array_count(manager->publishedTx); i > 0; i--) { // a send is waiting for peers to relay it back
        if (manager->publishedTx[i - 1].callback != NULL) return;
    }

    manager->maxConnectCount = (int)idle;

    for (size_t i = 0; i < array_count(manager->connectedPeers) && n < PEER_MAX_CONNECTIONS; i++) {
        BRPeer *p = manager->connectedPeers[i];

        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (p == manager->downloadPeer) downloadIndex = n;
        isCf[n] = (BWPeerCompactFilterMode(p) && (p->services & BW_SERVICES_NODE_COMPACT_FILTERS) != 0 &&
                   ! _BWPeerManagerIsBanned(manager, p));
        pingTime[n] = BRPeerPingTime(p);
        peers[n++] = p;
    }

    if (n <= idle) return;
    BWPeerManagerIdlePeersToKeep(n, isCf, pingTime, downloadIndex, _BWPeerManagerCompactFilterActive(manager),
                                 idle, keep);

    for (size_t i = 0; i < n; i++) {
        if (keep[i]) continue;
        peer_log(peers[i], "synced, retiring idle connection (keeping %zu)", idle);
        peers[i]->flags |= PEER_FLAG_RETIRED;
        BRPeerDisconnect(peers[i]);
    }
}

static void _mempoolDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    int syncFinished = 0;

    free(info);

    if (success) {
        peer_log(peer, "mempool request finished");
        pthread_mutex_lock(&manager->lock);
        if (manager->syncStartHeight > 0) {
            peer_log(peer, "sync succeeded");
            syncFinished = 1;
            _BRPeerManagerSyncStopped(manager);
            _BWPeerManagerRetireIdlePeers(manager);
        }

        _BRPeerManagerRequestUnrelayedTx(manager, peer);
        BRPeerSendGetaddr(peer); // request a list of other bitcoin peers
        pthread_mutex_unlock(&manager->lock);
        if (manager->txStatusUpdate) manager->txStatusUpdate(manager->info);
        if (syncFinished && manager->syncStopped) manager->syncStopped(manager->info, 0);
    }
    else peer_log(peer, "mempool request failed");
}

static void _loadBloomFilterDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    pthread_mutex_lock(&manager->lock);

    if (success) {
        BRPeerSendMempool(peer, manager->publishedTxHashes, array_count(manager->publishedTxHashes), info,
                          _mempoolDone);
        pthread_mutex_unlock(&manager->lock);
    }
    else {
        free(info);

        if (peer == manager->downloadPeer) {
            peer_log(peer, "sync succeeded");
            _BRPeerManagerSyncStopped(manager);
            pthread_mutex_unlock(&manager->lock);
            if (manager->syncStopped) manager->syncStopped(manager->info, 0);
        }
        else pthread_mutex_unlock(&manager->lock);
    }
}

static void _BRPeerManagerLoadMempools(BRPeerManager *manager)
{
    // after syncing, load filters and get mempools from other peers
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *peer = manager->connectedPeers[i - 1];
        BRPeerCallbackInfo *info;

        if (BRPeerConnectStatus(peer) != BRPeerStatusConnected) continue;
        info = calloc(1, sizeof(*info));
        assert(info != NULL);
        info->peer = peer;
        info->manager = manager;

        if (_BWPeerManagerCompactFilterActive(manager) || BWPeerCompactFilterMode(peer)) {
            // no bloom filter, and nodes disconnect peers that send "mempool" without one. unconfirmed wallet
            // transactions arrive through the inv messages a compact filter peer relays. the ping completes the
            // same way a mempool request does
            _BRPeerManagerPublishPendingTx(manager, peer);
            BRPeerSendPing(peer, info, _mempoolDone);
        }
        else if (peer != manager->downloadPeer || manager->fpRate > BLOOM_REDUCED_FALSEPOSITIVE_RATE*5.0) {
            _BRPeerManagerLoadBloomFilter(manager, peer);
            _BRPeerManagerPublishPendingTx(manager, peer);
            BRPeerSendPing(peer, info, _loadBloomFilterDone); // load mempool after updating bloomfilter
        }
        else BRPeerSendMempool(peer, manager->publishedTxHashes, array_count(manager->publishedTxHashes), info,
                               _mempoolDone);
    }
}

// returns a UINT128_ZERO terminated array of addresses for hostname that must be freed, or NULL if lookup failed
static UInt128 *_addressLookup(const char *hostname)
{
    struct addrinfo *servinfo, *p;
    UInt128 *addrList = NULL;
    size_t count = 0, i = 0;

    if (getaddrinfo(hostname, NULL, NULL, &servinfo) == 0) {
        for (p = servinfo; p != NULL; p = p->ai_next) count++;
        if (count > 0) addrList = calloc(count + 1, sizeof(*addrList));
        assert(addrList != NULL || count == 0);

        for (p = servinfo; p != NULL; p = p->ai_next) {
            if (p->ai_family == AF_INET) {
                addrList[i].u16[5] = 0xffff;
                addrList[i].u32[3] = ((struct sockaddr_in *)p->ai_addr)->sin_addr.s_addr;
                i++;
            }
            else if (p->ai_family == AF_INET6) {
                addrList[i++] = *(UInt128 *)&((struct sockaddr_in6 *)p->ai_addr)->sin6_addr;
            }
        }

        freeaddrinfo(servinfo);
    }

    return addrList;
}

static void *_findPeersThreadRoutine(void *arg)
{
    BRPeerManager *manager = ((BRFindPeersInfo *)arg)->manager;
    uint64_t services = ((BRFindPeersInfo *)arg)->services;
    UInt128 *addrList, *addr;
    time_t now = time(NULL), age;

    pthread_cleanup_push(manager->threadCleanup, manager->info);
    addrList = _addressLookup(((BRFindPeersInfo *)arg)->hostname);
    free(arg);
    pthread_mutex_lock(&manager->lock);

    for (addr = addrList; addr && ! UInt128IsZero(*addr); addr++) {
        age = 24*60*60 + BRRand(2*24*60*60); // add between 1 and 3 days
        array_add(manager->peers, ((BRPeer) { *addr, manager->params->standardPort, services, now - age, 0 }));
    }

    manager->dnsThreadCount--;
    pthread_mutex_unlock(&manager->lock);
    if (addrList) free(addrList);
    pthread_cleanup_pop(1);
    return NULL;
}

// DNS peer discovery
static void _BRPeerManagerFindPeers(BRPeerManager *manager)
{
    uint64_t services = SERVICES_NODE_NETWORK | SERVICES_NODE_BLOOM | manager->params->services;
    time_t now = time(NULL);
    struct timespec ts;
    pthread_t thread;
    pthread_attr_t attr;
    UInt128 *addr, *addrList;
    BRFindPeersInfo *info;

    if (! UInt128IsZero(manager->fixedPeer.address)) {
        array_set_count(manager->peers, 1);
        manager->peers[0] = manager->fixedPeer;
        manager->peers[0].services = services;
        manager->peers[0].timestamp = now;
    }
    else {
        for (size_t i = 1; manager->params->dnsSeeds[i]; i++) {
            info = calloc(1, sizeof(BRFindPeersInfo));
            assert(info != NULL);
            info->manager = manager;
            info->hostname = manager->params->dnsSeeds[i];
            info->services = services;
            if (pthread_attr_init(&attr) == 0 && pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0 &&
                pthread_create(&thread, &attr, _findPeersThreadRoutine, info) == 0) manager->dnsThreadCount++;
        }

        for (addr = addrList = _addressLookup(manager->params->dnsSeeds[0]); addr && ! UInt128IsZero(*addr); addr++) {
            array_add(manager->peers, ((BRPeer) { *addr, manager->params->standardPort, services, now, 0 }));
        }

        if (addrList) free(addrList);
        ts.tv_sec = 0;
        ts.tv_nsec = 1;

        do {
            pthread_mutex_unlock(&manager->lock);
            nanosleep(&ts, NULL); // pthread_yield() isn't POSIX standard :(
            pthread_mutex_lock(&manager->lock);
        } while (manager->dnsThreadCount > 0 && array_count(manager->peers) < PEER_MAX_CONNECTIONS);

        qsort(manager->peers, array_count(manager->peers), sizeof(*manager->peers), _peerTimestampCompare);
    }
}

// Puts the hardcoded peers at the front of the peer list. They're the backup for when the api (BRPeerManagerSetApiPeers)
// is unavailable or its peers don't work, and normally fill the connections reserved for non-api peers.
static void _BRPeerManagerAddBackupPeers(BRPeerManager *manager)
{
    uint64_t services = SERVICES_NODE_NETWORK | SERVICES_NODE_BLOOM | manager->params->services;
    time_t now = time(NULL);
    size_t added = 0;
    const char * const *hardcodedIPs = manager->params->backupPeers; // see BRMainNetBackupPeers

    for (size_t i = 0; hardcodedIPs && hardcodedIPs[i] != NULL; i++) {
        UInt128 peerAddr = UINT128_ZERO;
        struct in6_addr v6addr;
        struct in_addr v4addr;

        if (inet_pton(AF_INET6, hardcodedIPs[i], &v6addr) == 1) {
            memcpy(&peerAddr.u8[0], &v6addr.s6_addr[0], 16);
        }
        else if (inet_pton(AF_INET, hardcodedIPs[i], &v4addr) == 1) { // map IPv4 to IPv6 format ::ffff:ipv4
            peerAddr.u16[5] = 0xffff;
            peerAddr.u32[3] = v4addr.s_addr;
        }
        else {
            manager_log("Invalid hardcoded IP address format: %s", hardcodedIPs[i]);
            continue; // Skip this entry
        }

        BRPeer peer = { peerAddr, manager->params->standardPort, services, now, 0 };

        for (size_t j = array_count(manager->peers); j > 0; j--) { // replace any saved or gossiped entry
            if (BRPeerEq(&manager->peers[j - 1], &peer)) array_rm(manager->peers, j - 1);
        }

        // BRPeerManagerConnect() only considers the first peers in the list, so don't add these behind older ones
        array_insert(manager->peers, added, peer);
        added++;
    }

    manager->backupPeersAdded = 1;
    manager_log("added %zu hardcoded peer(s)", added);
}

// peer discovery V2, api peers aren't part of the peer list, see BRPeerManagerConnect()
static void _BRPeerManagerFindPeersV2(BRPeerManager *manager)
{
    uint64_t services = SERVICES_NODE_NETWORK | SERVICES_NODE_BLOOM | manager->params->services;
    time_t now = time(NULL);

    // A user-selected trusted node (BRPeerManagerSetFixedPeer) pins the sync to exactly
    // that peer: make it the only entry in the peer list and skip hardcoded/DNS discovery,
    // otherwise BRPeerManagerConnect() picks a random hardcoded peer and the fixed peer is
    // never actually used. Mirrors the fixedPeer branch in _BRPeerManagerFindPeers().
    if (! UInt128IsZero(manager->fixedPeer.address)) {
        array_set_count(manager->peers, 1);
        manager->peers[0] = manager->fixedPeer;
        manager->peers[0].services = services;
        manager->peers[0].timestamp = now;
        // Syncing through a single trusted node: use the looser trusted bloom filter
        // false-positive rate so that node can't tell which addresses are actually ours.
        // The adaptive fpRate tightening in _peerRelayedBlock() is skipped while a fixed
        // peer is set, so this rate holds for the whole fixed-peer sync.
        manager->fpRate = BLOOM_TRUSTED_FALSEPOSITIVE_RATE;
        manager_log("using fixed peer, skipping peer discovery (fpRate %f)", manager->fpRate);
        return;
    }

    // Not in fixed-peer mode: this is a mainnet V2 discovery for a (re)started sync, so
    // reset the bloom filter false-positive rate to the default. From here _peerRelayedBlock()
    // adapts it downward as blocks arrive, as before.
    manager->fpRate = BLOOM_DEFAULT_FALSEPOSITIVE_RATE;

    _BRPeerManagerAddBackupPeers(manager);
}

// Free a privacy block record's internal storage
static void _privacyBlockRecordFree(BRPrivacyBlockRecord *rec)
{
    if (rec->txHashes) free(rec->txHashes);
    rec->txHashes = NULL;
    rec->txCount = 0;
}

// Clear the entire privacy block buffer. Caller must hold manager->privacyLock.
static void _privacyBlockBufferClear(BRPeerManager *manager)
{
    for (size_t i = 0; i < manager->privacyBlockBufCount; i++) {
        _privacyBlockRecordFree(&manager->privacyBlockBuffer[i]);
    }
    manager->privacyBlockBufCount = 0;
}

// Find a record in the privacy buffer by block hash. Returns index or SIZE_MAX if not found.
// Caller must hold manager->privacyLock.
static size_t _privacyBlockBufferFind(BRPeerManager *manager, UInt256 blockHash)
{
    for (size_t i = 0; i < manager->privacyBlockBufCount; i++) {
        if (UInt256Eq(manager->privacyBlockBuffer[i].blockHash, blockHash)) return i;
    }
    return SIZE_MAX;
}

// Store a block's tx hashes from the verification peer into the privacy buffer.
// Caller must hold manager->privacyLock.
static void _privacyBlockBufferAdd(BRPeerManager *manager, UInt256 blockHash, uint32_t height,
                                   const UInt256 txHashes[], size_t txCount)
{
    // Evict oldest if full
    if (manager->privacyBlockBufCount >= PRIVACY_BLOCK_BUFFER_CAP) {
        _privacyBlockRecordFree(&manager->privacyBlockBuffer[0]);
        memmove(&manager->privacyBlockBuffer[0], &manager->privacyBlockBuffer[1],
                (manager->privacyBlockBufCount - 1) * sizeof(BRPrivacyBlockRecord));
        manager->privacyBlockBufCount--;
    }

    BRPrivacyBlockRecord *rec = &manager->privacyBlockBuffer[manager->privacyBlockBufCount];
    rec->blockHash = blockHash;
    rec->blockHeight = height;
    rec->txCount = txCount;
    rec->txHashes = NULL;

    if (txCount > 0) {
        rec->txHashes = malloc(txCount * sizeof(UInt256));
        assert(rec->txHashes != NULL);
        memcpy(rec->txHashes, txHashes, txCount * sizeof(UInt256));
    }

    manager->privacyBlockBufCount++;
}

// Cross-validate: given a block processed by the primary download peer, compare its tx hashes
// against what the verification peer reported for the same block.
// Detects two threats:
//   1) Primary peer omitted a wallet tx that the verify peer included (primary is lying)
//   2) Verify peer omitted a wallet tx that the primary peer included (verify peer is lying)
// Returns 1 if cross-validation passed (or no verify data available yet), 0 if a peer lied.
// Called with manager->lock held. Acquires manager->privacyLock internally.
static int _privacyCrossValidateBlock(BRPeerManager *manager, UInt256 blockHash,
                                      const UInt256 primaryTxHashes[], size_t primaryTxCount)
{
    if (!manager->privacyShieldRunning || !manager->verifyPeer) return 1;

    pthread_mutex_lock(&manager->privacyLock);
    size_t idx = _privacyBlockBufferFind(manager, blockHash);

    if (idx == SIZE_MAX) {
        // Verify peer hasn't delivered this block yet — can't cross-validate.
        // This is normal during sync; the verify peer may be slightly behind.
        pthread_mutex_unlock(&manager->privacyLock);
        return 1;
    }

    BRPrivacyBlockRecord *verifyRec = &manager->privacyBlockBuffer[idx];
    int result = 1;

    // Check: did the primary peer omit any wallet tx that the verify peer included?
    for (size_t i = 0; i < verifyRec->txCount; i++) {
        if (!BRWalletTransactionForHash(manager->wallet, verifyRec->txHashes[i])) continue; // FP from verify filter

        // This is a real wallet tx according to the verify peer. Was it in the primary set?
        int found = 0;
        for (size_t j = 0; j < primaryTxCount; j++) {
            if (UInt256Eq(primaryTxHashes[j], verifyRec->txHashes[i])) { found = 1; break; }
        }

        if (!found) {
            // Primary peer omitted a wallet transaction — lying by omission
            peer_log(manager->downloadPeer,
                     "PRIVACY: primary peer omitted wallet tx %s in block #%"PRIu32,
                     u256hex(verifyRec->txHashes[i]), verifyRec->blockHeight);
            manager->privacyOmissionCount++;

            if (manager->privacyOmissionCount >= PRIVACY_MAX_OMISSIONS) {
                peer_log(manager->downloadPeer,
                         "PRIVACY: primary peer exceeded omission threshold, disconnecting");
                result = 0;
            }
        }
    }

    // Check: did the verify peer omit any wallet tx that the primary peer included?
    for (size_t i = 0; i < primaryTxCount; i++) {
        if (!BRWalletTransactionForHash(manager->wallet, primaryTxHashes[i])) continue; // FP from primary filter

        // Real wallet tx from primary. Was it in the verify set?
        // Note: it might legitimately be absent if it didn't match the verify filter.
        // But wallet addresses are in BOTH filters (same data, different tweak doesn't affect
        // which addresses are inserted — only the hash function mapping changes, which affects
        // which non-address data produces false positives). So a real wallet tx MUST match both.
        int found = 0;
        for (size_t j = 0; j < verifyRec->txCount; j++) {
            if (UInt256Eq(verifyRec->txHashes[j], primaryTxHashes[i])) { found = 1; break; }
        }

        if (!found) {
            peer_log(manager->verifyPeer,
                     "PRIVACY: verify peer omitted wallet tx %s in block #%"PRIu32,
                     u256hex(primaryTxHashes[i]), verifyRec->blockHeight);
            manager->privacyOmissionCountAlt++;

            if (manager->privacyOmissionCountAlt >= PRIVACY_MAX_OMISSIONS) {
                peer_log(manager->verifyPeer,
                         "PRIVACY: verify peer exceeded omission threshold, disconnecting");
                // Disconnect the verify peer, not the primary — primary data was already used
                pthread_mutex_unlock(&manager->privacyLock);
                _BRPeerManagerPeerMisbehavin(manager, manager->verifyPeer);
                manager->verifyPeer = NULL;
                manager->privacyShieldRunning = 0;
                return 1; // primary data is still valid
            }
        }
    }

    // Clean up: remove the consumed verify record
    _privacyBlockRecordFree(verifyRec);
    if (idx < manager->privacyBlockBufCount - 1) {
        memmove(&manager->privacyBlockBuffer[idx], &manager->privacyBlockBuffer[idx + 1],
                (manager->privacyBlockBufCount - 1 - idx) * sizeof(BRPrivacyBlockRecord));
    }
    manager->privacyBlockBufCount--;

    pthread_mutex_unlock(&manager->privacyLock);

    if (!result) {
        // Primary peer was lying — disconnect it
        _BRPeerManagerPeerMisbehavin(manager, manager->downloadPeer);
    }

    return result;
}

// Start the privacy shield: assign a verification peer and send it a differently-tweaked filter.
// The verify peer downloads the same blocks as the primary, and we cross-compare.
// Called with manager->lock held.
static void _BRPeerManagerStartPrivacyShield(BRPeerManager *manager, BRPeer *verifyPeer)
{
    if (manager->privacyShieldRunning || !verifyPeer) return;
    if (verifyPeer == manager->downloadPeer) return;

    manager->verifyPeer = verifyPeer;
    manager->privacyShieldRunning = 1;
    manager->privacyOmissionCount = 0;
    manager->privacyOmissionCountAlt = 0;

    pthread_mutex_lock(&manager->privacyLock);
    _privacyBlockBufferClear(manager);
    pthread_mutex_unlock(&manager->privacyLock);

    peer_log(verifyPeer, "PRIVACY: assigned as verification peer");

    // Load a differently-tweaked bloom filter onto the verification peer
    _BRPeerManagerLoadVerifyBloomFilter(manager);
    BRPeerSetCurrentBlockHeight(verifyPeer, manager->lastBlock->height);

    // Send the same getblocks/getheaders request to the verify peer so it downloads the same blocks
    if (manager->lastBlock->height < manager->estimatedHeight) {
        UInt256 locators[_BRPeerManagerBlockLocators(manager, NULL, 0)];
        size_t count = _BRPeerManagerBlockLocators(manager, locators, sizeof(locators) / sizeof(*locators));

        BRPeerScheduleDisconnect(verifyPeer, PROTOCOL_TIMEOUT);

        if (manager->lastBlock->timestamp + 7 * 24 * 60 * 60 >= manager->earliestKeyTime) {
            BRPeerSendGetblocks(verifyPeer, locators, count, UINT256_ZERO);
        } else {
            BRPeerSendGetheaders(verifyPeer, locators, count, UINT256_ZERO);
        }
    }
}

// Stop the privacy shield. Safe to call even if not running. Called with manager->lock held.
static void _BRPeerManagerStopPrivacyShield(BRPeerManager *manager)
{
    if (!manager->privacyShieldRunning) return;

    manager_log("PRIVACY: stopping privacy shield");
    manager->privacyShieldRunning = 0;
    manager->verifyPeer = NULL;

    if (manager->verifyBloomFilter) {
        BRBloomFilterFree(manager->verifyBloomFilter);
        manager->verifyBloomFilter = NULL;
    }

    pthread_mutex_lock(&manager->privacyLock);
    _privacyBlockBufferClear(manager);
    pthread_mutex_unlock(&manager->privacyLock);
}

// ---- compact filter (BIP157) sync ----
//
// Past the bloom cutoff (earliestKeyTime minus one week) the main chain in manager->blocks only holds blocks checked
// for wallet transactions. In compact filter mode, headers past the cutoff wait in manager->cfHeaders until their
// filters are checked. Before any filter is trusted, its filter header is verified (following ltcsuite/neutrino):
//   1. checkpoints: getcfcheckpt from every connected compact filter peer, checked against the hardcoded filter
//      checkpoints in BRChainParams. peers that disagree are resolved (see 5 below)
//   2. intervals: each 1000-block interval from the one before the first unchecked block up to the last checkpoint
//      is fetched from one peer, and must chain from the checkpoint before it to the checkpoint at its end
//   3. recent: filter headers past the last checkpoint have no checkpoint, so they're fetched from at least 2 peers,
//      which must agree, and again for each new block at the tip
//   4. synced: filter headers are verified to the header tip
//   5. resolve: where peers' filter hashes differ, each peer's filter is fetched and must hash to what it claimed,
//      then the block is fetched and a filter missing any of its output scripts is wrong. if that doesn't settle it,
//      a strict majority does. peers found serving bad data are banned for the session
// A wallet created long ago has millions of blocks to check, so the work is done in windows: cfHeaders holds at most
// BW_CF_HEADER_WINDOW headers, and header download pauses while it's full. Each window's filter headers are verified
// from new checkpoints (1 and 2) up to the last checkpoint in it, which must agree with the filter header the window
// before ended at. Steps 3 and 4 run once the headers reach the chain tip.
// Everything here is called with manager->lock held.

#define BW_CF_RECENT_PEERS_MIN 2 // filter headers past the last checkpoint need this many peers to agree
#define BW_CF_RECENT_PEERS_MAX 3
#define BW_CF_HEADER_MARGIN    2016 // verified filter headers kept below lastBlock, also the deepest reorg followed
#define BW_CF_HEADER_WINDOW    50000 // most headers waiting in cfHeaders, a 60-75 MB sync peak with their filter headers

static uint32_t _BWCfIntervalStart(uint32_t k);
static void _BWCfScan(BRPeerManager *manager);
static const UInt256 *_BWCfFilterHeaderAt(BRPeerManager *manager, uint32_t height);
static void _BWCfFiltersClear(BRPeerManager *manager);
static void _BWCfFlushWarning(BRPeerManager *manager, const char *warning);
static void _BRPeerManagerNotifyIntegrityWarning(BRPeerManager *manager, const char *warning);

static void _BWCfResponsesFree(BWCfResponse **responses)
{
    for (size_t i = array_count(*responses); i > 0; i--) free((*responses)[i - 1].hashes);
    array_clear(*responses);
}

static void _BWCfResolveClear(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->cfResolveFilters); i > 0; i--) free(manager->cfResolveFilters[i - 1]);
    array_clear(manager->cfResolveFilters);
    array_clear(manager->cfResolveFilterLens);
    _BWCfResponsesFree(&manager->cfResolve);
    manager->cfResolveHeight = 0;
    manager->cfResolveBlockPeer = NULL;
}

static void _BWCfIntervalsClear(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->cfIntervals); i > 0; i--) free(manager->cfIntervals[i - 1]);
    array_clear(manager->cfIntervals);
    array_clear(manager->cfIntervalPeers);
}

// forgets everything verified, keeps the pending headers. the next progress call starts again from checkpoints
static void _BWCfRestart(BRPeerManager *manager)
{
    _BWCfResponsesFree(&manager->cfCheckptResponses);
    _BWCfResponsesFree(&manager->cfResponses);
    _BWCfResolveClear(manager);
    _BWCfIntervalsClear(manager);
    array_clear(manager->cfCheckpoints);
    array_clear(manager->cfFilterHeaders);
    manager->cfCheckptHeight = 0;
    manager->cfFilterBase = 0;
    manager->cfTrustedHeight = 0;
    manager->cfRequest = BW_CF_REQUEST_NONE;
    manager->cfPhase = BW_CF_IDLE;
    _BWCfFiltersClear(manager); // blocks already queued in cfReady were checked, they stay
    manager->cfScanHeight = 0;
}

// drops all compact filter sync state, used when compact filters stop being used or the chain is rescanned
static void _BWPeerManagerCompactFilterReset(BRPeerManager *manager)
{
    _BWCfRestart(manager);
    for (size_t i = array_count(manager->cfHeaders); i > 0; i--) BRMerkleBlockFree(manager->cfHeaders[i - 1]);
    array_clear(manager->cfHeaders);
    for (size_t i = array_count(manager->cfFork); i > 0; i--) BRMerkleBlockFree(manager->cfFork[i - 1]);
    array_clear(manager->cfFork);
    for (size_t i = array_count(manager->cfReady); i > 0; i--) BRMerkleBlockFree(manager->cfReady[i - 1]);
    array_clear(manager->cfReady);
    manager->cfWatchStale = 1;
    manager->cfHeadersPaused = 0;
}

static BRMerkleBlock *_BWCfTip(BRPeerManager *manager)
{
    size_t n = array_count(manager->cfHeaders);

    return (n > 0) ? manager->cfHeaders[n - 1] : manager->lastBlock;
}

// main chain block or pending header at height, or NULL if it isn't known
static BRMerkleBlock *_BWCfBlockAtHeight(BRPeerManager *manager, uint32_t height)
{
    size_t n = array_count(manager->cfHeaders);
    BRMerkleBlock *b;

    if (n > 0 && height >= manager->cfHeaders[0]->height && height <= manager->cfHeaders[n - 1]->height) {
        return manager->cfHeaders[height - manager->cfHeaders[0]->height];
    }

    for (b = manager->lastBlock; b && b->height > height; b = BRSetGet(manager->blocks, &b->prevBlock));
    return (b && b->height == height) ? b : NULL;
}

static uint32_t _BWCfFilterTip(BRPeerManager *manager)
{
    size_t n = array_count(manager->cfFilterHeaders);

    return (n > 0) ? manager->cfFilterBase + (uint32_t)n - 1 : 0;
}

// true if another batch of headers wouldn't fit in the window
static int _BWCfWindowFull(BRPeerManager *manager)
{
    return (array_count(manager->cfHeaders) + BW_MAX_CFHEADERS_REQUEST > manager->cfHeaderWindow);
}

// asks peer for the headers after the pending headers, or after lastBlock if there aren't any
static void _BWCfSendGetheaders(BRPeerManager *manager, BRPeer *peer)
{
    UInt256 locators[_BRPeerManagerBlockLocators(manager, NULL, 0) + 1];
    size_t count = 0;

    if (array_count(manager->cfHeaders) > 0) locators[count++] = _BWCfTip(manager)->blockHash;
    count += _BRPeerManagerBlockLocators(manager, &locators[count], sizeof(locators)/sizeof(*locators) - count);
    BRPeerSendGetheaders(peer, locators, count, UINT256_ZERO);
}

// resumes header download once checked blocks have emptied half the window. waiting for half, and not for room for
// one more batch, keeps a resume from racing the batch that filled it
static void _BWCfResumeHeaders(BRPeerManager *manager)
{
    BRPeer *peer = manager->downloadPeer;
    size_t room = manager->cfHeaderWindow - BW_MAX_CFHEADERS_REQUEST; // headers held when the window is full

    if (! manager->cfHeadersPaused || ! peer || ! BWPeerCompactFilterMode(peer)) return;
    if (array_count(manager->cfHeaders) > room/2) return;
    manager->cfHeadersPaused = 0;

    if (! BWPeerSetHeaderSyncPaused(peer, 0) && _BWCfTip(manager)->height < BRPeerLastBlock(peer)) {
        _BWCfSendGetheaders(manager, peer); // no batch was skipped, the window filled at the end of one
    }

    if (_BWCfTip(manager)->height < BRPeerLastBlock(peer)) {
        BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // sync timeout, rescheduled as headers arrive
    }
}

static int _BWPeerManagerIsBanned(BRPeerManager *manager, const BRPeer *peer)
{
    for (size_t i = array_count(manager->bannedPeers); i > 0; i--) {
        if (UInt128Eq(manager->bannedPeers[i - 1].address, peer->address)) return 1;
    }

    return 0;
}

// connected compact filter peers that aren't banned, up to max
static size_t _BWCfPeers(BRPeerManager *manager, BRPeer *peers[], size_t max)
{
    size_t n = 0;

    for (size_t i = 0; i < array_count(manager->connectedPeers) && n < max; i++) {
        BRPeer *p = manager->connectedPeers[i];

        if (BRPeerConnectStatus(p) != BRPeerStatusConnected || ! BWPeerCompactFilterMode(p)) continue;
        if ((p->services & BW_SERVICES_NODE_COMPACT_FILTERS) == 0 || _BWPeerManagerIsBanned(manager, p)) continue;
        peers[n++] = p;
    }

    return n;
}

static BWCfResponse *_BWCfFindResponse(BWCfResponse *responses, const BRPeer *peer)
{
    for (size_t i = array_count(responses); i > 0; i--) if (responses[i - 1].peer == peer) return &responses[i - 1];
    return NULL;
}

static void _BWCfRemoveResponse(BWCfResponse **responses, const BRPeer *peer)
{
    for (size_t i = array_count(*responses); i > 0; i--) {
        if ((*responses)[i - 1].peer != peer) continue;
        free((*responses)[i - 1].hashes);
        array_rm(*responses, i - 1);
    }
}

// true if a compact filter reply is still expected from peer
static int _BWCfAwaiting(BRPeerManager *manager, const BRPeer *peer)
{
    BWCfResponse *r;

    if ((r = _BWCfFindResponse(manager->cfCheckptResponses, peer)) && ! r->answered) return 1;
    if ((r = _BWCfFindResponse(manager->cfResponses, peer)) && ! r->answered) return 1;
    if ((r = _BWCfFindResponse(manager->cfResolve, peer)) && ! r->answered) return 1;
    if (manager->cfResolveBlockPeer == peer || manager->cfMatchBlockPeer == peer) return 1;
    for (size_t i = array_count(manager->cfFilterRequests); i > 0; i--) {
        if (manager->cfFilterRequests[i - 1].peer == peer) return 1;
    }
    for (size_t i = array_count(manager->cfIntervalPeers); i > 0; i--) {
        if (manager->cfIntervalPeers[i - 1] == peer && ! manager->cfIntervals[i - 1]) return 1;
    }

    return 0;
}

// true while a tx publish is waiting to be relayed back. publishes use the same per peer timeout as compact filter
// requests (see _BRPeerManagerPublishPendingTx()), so compact filter code mustn't cancel it then
static int _BWPeerManagerPublishPending(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (manager->publishedTx[i - 1].callback != NULL) return 1;
    }

    return 0;
}

// cancels the download peer's sync timeout once there's nothing left to fetch, unless a tx publish is waiting on it
static void _BWCfCancelSyncTimeout(BRPeerManager *manager)
{
    if (! manager->downloadPeer || _BWCfAwaiting(manager, manager->downloadPeer)) return;
    if (! _BWPeerManagerPublishPending(manager)) BRPeerScheduleDisconnect(manager->downloadPeer, -1);
}

static void _BWCfExpectReply(BRPeer *peer)
{
    BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // a peer that doesn't reply is replaced
}

static void _BWCfGotReply(BRPeerManager *manager, BRPeer *peer)
{
    // a valid reply is sync progress. compact filter sync doesn't advance lastBlock until filters are checked, so
    // this is where connect failures (mostly nodes dropping idle connections) stop counting towards "sync failed"
    manager->connectFailureCount = 0;

    if (_BWCfAwaiting(manager, peer)) BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT);
    else if (peer == manager->downloadPeer && ! manager->cfHeadersPaused &&
             _BWCfTip(manager)->height < BRPeerLastBlock(peer)) {
        BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // headers are still coming from it
    }
    else if (! _BWPeerManagerPublishPending(manager)) BRPeerScheduleDisconnect(peer, -1); // keeps a publish timeout
}

// removes peer from every compact filter request, called when it disconnects or is banned
static void _BWCfPeerGone(BRPeerManager *manager, BRPeer *peer)
{
    _BWCfRemoveResponse(&manager->cfCheckptResponses, peer);
    _BWCfRemoveResponse(&manager->cfResponses, peer);

    for (size_t i = array_count(manager->cfResolve); i > 0; i--) {
        if (manager->cfResolve[i - 1].peer != peer) continue;
        free(manager->cfResolve[i - 1].hashes);
        free(manager->cfResolveFilters[i - 1]);
        array_rm(manager->cfResolve, i - 1);
        array_rm(manager->cfResolveFilters, i - 1);
        array_rm(manager->cfResolveFilterLens, i - 1);
    }

    for (size_t i = array_count(manager->cfIntervalPeers); i > 0; i--) {
        if (manager->cfIntervalPeers[i - 1] == peer && ! manager->cfIntervals[i - 1]) {
            manager->cfIntervalPeers[i - 1] = NULL;
        }
    }

    if (manager->cfResolveBlockPeer == peer) manager->cfResolveBlockPeer = NULL; // ask another peer for the block
    if (manager->cfMatchBlockPeer == peer) manager->cfMatchBlockPeer = NULL;

    for (size_t i = array_count(manager->cfFilterRequests); i > 0; i--) { // its missing filters are requested again
        if (manager->cfFilterRequests[i - 1].peer == peer) array_rm(manager->cfFilterRequests, i - 1);
    }
}

// bans a peer that served bad compact filter data: for the session, so it isn't reconnected even after the peer list
// is refreshed from dns (_BRPeerManagerPeerMisbehavin() clears it after 10 misbehaving peers)
static void _BWPeerManagerCompactFilterPeerBanned(BRPeerManager *manager, BRPeer *peer, const char *reason)
{
    peer_log(peer, "banned for the session: %s", reason);
    if (! _BWPeerManagerIsBanned(manager, peer)) array_add(manager->bannedPeers, *peer);
    _BWCfPeerGone(manager, peer);
    _BRPeerManagerPeerMisbehavin(manager, peer);
}

// ---- checkpoints ----

static void _BWCfRequestCheckpoints(BRPeerManager *manager)
{
    BRPeer *peers[PEER_MAX_CONNECTIONS];
    size_t n = _BWCfPeers(manager, peers, PEER_MAX_CONNECTIONS);
    BRMerkleBlock *tip = _BWCfTip(manager), *stop;
    uint32_t stopHeight = tip->height - tip->height % BW_FILTER_CHECKPOINT_INTERVAL;

    if (n == 0 || stopHeight == 0 || ! (stop = _BWCfBlockAtHeight(manager, stopHeight))) return;
    _BWCfRestart(manager);
    manager->cfCheckptStop = stop->blockHash;
    manager->cfPhase = BW_CF_CHECKPOINTS;

    for (size_t i = 0; i < n; i++) {
        BWCfResponse r = { peers[i], NULL, 0, UINT256_ZERO, 0 };

        array_add(manager->cfCheckptResponses, r);
        BWPeerSendGetcfcheckpt(peers[i], manager->cfCheckptStop);
        _BWCfExpectReply(peers[i]);
    }

    manager_log("compact filters: requested checkpoints to height %"PRIu32" from %zu peer(s)", stopHeight, n);
}

static void _BWCfStartResolve(BRPeerManager *manager, uint32_t height, BWCfResponse responses[], size_t count,
                              size_t index, int from);

// first index where the remaining peers' checkpoints differ, after dropping peers that contradict the hardcoded ones
static void _BWCfEvaluateCheckpoints(BRPeerManager *manager)
{
    size_t n = array_count(manager->cfCheckptResponses), expected, diff;

    for (size_t i = n; i > 0; i--) if (! manager->cfCheckptResponses[i - 1].answered) return;
    if (n == 0) { manager->cfPhase = BW_CF_IDLE; return; } // every peer went away, start again

    BRMerkleBlock *stop = BRSetGet(manager->blocks, &manager->cfCheckptStop);
    size_t t = array_count(manager->cfHeaders);

    for (size_t i = 0; ! stop && i < t; i++) {
        if (UInt256Eq(manager->cfHeaders[i]->blockHash, manager->cfCheckptStop)) stop = manager->cfHeaders[i];
    }

    if (! stop) { manager->cfPhase = BW_CF_IDLE; return; } // stop block left the chain, ask again
    expected = stop->height/BW_FILTER_CHECKPOINT_INTERVAL;

    for (size_t i = array_count(manager->cfCheckptResponses); i > 0; i--) {
        BWCfResponse *r = &manager->cfCheckptResponses[i - 1];
        size_t bad = BWFilterCheckpointsContradiction(manager->params->filterCheckpoints,
                                                      manager->params->filterCheckpointsCount, r->hashes, r->count);

        size_t trusted = manager->cfTrustedHeight/BW_FILTER_CHECKPOINT_INTERVAL; // checkpoint trusted - 1 is it

        if (r->count != expected) {
            _BWPeerManagerCompactFilterPeerBanned(manager, r->peer, "wrong number of filter checkpoints");
        }
        else if (bad != SIZE_MAX) {
            _BWPeerManagerCompactFilterPeerBanned(manager, r->peer, "filter checkpoint contradicts hardcoded one");
        }
        else if (manager->cfTrustedHeight % BW_FILTER_CHECKPOINT_INTERVAL == 0 && trusted > 0 &&
                 trusted <= r->count && ! UInt256Eq(r->hashes[trusted - 1], manager->cfTrustedHeader)) {
            _BWPeerManagerCompactFilterPeerBanned(manager, r->peer, "filter checkpoint contradicts a verified one");
        }
    }

    n = array_count(manager->cfCheckptResponses);
    if (n == 0) { manager->cfPhase = BW_CF_IDLE; return; }

    const UInt256 *lists[n];
    size_t counts[n];

    for (size_t i = 0; i < n; i++) lists[i] = manager->cfCheckptResponses[i].hashes, counts[i] = expected;
    diff = BWFilterListsFirstDifference(lists, counts, n);

    if (diff == SIZE_MAX) { // agreed
        array_clear(manager->cfCheckpoints);
        array_add_array(manager->cfCheckpoints, manager->cfCheckptResponses[0].hashes, expected);
        manager->cfCheckptHeight = (uint32_t)(expected*BW_FILTER_CHECKPOINT_INTERVAL);
        _BWCfResponsesFree(&manager->cfCheckptResponses);
        manager->cfPhase = BW_CF_INTERVALS;
        manager_log("compact filters: %zu peer(s) agree on %zu filter checkpoints", n, expected);
        return;
    }

    // peers disagree at checkpoint diff: get that interval's filter hashes from each, every peer's must chain from
    // the agreed checkpoint before it to its own checkpoint at the end
    uint32_t start = _BWCfIntervalStart((uint32_t)diff);
    BRMerkleBlock *end = _BWCfBlockAtHeight(manager, (uint32_t)((diff + 1)*BW_FILTER_CHECKPOINT_INTERVAL));

    manager_log("compact filters: peers disagree at filter checkpoint %zu, checking that interval", diff);
    if (! end) { manager->cfPhase = BW_CF_IDLE; return; }
    _BWCfResponsesFree(&manager->cfResponses);
    manager->cfRequest = BW_CF_REQUEST_DISPUTE;
    manager->cfRequestStart = start;
    manager->cfRequestStop = end->blockHash;

    for (size_t i = 0; i < n; i++) {
        BWCfResponse r = { manager->cfCheckptResponses[i].peer, NULL, 0, UINT256_ZERO, 0 };

        array_add(manager->cfResponses, r);
        BWPeerSendGetcfheaders(r.peer, start, end->blockHash);
        _BWCfExpectReply(r.peer);
    }
}

// ---- verified filter header chain ----

static void _BWCfAppendFilterHeaders(BRPeerManager *manager, UInt256 prev, const UInt256 hashes[], size_t count)
{
    UInt256 headers[count ? count : 1];

    BWFilterHeadersFromHashes(prev, hashes, count, headers);
    array_add_array(manager->cfFilterHeaders, headers, count);
}

// interval k covers heights k*1000 + 1 to (k + 1)*1000 and ends at checkpoint k. interval 0 also covers height 0, so
// it starts there, with a previous filter header of zero, and has 1001 filter hashes
static uint32_t _BWCfIntervalStart(uint32_t k) { return (k == 0) ? 0 : k*BW_FILTER_CHECKPOINT_INTERVAL + 1; }
static size_t _BWCfIntervalLength(uint32_t k) { return BW_FILTER_CHECKPOINT_INTERVAL + ((k == 0) ? 1 : 0); }

static UInt256 _BWCfIntervalPrev(BRPeerManager *manager, uint32_t k)
{
    return (k == 0) ? UINT256_ZERO : manager->cfCheckpoints[k - 1];
}

// starts the checkpointed intervals from the one holding the filter header of lastBlock, the block before the first
// unchecked one: filter headers start at the checkpoint at or below lastBlock, or at height 0
static void _BWCfStartIntervals(BRPeerManager *manager)
{
    uint32_t first = manager->lastBlock->height/BW_FILTER_CHECKPOINT_INTERVAL,
             last = manager->cfCheckptHeight/BW_FILTER_CHECKPOINT_INTERVAL; // intervals first to last - 1

    if (first > last) first = last; // lastBlock is past the last checkpoint, recent headers start there
    _BWCfIntervalsClear(manager);
    array_clear(manager->cfFilterHeaders);
    manager->cfIntervalFirst = first;
    manager->cfFilterBase = first*BW_FILTER_CHECKPOINT_INTERVAL;
    if (first > 0) array_add(manager->cfFilterHeaders, manager->cfCheckpoints[first - 1]); // else interval 0 starts it

    for (uint32_t k = first; k < last; k++) {
        array_add(manager->cfIntervals, (UInt256 *)NULL);
        array_add(manager->cfIntervalPeers, (BRPeer *)NULL);
    }

    manager_log("compact filters: fetching %"PRIu32" checkpointed filter header interval(s) from height %"PRIu32,
                last - first, manager->cfFilterBase);
}

static void _BWCfRequestIntervals(BRPeerManager *manager)
{
    BRPeer *peers[PEER_MAX_CONNECTIONS];
    size_t n = _BWCfPeers(manager, peers, PEER_MAX_CONNECTIONS);

    for (size_t p = 0; p < n; p++) {
        int busy = 0;

        for (size_t i = array_count(manager->cfIntervalPeers); ! busy && i > 0; i--) {
            busy = (manager->cfIntervalPeers[i - 1] == peers[p] && ! manager->cfIntervals[i - 1]);
        }

        for (size_t i = 0; ! busy && i < array_count(manager->cfIntervals); i++) {
            uint32_t k = manager->cfIntervalFirst + (uint32_t)i;
            BRMerkleBlock *end;

            if (manager->cfIntervals[i] || manager->cfIntervalPeers[i]) continue;
            end = _BWCfBlockAtHeight(manager, (k + 1)*BW_FILTER_CHECKPOINT_INTERVAL);
            if (! end) { _BWCfRestart(manager); return; } // the chain changed under the checkpoints
            manager->cfIntervalPeers[i] = peers[p];
            BWPeerSendGetcfheaders(peers[p], _BWCfIntervalStart(k), end->blockHash);
            _BWCfExpectReply(peers[p]);
            busy = 1;
        }
    }
}

// appends verified intervals in order, returns true once all of them are in the chain
static int _BWCfAppendIntervals(BRPeerManager *manager)
{
    while (array_count(manager->cfIntervals) > 0 && manager->cfIntervals[0]) {
        size_t n = array_count(manager->cfFilterHeaders);
        uint32_t k = manager->cfIntervalFirst;

        _BWCfAppendFilterHeaders(manager, (n > 0) ? manager->cfFilterHeaders[n - 1] : UINT256_ZERO,
                                 manager->cfIntervals[0], _BWCfIntervalLength(k));
        free(manager->cfIntervals[0]);
        array_rm(manager->cfIntervals, 0);
        array_rm(manager->cfIntervalPeers, 0);
        manager->cfIntervalFirst++;
    }

    return (array_count(manager->cfIntervals) == 0);
}

// ---- recent filter headers, past the last checkpoint ----

static void _BWCfRequestRecent(BRPeerManager *manager)
{
    BRPeer *peers[BW_CF_RECENT_PEERS_MAX];
    size_t n = _BWCfPeers(manager, peers, BW_CF_RECENT_PEERS_MAX);
    uint32_t start = _BWCfFilterTip(manager) + 1, stopHeight = _BWCfTip(manager)->height;
    BRMerkleBlock *stop;

    if (start > stopHeight) return;
    if (n < BW_CF_RECENT_PEERS_MIN) return; // wait for another compact filter peer, progress runs when one connects
    if (stopHeight - start + 1 > BW_MAX_CFHEADERS_REQUEST) stopHeight = start + BW_MAX_CFHEADERS_REQUEST - 1;
    if (! (stop = _BWCfBlockAtHeight(manager, stopHeight))) return;
    _BWCfResponsesFree(&manager->cfResponses);
    manager->cfRequest = BW_CF_REQUEST_RECENT;
    manager->cfRequestStart = start;
    manager->cfRequestStop = stop->blockHash;
    manager->cfRequestStopHeight = stopHeight;

    for (size_t i = 0; i < n; i++) {
        BWCfResponse r = { peers[i], NULL, 0, UINT256_ZERO, 0 };

        array_add(manager->cfResponses, r);
        BWPeerSendGetcfheaders(peers[i], start, stop->blockHash);
        _BWCfExpectReply(peers[i]);
    }
}

// evaluates the recent request once every asked peer answered
static void _BWCfEvaluateRecent(BRPeerManager *manager)
{
    size_t n = array_count(manager->cfResponses), count, diff;
    UInt256 tip;

    for (size_t i = n; i > 0; i--) if (! manager->cfResponses[i - 1].answered) return;
    count = manager->cfRequestStopHeight - manager->cfRequestStart + 1;
    tip = manager->cfFilterHeaders[array_count(manager->cfFilterHeaders) - 1];

    for (size_t i = n; i > 0; i--) { // each reply must continue the verified chain, with a hash per block
        BWCfResponse *r = &manager->cfResponses[i - 1];

        if (! UInt256Eq(r->prev, tip)) {
            _BWPeerManagerCompactFilterPeerBanned(manager, r->peer, "cfheaders don't continue the filter header chain");
        }
        else if (r->count != count) {
            _BWPeerManagerCompactFilterPeerBanned(manager, r->peer, "wrong number of cfheaders");
        }
    }

    n = array_count(manager->cfResponses);

    if (n < BW_CF_RECENT_PEERS_MIN) { // not enough agreement possible, ask again with whoever is connected
        _BWCfResponsesFree(&manager->cfResponses);
        manager->cfRequest = BW_CF_REQUEST_NONE;
        return;
    }

    const UInt256 *lists[n];
    size_t counts[n];

    for (size_t i = 0; i < n; i++) lists[i] = manager->cfResponses[i].hashes, counts[i] = count;
    diff = BWFilterListsFirstDifference(lists, counts, n);

    if (diff != SIZE_MAX) {
        manager_log("compact filters: peers disagree on the filter hash at height %"PRIu32,
                    manager->cfRequestStart + (uint32_t)diff);
        _BWCfStartResolve(manager, manager->cfRequestStart + (uint32_t)diff, manager->cfResponses, n, diff,
                          BW_CF_REQUEST_RECENT);
        return;
    }

    _BWCfAppendFilterHeaders(manager, tip, manager->cfResponses[0].hashes, count);
    _BWCfResponsesFree(&manager->cfResponses);
    manager->cfRequest = BW_CF_REQUEST_NONE;
}

// ---- disagreement resolution at one height ----

static void _BWCfStartResolve(BRPeerManager *manager, uint32_t height, BWCfResponse responses[], size_t count,
                              size_t index, int from)
{
    BRMerkleBlock *block = _BWCfBlockAtHeight(manager, height);

    _BWCfResolveClear(manager);
    if (! block) { _BWCfRestart(manager); return; }
    manager->cfResolveHeight = height;
    manager->cfResolveBlockHash = block->blockHash;
    manager->cfResolveFrom = from;
    manager->cfPhase = BW_CF_RESOLVE;

    for (size_t i = 0; i < count; i++) {
        BWCfResponse r = { responses[i].peer, malloc(sizeof(UInt256)), 1, UINT256_ZERO, 0 };

        assert(r.hashes != NULL);
        r.hashes[0] = (index < responses[i].count) ? responses[i].hashes[index] : UINT256_ZERO;
        array_add(manager->cfResolve, r);
        array_add(manager->cfResolveFilters, (uint8_t *)NULL);
        array_add(manager->cfResolveFilterLens, (size_t)0);
        BWPeerSendGetcfilters(r.peer, height, block->blockHash);
        _BWCfExpectReply(r.peer);
    }
}

// bans every resolve peer whose claimed filter hash isn't winner, then goes back to where the dispute came from
static void _BWCfFinishResolve(BRPeerManager *manager, UInt256 winner)
{
    for (size_t i = array_count(manager->cfResolve); i > 0; i--) {
        if (UInt256Eq(manager->cfResolve[i - 1].hashes[0], winner)) continue;
        _BWPeerManagerCompactFilterPeerBanned(manager, manager->cfResolve[i - 1].peer, "served a wrong filter");
    }

    _BWCfResolveClear(manager);
    // the dispute's other replies came from banned peers or agree now, ask again with the peers that are left
    _BWCfResponsesFree(&manager->cfResponses);
    manager->cfRequest = BW_CF_REQUEST_NONE;

    if (manager->cfResolveFrom == BW_CF_REQUEST_DISPUTE) _BWCfRestart(manager); // checkpoints again, without them
    else manager->cfPhase = BW_CF_RECENT;
}

static void _BWCfEvaluateResolve(BRPeerManager *manager, BWFullBlock *block)
{
    size_t n = array_count(manager->cfResolve), majority;
    int agree = 1;

    for (size_t i = n; i > 0; i--) if (! manager->cfResolve[i - 1].answered) return;
    if (n == 0) { _BWCfRestart(manager); return; }

    for (size_t i = 1; i < n; i++) agree &= UInt256Eq(manager->cfResolve[i].hashes[0], manager->cfResolve[0].hashes[0]);
    if (agree) { _BWCfFinishResolve(manager, manager->cfResolve[0].hashes[0]); return; } // the others were banned

    if (! block) { // the filters match their hashes, check them against the block
        if (! manager->cfResolveBlockPeer) {
            manager->cfResolveBlockPeer = manager->cfResolve[0].peer;
            BWPeerSendGetFullBlocks(manager->cfResolveBlockPeer, &manager->cfResolveBlockHash, 1);
            _BWCfExpectReply(manager->cfResolveBlockPeer);
        }

        return;
    }

    for (size_t i = n; i > 0; i--) {
        if (BWFilterMissesBlockScripts(manager->cfResolveFilters[i - 1], manager->cfResolveFilterLens[i - 1],
                                       block) != 0) {
            _BWPeerManagerCompactFilterPeerBanned(manager, manager->cfResolve[i - 1].peer,
                                                  "filter is missing a script from its block");
        }
    }

    n = array_count(manager->cfResolve);
    if (n == 0) { _BWCfRestart(manager); return; }

    UInt256 claims[n];

    for (size_t i = 0; i < n; i++) claims[i] = manager->cfResolve[i].hashes[0];
    majority = BWStrictMajority(claims, n);

    if (majority == SIZE_MAX) { // no way to tell, wait for more compact filter peers
        manager->cfWarning = "compact filters: peers serve conflicting filters, waiting for more peers";
        manager_log("%s", manager->cfWarning);
        _BWCfRestart(manager);
        return;
    }

    _BWCfFinishResolve(manager, claims[majority]);
}

// evaluates the disputed checkpoint interval once every asked peer answered: each peer's filter hashes must chain
// from the agreed checkpoint before the interval to its own checkpoint at the end of it
static void _BWCfEvaluateDispute(BRPeerManager *manager)
{
    size_t index = (manager->cfRequestStart == 0) ? 0 : (manager->cfRequestStart - 1)/BW_FILTER_CHECKPOINT_INTERVAL,
           n, diff;
    UInt256 prev;

    for (size_t i = array_count(manager->cfResponses); i > 0; i--) if (! manager->cfResponses[i - 1].answered) return;
    if (array_count(manager->cfCheckptResponses) == 0) { _BWCfRestart(manager); return; }
    prev = (index > 0) ? manager->cfCheckptResponses[0].hashes[index - 1] : UINT256_ZERO;

    for (size_t i = array_count(manager->cfResponses); i > 0; i--) {
        BWCfResponse *d = &manager->cfResponses[i - 1];
        BWCfResponse *c = _BWCfFindResponse(manager->cfCheckptResponses, d->peer);
        size_t len = _BWCfIntervalLength((uint32_t)index);
        UInt256 headers[len];

        if (c && d->count == len && UInt256Eq(d->prev, prev)) {
            BWFilterHeadersFromHashes(d->prev, d->hashes, d->count, headers);
            if (UInt256Eq(headers[len - 1], c->hashes[index])) continue;
        }

        _BWPeerManagerCompactFilterPeerBanned(manager, d->peer, "cfheaders don't match its own filter checkpoints");
    }

    n = array_count(manager->cfResponses);

    const UInt256 *lists[n ? n : 1];
    size_t counts[n ? n : 1];

    for (size_t i = 0; i < n; i++) lists[i] = manager->cfResponses[i].hashes, counts[i] = manager->cfResponses[i].count;
    diff = BWFilterListsFirstDifference(lists, counts, n);

    if (n == 0 || diff == SIZE_MAX) { // the dishonest peers were caught by their own checkpoints, start again
        _BWCfRestart(manager);
        return;
    }

    _BWCfStartResolve(manager, manager->cfRequestStart + (uint32_t)diff, manager->cfResponses, n, diff,
                      BW_CF_REQUEST_DISPUTE);
}

// ---- driver ----

static int _BWCfHeadersSynced(BRPeerManager *manager)
{
    return (manager->downloadPeer && _BWCfTip(manager)->height >= BRPeerLastBlock(manager->downloadPeer));
}

// true once every block the verified filter headers cover is checked and in the chain
static int _BWCfWindowChecked(BRPeerManager *manager)
{
    uint32_t filterTip = _BWCfFilterTip(manager);

    return (manager->cfMatchHeight == 0 && array_count(manager->cfReady) == 0 && manager->cfScanHeight >= filterTip &&
            manager->lastBlock->height >= filterTip);
}

// starts the next window from the filter header the last one ended at, with checkpoints to the new header tip
static void _BWCfNextWindow(BRPeerManager *manager)
{
    uint32_t height = _BWCfFilterTip(manager);
    const UInt256 *h = _BWCfFilterHeaderAt(manager, height);
    UInt256 header = (h) ? *h : UINT256_ZERO;

    if (! h) return;
    _BWCfRequestCheckpoints(manager);
    if (manager->cfPhase != BW_CF_CHECKPOINTS) return; // no peer to ask yet, progress tries again
    manager->cfTrustedHeight = height;
    manager->cfTrustedHeader = header;
}

// advances compact filter sync as far as it can, called whenever headers, replies or peers change
static void _BWPeerManagerCompactFilterProgress(BRPeerManager *manager)
{
    if (! _BWPeerManagerCompactFilterActive(manager)) return;
    _BWCfResumeHeaders(manager);

    switch (manager->cfPhase) {
        case BW_CF_IDLE:
            if (_BWCfHeadersSynced(manager) || manager->cfHeadersPaused) _BWCfRequestCheckpoints(manager);
            break;

        case BW_CF_CHECKPOINTS:
            if (manager->cfRequest == BW_CF_REQUEST_NONE) _BWCfEvaluateCheckpoints(manager);
            if (manager->cfPhase != BW_CF_INTERVALS) break;
            _BWCfStartIntervals(manager);
            // fall through

        case BW_CF_INTERVALS:
            if (manager->cfPhase != BW_CF_INTERVALS) break;

            if (_BWCfAppendIntervals(manager)) {
                manager->cfPhase = BW_CF_RECENT;
                manager_log("compact filters: filter headers verified to the last checkpoint, height %"PRIu32,
                            _BWCfFilterTip(manager));
            }
            else {
                _BWCfRequestIntervals(manager);
                break;
            }
            // fall through

        case BW_CF_RECENT:
        case BW_CF_SYNCED:
            if (manager->cfRequest == BW_CF_REQUEST_NONE && _BWCfFilterTip(manager) < _BWCfTip(manager)->height) {
                uint32_t tip = _BWCfTip(manager)->height, checkpoint = tip - tip % BW_FILTER_CHECKPOINT_INTERVAL;

                manager->cfPhase = BW_CF_RECENT;

                if (checkpoint > _BWCfFilterTip(manager)) { // a checkpoint past the filter headers: the next window
                    if (_BWCfWindowChecked(manager)) { _BWCfNextWindow(manager); break; }
                }
                else if (_BWCfHeadersSynced(manager)) _BWCfRequestRecent(manager);
            }
            else if (manager->cfRequest == BW_CF_REQUEST_NONE) {
                if (manager->cfPhase == BW_CF_RECENT) {
                    manager_log("compact filters: filter headers verified to the header tip, height %"PRIu32,
                                _BWCfFilterTip(manager));
                }

                manager->cfPhase = BW_CF_SYNCED;
            }

            _BWCfScan(manager);
            // once every block is checked there's nothing to download until the next block
            if (manager->cfPhase == BW_CF_SYNCED && manager->cfScanHeight >= _BWCfTip(manager)->height) {
                _BWCfCancelSyncTimeout(manager);
            }
            break;

        default:
            break;
    }
}

// a reorg inside the pending headers, at the block at height forkHeight: verified filter headers above it are no
// longer for the main chain
static void _BWCfRollback(BRPeerManager *manager, uint32_t forkHeight)
{
    // checkpoints left the chain, or the fork is below the filter headers kept (see BW_CF_HEADER_MARGIN)
    if (forkHeight < manager->cfCheckptHeight || forkHeight < manager->cfFilterBase) { _BWCfRestart(manager); return; }
    if (array_count(manager->cfFilterHeaders) > 0 && _BWCfFilterTip(manager) > forkHeight) {
        array_set_count(manager->cfFilterHeaders, forkHeight - manager->cfFilterBase + 1);
    }

    _BWCfResponsesFree(&manager->cfResponses);
    _BWCfResolveClear(manager);
    manager->cfRequest = BW_CF_REQUEST_NONE;
    if (manager->cfPhase == BW_CF_SYNCED || manager->cfPhase == BW_CF_RESOLVE) manager->cfPhase = BW_CF_RECENT;

    // checked blocks and filters above the fork were for the old branch
    while (array_count(manager->cfReady) > 0 &&
           manager->cfReady[array_count(manager->cfReady) - 1]->height > forkHeight) {
        BRMerkleBlockFree(manager->cfReady[array_count(manager->cfReady) - 1]);
        array_rm_last(manager->cfReady);
    }

    _BWCfFiltersClear(manager); // filters requested past the fork were for the old branch
    if (manager->cfScanHeight > forkHeight) manager->cfScanHeight = forkHeight;
}

// adds a header past the bloom cutoff to the pending headers, taking ownership of block. returns true if the pending
// headers changed
static int _BWCfAddHeader(BRPeerManager *manager, BRPeer *peer, BRMerkleBlock *block)
{
    size_t n = array_count(manager->cfHeaders), f = array_count(manager->cfFork);
    BRMerkleBlock *tip = _BWCfTip(manager);

    if (UInt256Eq(block->prevBlock, tip->blockHash)) { // extends the tip, the usual case
        block->height = tip->height + 1;
        array_add(manager->cfHeaders, block);
        if (n + 1 > manager->cfHeadersPeak) manager->cfHeadersPeak = n + 1;
        if (block->height > manager->estimatedHeight) manager->estimatedHeight = block->height;

        if (peer == manager->downloadPeer && _BWCfWindowFull(manager)) { // the rest waits for checked blocks
            if (! manager->cfHeadersPaused) {
                peer_log(peer, "compact filters: header window full at height %"PRIu32", pausing header download",
                         block->height);
            }

            manager->cfHeadersPaused = 1;
            BWPeerSetHeaderSyncPaused(peer, 1);
            _BWCfCancelSyncTimeout(manager);
        }
        else if (peer == manager->downloadPeer && block->height < BRPeerLastBlock(peer)) {
            BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // sync timeout
        }
        else if (peer == manager->downloadPeer) _BWCfCancelSyncTimeout(manager); // its headers are all here

        return 1;
    }

    // a header already held, or a competing branch: off an earlier pending header, lastBlock or a checked block below
    // it, or extending the branch already seen. pending headers are searched from the tip, where forks and repeats are
    BRMerkleBlock *base = NULL, *next = NULL;

    if (f > 0 && UInt256Eq(block->prevBlock, manager->cfFork[f - 1]->blockHash)) base = manager->cfFork[f - 1];
    else if (UInt256Eq(block->prevBlock, manager->lastBlock->blockHash)) {
        base = manager->lastBlock, next = (n > 0) ? manager->cfHeaders[0] : NULL;
    }
    else for (size_t i = n; i > 0 && ! base; i--) {
        if (! UInt256Eq(block->prevBlock, manager->cfHeaders[i - 1]->blockHash)) continue;
        base = manager->cfHeaders[i - 1], next = (i < n) ? manager->cfHeaders[i] : NULL;
    }

    if (! base && ! BRSetContains(manager->blocks, block)) { // a fork off a checked main chain block
        BRMerkleBlock *b = BRSetGet(manager->blocks, &block->prevBlock);
        uint32_t lastCheckpoint = manager->params->checkpoints[manager->params->checkpointsCount - 1].height;

        // as deep as filter headers are kept, and above the last block checkpoint, as in bloom mode
        if (b && b->height != BLOCK_UNKNOWN_HEIGHT && b->height < manager->lastBlock->height &&
            b->height + BW_CF_HEADER_MARGIN >= manager->lastBlock->height && b->height > lastCheckpoint &&
            _BWCfBlockAtHeight(manager, b->height) == b) {
            base = b, next = _BWCfBlockAtHeight(manager, b->height + 1);
        }
    }

    if (! base) { BRMerkleBlockFree(block); return 0; } // doesn't connect, the peer sends it again after getheaders
    if (next && UInt256Eq(next->blockHash, block->blockHash)) { BRMerkleBlockFree(block); return 0; } // have it

    for (size_t i = f; i > 0; i--) { // already in the competing branch
        if (UInt256Eq(manager->cfFork[i - 1]->blockHash, block->blockHash)) { BRMerkleBlockFree(block); return 0; }
    }

    if (f == 0 || base != manager->cfFork[f - 1]) { // a new branch replaces any earlier one
        for (size_t i = f; i > 0; i--) BRMerkleBlockFree(manager->cfFork[i - 1]);
        array_clear(manager->cfFork);
    }

    block->height = base->height + 1;
    array_add(manager->cfFork, block);
    f = array_count(manager->cfFork);
    if (manager->cfFork[f - 1]->height <= tip->height) return 0; // not taller yet

    // the branch is taller: it becomes the pending chain from its fork point
    uint32_t forkHeight = manager->cfFork[0]->height - 1;

    peer_log(peer, "compact filters: header chain reorganized at height %"PRIu32", new height %"PRIu32, forkHeight,
             manager->cfFork[f - 1]->height);

    if (forkHeight < manager->lastBlock->height) { // checked blocks are on the old branch: the wallet's chain reorgs
        BRMerkleBlock *join = _BWCfBlockAtHeight(manager, forkHeight);

        _BWPeerManagerReorg(manager, forkHeight, manager->cfFork[f - 1]); // marks tx above the fork unconfirmed
        manager->lastBlock = join; // the old branch's blocks stay in blocks, off the main chain, as bloom mode leaves them
        if (manager->downloadPeer) BRPeerSetCurrentBlockHeight(manager->downloadPeer, join->height);
    }

    while (array_count(manager->cfHeaders) > 0 &&
           manager->cfHeaders[array_count(manager->cfHeaders) - 1]->height > forkHeight) {
        BRMerkleBlockFree(manager->cfHeaders[array_count(manager->cfHeaders) - 1]);
        array_rm_last(manager->cfHeaders);
    }

    array_add_array(manager->cfHeaders, manager->cfFork, f);
    array_clear(manager->cfFork);
    if (manager->cfHeaders[array_count(manager->cfHeaders) - 1]->height > manager->estimatedHeight) {
        manager->estimatedHeight = manager->cfHeaders[array_count(manager->cfHeaders) - 1]->height;
    }

    _BWCfRollback(manager, forkHeight);
    return 1;
}

// ---- filter download and matching (5c) ----
//
// Filters are downloaded for the blocks past the scan height whose filter headers are verified, checked against the
// filter header chain, and matched against the wallet's scripts one height at a time, in order. A block whose filter
// doesn't match is queued as checked. A match pauses the scan: the block is fetched, checked against the filter, its
// wallet transactions are registered, and it's queued as the merkle block holding just those. The scan resumes with
// the wallet's scripts rebuilt, so new addresses from the gap limit are matched from the next block on. Queued blocks
// go through _peerRelayedBlock() once the lock is released (_BWCfDrain()), the same path bloom merkleblocks take.

#define BW_CF_FILTER_WINDOW   3000 // filters downloaded ahead of the scan height
#define BW_CF_FILTER_REQUESTS 3    // getcfilters in flight, each from a different peer

static void _BWCfFiltersClear(BRPeerManager *manager)
{
    for (size_t i = array_count(manager->cfFilters); i > 0; i--) free(manager->cfFilters[i - 1].data);
    array_clear(manager->cfFilters);
    array_clear(manager->cfFilterRequests);
    manager->cfMatchHeight = 0;
    manager->cfMatchBlockPeer = NULL;
}

// a block with a checked header and no wallet transactions: a merkle tree that's just the merkle root, not matched.
// BRMerkleBlockIsValid() accepts it and BRMerkleBlockTxHashes() finds no transactions, which is what a bloom
// merkleblock with no matches says. totalTx is 1, the real count isn't known without the block
static BRMerkleBlock *_BWCfCheckedBlock(const BRMerkleBlock *header)
{
    BRMerkleBlock *block = BRMerkleBlockCopy(header);

    free(block->hashes);
    free(block->flags);
    block->totalTx = 1;
    block->hashes = malloc(sizeof(UInt256));
    block->flags = malloc(1);
    assert(block->hashes != NULL && block->flags != NULL);
    block->hashes[0] = header->merkleRoot;
    block->flags[0] = 0;
    block->hashesCount = 1;
    block->flagsLen = 1;
    return block;
}

// bans the peer at address, whether or not it's still connected
static void _BWCfBanAddress(BRPeerManager *manager, const BRPeer *source, const char *reason)
{
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        if (! BRPeerEq(manager->connectedPeers[i - 1], source)) continue;
        _BWPeerManagerCompactFilterPeerBanned(manager, manager->connectedPeers[i - 1], reason);
        return;
    }

    manager_log("compact filters: banned a disconnected peer for the session: %s", reason);
    if (! _BWPeerManagerIsBanned(manager, source)) array_add(manager->bannedPeers, *source);
}

static void _BWCfRebuildWatch(BRPeerManager *manager)
{
    size_t n;

    // the same lookahead bloom filters use, so both modes find the same transactions
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_EXTERNAL + 100, 0);
    BRWalletUnusedAddrs(manager->wallet, NULL, SEQUENCE_GAP_LIMIT_INTERNAL + 100, 1);
    n = BWWalletAllScriptPubKeys(manager->wallet, NULL, 0);
    array_set_count(manager->cfWatch, n);
    n = BWWalletAllScriptPubKeys(manager->wallet, manager->cfWatch, n);
    array_set_count(manager->cfWatch, n);
    array_set_count(manager->cfWatchItems, n);
    array_set_count(manager->cfWatchLens, n);

    for (size_t i = 0; i < n; i++) {
        manager->cfWatchItems[i] = manager->cfWatch[i].script;
        manager->cfWatchLens[i] = manager->cfWatch[i].len;
    }

    manager->cfWatchStale = 0;
}

// filter header at height, or NULL if it isn't verified
static const UInt256 *_BWCfFilterHeaderAt(BRPeerManager *manager, uint32_t height)
{
    if (array_count(manager->cfFilterHeaders) == 0 || height < manager->cfFilterBase) return NULL;
    if (height - manager->cfFilterBase >= array_count(manager->cfFilterHeaders)) return NULL;
    return &manager->cfFilterHeaders[height - manager->cfFilterBase];
}

static void _BWCfRequestFilters(BRPeerManager *manager)
{
    BRPeer *peers[PEER_MAX_CONNECTIONS];
    size_t n = _BWCfPeers(manager, peers, PEER_MAX_CONNECTIONS);
    uint32_t filterTip = _BWCfFilterTip(manager);

    for (size_t p = 0; p < n && array_count(manager->cfFilterRequests) < BW_CF_FILTER_REQUESTS; p++) {
        uint32_t start = 0, stop = 0;
        int busy = 0;

        for (size_t i = array_count(manager->cfFilterRequests); ! busy && i > 0; i--) {
            busy = (manager->cfFilterRequests[i - 1].peer == peers[p]);
        }

        if (busy) continue;

        // the first missing filter that no request covers, re-requesting after a peer left or sent a bad one
        for (size_t i = 0; ! start && i < array_count(manager->cfFilters); i++) {
            uint32_t h = manager->cfFilters[i].height;
            int covered = 0;

            if (manager->cfFilters[i].data) continue;

            for (size_t j = array_count(manager->cfFilterRequests); ! covered && j > 0; j--) {
                covered = (h >= manager->cfFilterRequests[j - 1].start && h <= manager->cfFilterRequests[j - 1].stop);
            }

            if (covered) continue;
            start = stop = h;

            while (i + 1 < array_count(manager->cfFilters) && ! manager->cfFilters[i + 1].data &&
                   stop - start + 1 < BW_MAX_CFILTERS_REQUEST) i++, stop++;
        }

        if (! start) { // extend the window past what's been requested
            uint32_t next = manager->cfScanHeight + 1 + (uint32_t)array_count(manager->cfFilters);

            if (next > filterTip || array_count(manager->cfFilters) >= BW_CF_FILTER_WINDOW) break;
            start = next;
            stop = start + BW_MAX_CFILTERS_REQUEST - 1;
            if (stop > filterTip) stop = filterTip;

            for (uint32_t h = start; h <= stop; h++) {
                BWCfFilter f = { h, NULL, 0, BR_PEER_NONE };

                array_add(manager->cfFilters, f);
            }
        }

        BRMerkleBlock *stopBlock = _BWCfBlockAtHeight(manager, stop);

        if (! stopBlock) { _BWCfFiltersClear(manager); return; } // the chain changed, start over from the scan height

        BWCfFilterRequest r = { peers[p], start, stop, start };

        array_add(manager->cfFilterRequests, r);
        BWPeerSendGetcfilters(peers[p], start, stopBlock->blockHash);
        _BWCfExpectReply(peers[p]);
    }
}

// matches downloaded filters in height order, as far as possible
static void _BWCfScan(BRPeerManager *manager)
{
    uint32_t filterTip;

    if (manager->cfPhase != BW_CF_RECENT && manager->cfPhase != BW_CF_SYNCED) return;
    if (! _BWCfFilterHeaderAt(manager, manager->lastBlock->height)) return; // filter headers don't reach lastBlock

    if (manager->cfScanHeight < manager->lastBlock->height) { // start, or lastBlock moved past the scan
        _BWCfFiltersClear(manager);
        manager->cfScanHeight = manager->lastBlock->height;
        manager->cfWatchStale = 1;
    }

    filterTip = _BWCfFilterTip(manager);

    while (manager->cfMatchHeight == 0 && array_count(manager->cfFilters) > 0 && manager->cfFilters[0].data) {
        BWCfFilter *f = &manager->cfFilters[0];
        BRMerkleBlock *header = _BWCfBlockAtHeight(manager, f->height);
        int match;

        if (! header || f->height > filterTip) break;
        if (manager->cfWatchStale) _BWCfRebuildWatch(manager);
        match = BWCompactBlockFilterMatchAny(f->data, f->len, header->blockHash, manager->cfWatchItems,
                                            manager->cfWatchLens, array_count(manager->cfWatch));

        if (match < 0) { // malformed, though it hashed to the verified filter header
            _BWCfBanAddress(manager, &f->source, "malformed filter");
            free(f->data);
            f->data = NULL; // requested again
            break;
        }

        if (match == 0) {
            array_add(manager->cfReady, _BWCfCheckedBlock(header));
            manager->cfScanHeight = f->height;
            free(f->data);
            array_rm(manager->cfFilters, 0);
            continue;
        }

        manager->cfMatchHeight = f->height; // pause until the block is checked
        peer_log((manager->downloadPeer) ? manager->downloadPeer : manager->connectedPeers[0],
                 "compact filters: filter for block #%"PRIu32" matches the wallet", f->height);
    }

    if (manager->cfMatchHeight != 0 && ! manager->cfMatchBlockPeer) { // fetch the matched block
        BRPeer *peers[PEER_MAX_CONNECTIONS];
        size_t n = _BWCfPeers(manager, peers, PEER_MAX_CONNECTIONS);
        BRMerkleBlock *header = _BWCfBlockAtHeight(manager, manager->cfMatchHeight);

        if (n > 0 && header) {
            BRPeer *p = peers[0];

            for (size_t i = 0; i < n; i++) if (peers[i] == manager->downloadPeer) p = peers[i];
            manager->cfMatchBlockPeer = p;
            BWPeerSendGetFullBlocks(p, &header->blockHash, 1);
            _BWCfExpectReply(p);
        }
    }

    _BWCfRequestFilters(manager);
}

// a matched block arrived: check it against its filter, register its wallet transactions, and queue it as the merkle
// block holding them. returns false if it isn't the block being waited for
static int _BWCfMatchedBlock(BRPeerManager *manager, BRPeer *peer, BWFullBlock *block)
{
    BRMerkleBlock *header = (manager->cfMatchHeight) ? _BWCfBlockAtHeight(manager, manager->cfMatchHeight) : NULL;
    BWCfFilter *f = (array_count(manager->cfFilters) > 0) ? &manager->cfFilters[0] : NULL;
    size_t n = block->txCount, found = 0;
    uint8_t matched[n];

    if (! header || peer != manager->cfMatchBlockPeer || ! UInt256Eq(block->header->blockHash, header->blockHash)) {
        return 0;
    }

    manager->cfMatchBlockPeer = NULL;
    if (! f || f->height != manager->cfMatchHeight || ! f->data) { manager->cfMatchHeight = 0; return 1; }

    // the filter hashed to a filter header that 2 or more peers agreed on, so a filter that's wrong for its block
    // means the verified header chain is wrong: start filter header sync again, without the peer that sent it
    if (BWFilterMissesBlockScripts(f->data, f->len, block) != 0) {
        manager->cfWarning = "compact filters: a verified filter is wrong for its block, syncing filter headers again";
        manager_log("%s", manager->cfWarning);
        _BWCfBanAddress(manager, &f->source, "filter is missing a script from its block");
        _BWCfRestart(manager);
        return 1;
    }

    for (size_t i = 0; i < n; i++) { // in block order, so a tx spending an earlier one in the block is found too
        BRTransaction *tx = BWFullBlockTransaction(block, i);

        matched[i] = 0;
        if (! tx) continue;

        if (BRWalletTransactionForHash(manager->wallet, tx->txHash)) { // already known, e.g. from the mempool
            matched[i] = 1;
            BRTransactionFree(tx);
        }
        else if (BRWalletContainsTransaction(manager->wallet, tx) && BRWalletRegisterTransaction(manager->wallet, tx)) {
            matched[i] = 1;
        }
        else BRTransactionFree(tx);

        if (matched[i]) found++;
    }

    peer_log(peer, "compact filters: block #%"PRIu32" has %zu wallet transaction(s)%s", manager->cfMatchHeight, found,
             (found == 0) ? ", a false positive" : "");
    BRMerkleBlock *merkle = BWMerkleBlockFromTxHashes(header, block->txHashes, n, matched);

    merkle->height = header->height;
    array_add(manager->cfReady, merkle);
    manager->cfScanHeight = manager->cfMatchHeight;
    manager->cfMatchHeight = 0;
    free(f->data);
    array_rm(manager->cfFilters, 0);
    manager->cfWatchStale = 1; // the wallet may have used addresses, extend the gap limit before the next match
    return 1;
}

// a cfilter arrived for matching. returns false if it wasn't requested
static int _BWCfFilterReceived(BRPeerManager *manager, BRPeer *peer, UInt256 blockHash, const uint8_t *filter,
                               size_t filterLen)
{
    BWCfFilterRequest *r = NULL;
    uint32_t height = 0;

    for (size_t i = array_count(manager->cfFilterRequests); ! r && i > 0; i--) {
        if (manager->cfFilterRequests[i - 1].peer == peer) r = &manager->cfFilterRequests[i - 1];
    }

    if (! r) return 0;

    for (uint32_t h = r->next; ! height && h <= r->stop; h++) { // the next expected height first, they come in order
        BRMerkleBlock *b = _BWCfBlockAtHeight(manager, h);

        if (b && UInt256Eq(b->blockHash, blockHash)) height = h;
    }

    if (! height) return 0;
    r->next = height + 1;

    const UInt256 *prev = _BWCfFilterHeaderAt(manager, height - 1), *header = _BWCfFilterHeaderAt(manager, height);

    if (! prev || ! header ||
        ! UInt256Eq(BWCompactBlockFilterHeader(BWCompactBlockFilterHash(filter, filterLen), *prev), *header)) {
        _BWPeerManagerCompactFilterPeerBanned(manager, peer, "filter doesn't match the verified filter header");
        return 1;
    }

    if (height > manager->cfScanHeight && height - manager->cfScanHeight - 1 < array_count(manager->cfFilters)) {
        BWCfFilter *f = &manager->cfFilters[height - manager->cfScanHeight - 1];

        if (f->height == height && ! f->data) {
            f->data = malloc(filterLen ? filterLen : 1);
            assert(f->data != NULL);
            memcpy(f->data, filter, filterLen);
            f->len = filterLen;
            f->source = *peer;
        }
    }

    if (height >= r->stop) { // request complete
        for (size_t i = array_count(manager->cfFilterRequests); i > 0; i--) {
            if (&manager->cfFilterRequests[i - 1] == r) array_rm(manager->cfFilterRequests, i - 1);
        }
    }

    _BWCfGotReply(manager, peer);
    return 1;
}

// passes checked blocks to _peerRelayedBlock() in height order, from one thread at a time. info must belong to a
// connected peer, it's passed on. called without the lock held
static void _peerRelayedBlock(void *info, BRMerkleBlock *block);

static void _BWCfDrain(void *info)
{
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRMerkleBlock **ready;
    const char *warning;

    pthread_mutex_lock(&manager->lock);
    if (manager->cfDraining || array_count(manager->cfReady) == 0) { pthread_mutex_unlock(&manager->lock); return; }
    manager->cfDraining = 1;

    while (array_count(manager->cfReady) > 0) {
        size_t n = array_count(manager->cfReady);

        array_new(ready, n);
        array_add_array(ready, manager->cfReady, n);
        array_clear(manager->cfReady);
        pthread_mutex_unlock(&manager->lock);

        for (size_t i = 0; i < n; i++) _peerRelayedBlock(info, ready[i]); // takes ownership
        array_free(ready);
        pthread_mutex_lock(&manager->lock);

        // pending headers now in the chain
        size_t done = 0;

        while (done < array_count(manager->cfHeaders) &&
               manager->cfHeaders[done]->height <= manager->lastBlock->height) {
            BRMerkleBlockFree(manager->cfHeaders[done++]);
        }

        if (done > 0) array_rm_range(manager->cfHeaders, 0, done);

        // a block that didn't join the chain (lastBlock fell behind the scan): scan again from lastBlock
        if (array_count(manager->cfReady) == 0 && manager->cfMatchHeight == 0 &&
            manager->lastBlock->height < manager->cfScanHeight) {
            manager_log("compact filters: scanning again from block #%"PRIu32, manager->lastBlock->height);
            _BWCfFiltersClear(manager);
            manager->cfScanHeight = 0;
        }

        // verified filter headers far below lastBlock aren't needed again
        if (manager->lastBlock->height > manager->cfFilterBase + 2*BW_CF_HEADER_MARGIN &&
            array_count(manager->cfFilterHeaders) > BW_CF_HEADER_MARGIN) {
            size_t drop = manager->lastBlock->height - BW_CF_HEADER_MARGIN - manager->cfFilterBase;

            if (drop < array_count(manager->cfFilterHeaders)) {
                array_rm_range(manager->cfFilterHeaders, 0, drop);
                manager->cfFilterBase += (uint32_t)drop;
            }
        }

        _BWPeerManagerCompactFilterProgress(manager);
    }

    manager->cfDraining = 0;
    warning = manager->cfWarning, manager->cfWarning = NULL;
    pthread_mutex_unlock(&manager->lock);
    _BWCfFlushWarning(manager, warning);
}

// re-evaluates any request that was waiting on a peer that just left
static void _BWCfAfterPeerGone(BRPeerManager *manager)
{
    if (manager->cfRequest == BW_CF_REQUEST_RECENT) _BWCfEvaluateRecent(manager);
    else if (manager->cfRequest == BW_CF_REQUEST_DISPUTE) _BWCfEvaluateDispute(manager);
    if (manager->cfPhase == BW_CF_RESOLVE) _BWCfEvaluateResolve(manager, NULL);
    _BWPeerManagerCompactFilterProgress(manager);
}

// ---- peer callbacks ----

static void _BWCfFlushWarning(BRPeerManager *manager, const char *warning)
{
    if (warning) _BRPeerManagerNotifyIntegrityWarning(manager, warning);
}

static void _peerRelayedCfcheckpt(void *info, UInt256 stopHash, const UInt256 filterHeaders[], size_t count)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BWCfResponse *r;
    const char *warning;

    pthread_mutex_lock(&manager->lock);
    r = _BWCfFindResponse(manager->cfCheckptResponses, peer);

    if (manager->cfPhase == BW_CF_CHECKPOINTS && r && ! r->answered && UInt256Eq(stopHash, manager->cfCheckptStop)) {
        r->hashes = malloc((count ? count : 1)*sizeof(UInt256));
        assert(r->hashes != NULL);
        memcpy(r->hashes, filterHeaders, count*sizeof(UInt256));
        r->count = count;
        r->answered = 1;
        _BWCfGotReply(manager, peer);
        _BWPeerManagerCompactFilterProgress(manager);
    }

    warning = manager->cfWarning, manager->cfWarning = NULL;
    pthread_mutex_unlock(&manager->lock);
    _BWCfFlushWarning(manager, warning);
}

static void _peerRelayedCfheaders(void *info, UInt256 stopHash, UInt256 prevFilterHeader,
                                  const UInt256 filterHashes[], size_t count)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BWCfResponse *r;
    const char *warning;

    pthread_mutex_lock(&manager->lock);

    // a checkpointed interval: must chain from the checkpoint before it to the checkpoint at its end
    for (size_t i = 0; manager->cfPhase == BW_CF_INTERVALS && i < array_count(manager->cfIntervals); i++) {
        uint32_t k = manager->cfIntervalFirst + (uint32_t)i;
        BRMerkleBlock *end;
        UInt256 headers[BW_FILTER_CHECKPOINT_INTERVAL + 1];

        if (manager->cfIntervalPeers[i] != peer || manager->cfIntervals[i]) continue;
        end = _BWCfBlockAtHeight(manager, (k + 1)*BW_FILTER_CHECKPOINT_INTERVAL);
        if (! end || ! UInt256Eq(end->blockHash, stopHash)) continue;

        if (count != _BWCfIntervalLength(k) || ! UInt256Eq(prevFilterHeader, _BWCfIntervalPrev(manager, k))) {
            _BWPeerManagerCompactFilterPeerBanned(manager, peer, "cfheaders don't start at the filter checkpoint");
            break;
        }

        BWFilterHeadersFromHashes(prevFilterHeader, filterHashes, count, headers);

        if (! UInt256Eq(headers[count - 1], manager->cfCheckpoints[k])) {
            _BWPeerManagerCompactFilterPeerBanned(manager, peer, "cfheaders don't end at the filter checkpoint");
            break;
        }

        manager->cfIntervals[i] = malloc(count*sizeof(UInt256));
        assert(manager->cfIntervals[i] != NULL);
        memcpy(manager->cfIntervals[i], filterHashes, count*sizeof(UInt256));
        _BWCfGotReply(manager, peer);
        break;
    }

    // a multi-peer request: recent headers, or a disputed checkpoint interval
    r = _BWCfFindResponse(manager->cfResponses, peer);

    if (r && ! r->answered && UInt256Eq(stopHash, manager->cfRequestStop)) {
        r->hashes = malloc((count ? count : 1)*sizeof(UInt256));
        assert(r->hashes != NULL);
        memcpy(r->hashes, filterHashes, count*sizeof(UInt256));
        r->count = count;
        r->prev = prevFilterHeader;
        r->answered = 1;
        _BWCfGotReply(manager, peer);

        if (manager->cfRequest == BW_CF_REQUEST_RECENT) _BWCfEvaluateRecent(manager);
        else if (manager->cfRequest == BW_CF_REQUEST_DISPUTE) _BWCfEvaluateDispute(manager);
    }

    _BWPeerManagerCompactFilterProgress(manager);
    warning = manager->cfWarning, manager->cfWarning = NULL;
    pthread_mutex_unlock(&manager->lock);
    _BWCfFlushWarning(manager, warning);
    _BWCfDrain(info);
}

static void _peerRelayedCfilter(void *info, UInt256 blockHash, const uint8_t *filter, size_t filterLen)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    const char *warning;

    pthread_mutex_lock(&manager->lock);

    for (size_t i = 0; manager->cfPhase == BW_CF_RESOLVE && i < array_count(manager->cfResolve); i++) {
        BWCfResponse *r = &manager->cfResolve[i];

        if (r->peer != peer || r->answered || ! UInt256Eq(blockHash, manager->cfResolveBlockHash)) continue;

        if (! UInt256Eq(BWCompactBlockFilterHash(filter, filterLen), r->hashes[0])) { // must be what it claimed
            _BWPeerManagerCompactFilterPeerBanned(manager, peer, "filter doesn't hash to its cfheaders hash");
        }
        else {
            manager->cfResolveFilters[i] = malloc(filterLen ? filterLen : 1);
            assert(manager->cfResolveFilters[i] != NULL);
            memcpy(manager->cfResolveFilters[i], filter, filterLen);
            manager->cfResolveFilterLens[i] = filterLen;
            r->answered = 1;
            _BWCfGotReply(manager, peer);
        }

        _BWCfEvaluateResolve(manager, NULL);
        break;
    }

    _BWCfFilterReceived(manager, peer, blockHash, filter, filterLen);
    _BWPeerManagerCompactFilterProgress(manager);
    warning = manager->cfWarning, manager->cfWarning = NULL;
    pthread_mutex_unlock(&manager->lock);
    _BWCfFlushWarning(manager, warning);
    _BWCfDrain(info);
}

static void _peerRelayedFullBlock(void *info, BWFullBlock *block)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    const char *warning;

    pthread_mutex_lock(&manager->lock);

    if (manager->cfPhase == BW_CF_RESOLVE && manager->cfResolveBlockPeer == peer &&
        UInt256Eq(block->header->blockHash, manager->cfResolveBlockHash)) {
        manager->cfResolveBlockPeer = NULL;
        _BWCfGotReply(manager, peer);
        _BWCfEvaluateResolve(manager, block);
    }
    else if (_BWCfMatchedBlock(manager, peer, block)) _BWCfGotReply(manager, peer);

    _BWPeerManagerCompactFilterProgress(manager);
    warning = manager->cfWarning, manager->cfWarning = NULL;
    pthread_mutex_unlock(&manager->lock);
    BWFullBlockFree(block);
    _BWCfFlushWarning(manager, warning);
    _BWCfDrain(info);
}

// a compact filter download peer starts the header download, or waits while the window is full. once headers are
// synced, filter headers and filters are next: progress requests them, and each request has its own timeout
static void _BWCfStartDownloadPeer(BRPeerManager *manager, BRPeer *peer)
{
    if (_BWCfTip(manager)->height >= BRPeerLastBlock(peer)) return;

    if (_BWCfWindowFull(manager)) { // headers continue once blocks in the window are checked
        manager->cfHeadersPaused = 1;
        BWPeerSetHeaderSyncPaused(peer, 1);
    }
    else { // in batches the peer requests itself, continuing from the pending headers past lastBlock if there are any.
           // we do not reset connect failure count yet incase this request times out
        manager->cfHeadersPaused = 0;
        BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // schedule sync timeout
        _BWCfSendGetheaders(manager, peer);
    }
}

// the compact filter download peer left: another connected compact filter peer takes over, so sync goes on without
// waiting for a new connection. returns false if there isn't one
static int _BWCfReplaceDownloadPeer(BRPeerManager *manager, BRPeer *gone)
{
    BRPeer *peers[PEER_MAX_CONNECTIONS], *peer = NULL;
    size_t n = _BWCfPeers(manager, peers, PEER_MAX_CONNECTIONS);

    for (size_t i = 0; i < n; i++) {
        if (peers[i] == gone || ! _BWPeerManagerPeerModeAllowed(manager, peers[i])) continue;
        if (! peer || BRPeerLastBlock(peers[i]) > BRPeerLastBlock(peer)) peer = peers[i];
    }

    if (! peer || BRPeerLastBlock(peer) + 10 < manager->lastBlock->height) return 0;
    manager->downloadPeer = peer;
    manager->isConnected = 1;
    if (BRPeerLastBlock(peer) > manager->estimatedHeight) manager->estimatedHeight = BRPeerLastBlock(peer);
    peer_log(peer, "download peer syncs with compact filters, taking over from a peer that disconnected");
    BRPeerSetCurrentBlockHeight(peer, manager->lastBlock->height);
    _BRPeerManagerPublishPendingTx(manager, peer);
    if (manager->lastBlock->height < BRPeerLastBlock(peer)) _BWCfStartDownloadPeer(manager, peer);
    return 1;
}

// connected peers other than except
static int _BWPeerManagerConnectedCount(BRPeerManager *manager, const BRPeer *except)
{
    int count = 0;

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];

        if (p != except && BRPeerConnectStatus(p) == BRPeerStatusConnected) count++;
    }

    return count;
}

static void _peerConnected(void *info)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRPeerCallbackInfo *peerInfo;
    time_t now = time(NULL);

    pthread_mutex_lock(&manager->lock);
    if (peer->timestamp > now + 2*60*60 || peer->timestamp < now - 2*60*60) peer->timestamp = now; // sanity check

    // TODO: XXX does this work with 0.11 pruned nodes?
    if ((peer->services & manager->params->services) != manager->params->services) {
        peer_log(peer, "unsupported node type");
        _BRPeerManagerPeerRejected(manager, peer);
    }
    else if ((peer->services & SERVICES_NODE_NETWORK) != SERVICES_NODE_NETWORK) {
        peer_log(peer, "node doesn't carry full blocks");
        _BRPeerManagerPeerRejected(manager, peer);
    }
    else if (BRPeerLastBlock(peer) + 10 < manager->lastBlock->height) {
        peer_log(peer, "node isn't synced");
        _BRPeerManagerPeerRejected(manager, peer);
    }
    else if (BWPeerCompactFilterMode(peer) &&
             (peer->services & BW_SERVICES_NODE_COMPACT_FILTERS) != BW_SERVICES_NODE_COMPACT_FILTERS) {
        peer_log(peer, "node doesn't serve compact block filters");
        _BRPeerManagerPeerRejected(manager, peer);
    }
    else if (! BWPeerCompactFilterMode(peer) && BRPeerVersion(peer) >= 70011 &&
             (peer->services & SERVICES_NODE_BLOOM) != SERVICES_NODE_BLOOM) {
        peer_log(peer, "node doesn't support SPV mode");
        _BRPeerManagerPeerRejected(manager, peer);
    }
    else if (manager->syncStartHeight == 0 && manager->maxConnectCount < manager->syncConnectCount &&
             peer != manager->downloadPeer && _BWPeerManagerConnectedCount(manager, peer) >= manager->maxConnectCount) {
        peer_log(peer, "synced, retiring extra connection");
        peer->flags |= PEER_FLAG_RETIRED;
        BRPeerDisconnect(peer);
    }
    else if (! _BWPeerManagerPeerModeAllowed(manager, peer)) { // the filter mode changed while it was connecting
        peer_log(peer, "%s peer not used in the current filter mode", BWPeerCompactFilterMode(peer) ?
                 "compact filter" : "bloom filter");
        BRPeerDisconnect(peer);
    }
    else if (manager->downloadPeer && // check if we should stick with the existing download peer
             (BRPeerLastBlock(manager->downloadPeer) >= BRPeerLastBlock(peer) ||
              manager->lastBlock->height >= BRPeerLastBlock(peer))) {
        if (manager->lastBlock->height >= BRPeerLastBlock(peer)) { // only load bloom filter if we're done syncing
            manager->connectFailureCount = 0; // also reset connect failure count if we're already synced
            peerInfo = calloc(1, sizeof(*peerInfo));
            assert(peerInfo != NULL);
            peerInfo->peer = peer;
            peerInfo->manager = manager;

            if (BWPeerCompactFilterMode(peer) || _BWPeerManagerCompactFilterActive(manager)) {
                _BRPeerManagerPublishPendingTx(manager, peer);
                BRPeerSendPing(peer, peerInfo, _mempoolDone); // no bloom filter or mempool message, see below
            }
            else {
                _BRPeerManagerLoadBloomFilter(manager, peer);
                _BRPeerManagerPublishPendingTx(manager, peer);
                BRPeerSendPing(peer, peerInfo, _loadBloomFilterDone);
            }
        }
        else if (manager->privacyShieldEnabled && !manager->privacyShieldRunning &&
                 !manager->verifyPeer && peer != manager->downloadPeer &&
                 manager->lastBlock->height < manager->estimatedHeight &&
                 ! BWPeerCompactFilterMode(peer) && ! _BWPeerManagerCompactFilterActive(manager)) {
            // This peer is suitable but not better than the download peer.
            // Assign it as the privacy verification peer with a different bloom filter.
            // (the privacy shield is bloom filter only, compact filters don't reveal wallet addresses to peers)
            _BRPeerManagerStartPrivacyShield(manager, peer);
        }
    }
    else { // select the peer with the lowest ping time to download the chain from if we're behind
        // BUG: XXX a malicious peer can report a higher lastblock to make us select them as the download peer, if
        // two peers agree on lastblock, use one of those two instead
        for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
            BRPeer *p = manager->connectedPeers[i - 1];

            if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
            if (! _BWPeerManagerPeerModeAllowed(manager, p)) continue; // being disconnected after a mode change

            if (manager->filterMode == BWFilterModeBoth && BWPeerCompactFilterMode(p) != BWPeerCompactFilterMode(peer)) {
                // prefer a compact filter peer, unless it's behind by more than the 10 blocks allowed for a synced
                // node above (peers report their tip at handshake time, so a block or two apart is normal)
                if (BWPeerCompactFilterMode(p) && BRPeerLastBlock(p) + 10 >= BRPeerLastBlock(peer)) peer = p;
                continue;
            }

            if ((BRPeerPingTime(p) < BRPeerPingTime(peer) && BRPeerLastBlock(p) >= BRPeerLastBlock(peer)) ||
                BRPeerLastBlock(p) > BRPeerLastBlock(peer)) peer = p;
        }

        if (manager->downloadPeer) {
            peer_log(peer, "selecting new download peer with higher reported lastblock");
            BRPeerDisconnect(manager->downloadPeer);
        }

        manager->downloadPeer = peer;
        manager->isConnected = 1;
        if (! BWPeerCompactFilterMode(peer)) _BWPeerManagerCompactFilterReset(manager); // headers not checked by bloom
        manager->estimatedHeight = BRPeerLastBlock(peer);
        peer_log(peer, "download peer syncs with %s", BWPeerCompactFilterMode(peer) ? "compact filters" :
                 "bloom filters");
        if (! BWPeerCompactFilterMode(peer)) _BRPeerManagerLoadBloomFilter(manager, peer);
        BRPeerSetCurrentBlockHeight(peer, manager->lastBlock->height);
        _BRPeerManagerPublishPendingTx(manager, peer);

        if (BWPeerCompactFilterMode(peer) && manager->lastBlock->height < BRPeerLastBlock(peer)) {
            _BWCfStartDownloadPeer(manager, peer);
        }
        else if (_BWCfTip(manager)->height < BRPeerLastBlock(peer)) { // start blockchain sync
            UInt256 locators[_BRPeerManagerBlockLocators(manager, NULL, 0)];
            size_t count = _BRPeerManagerBlockLocators(manager, locators, sizeof(locators)/sizeof(*locators));

            BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // schedule sync timeout

            // request just block headers up to a week before earliestKeyTime, and then merkleblocks after that
            // we do not reset connect failure count yet incase this request times out
            if (manager->lastBlock->timestamp + 7*24*60*60 >= manager->earliestKeyTime) {
                BRPeerSendGetblocks(peer, locators, count, UINT256_ZERO);
            }
            else BRPeerSendGetheaders(peer, locators, count, UINT256_ZERO);
        }
        else { // we're already synced
            manager->connectFailureCount = 0; // reset connect failure count
            _BRPeerManagerLoadMempools(manager);
        }
    }

    // a new compact filter peer can answer filter header requests
    if (BWPeerCompactFilterMode(peer) && BRPeerConnectStatus(peer) == BRPeerStatusConnected) {
        if (manager->cfPhase == BW_CF_SYNCED) manager->connectFailureCount = 0; // as for a synced bloom peer
        _BWPeerManagerCompactFilterProgress(manager);
    }

    pthread_mutex_unlock(&manager->lock);
    if (BRPeerConnectStatus(peer) == BRPeerStatusConnected) _BWCfDrain(info);
}

static void _peerDisconnected(void *info, int error)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRTxPeerList *peerList;
    int willSave = 0, willReconnect = 0, txError = 0;
    size_t txCount = 0;

    //free(info);
    pthread_mutex_lock(&manager->lock);

    void *txInfo[array_count(manager->publishedTx)];
    void (*txCallback[array_count(manager->publishedTx)])(void *, int);

    // retired on purpose once synced: keep it in the saved peers, and don't count it as a failed connection
    if ((peer->flags & PEER_FLAG_RETIRED) != 0) error = 0;

    if (error == EPROTO) { // if it's protocol error, the peer isn't following standard policy
        _BRPeerManagerPeerMisbehavin(manager, peer);
    }
    else if (error) { // timeout or some non-protocol related network error
        _BRPeerManagerApiPeerFailed(manager, peer);

        for (size_t i = array_count(manager->peers); i > 0; i--) {
            if (BRPeerEq(&manager->peers[i - 1], peer)) array_rm(manager->peers, i - 1);
        }

        manager->connectFailureCount++;

        // publish timeouts are only scheduled on peers that finished the handshake, so a peer that timed out while
        // still connecting (it never sent its version) says nothing about a pending publish and must not cancel it
        int completedHandshake = (BRPeerVersion(peer) != 0);

        // if a connected peer timed out and there's pending tx publish callbacks, the tx publish timed out
        if (error == ETIMEDOUT && completedHandshake && (peer != manager->downloadPeer || manager->syncStartHeight == 0 ||
                                                         array_count(manager->connectedPeers) == 1)) txError = ETIMEDOUT;
    }

    for (size_t i = array_count(manager->txRelays); i > 0; i--) {
        peerList = &manager->txRelays[i - 1];

        for (size_t j = array_count(peerList->peers); j > 0; j--) {
            if (BRPeerEq(&peerList->peers[j - 1], peer)) array_rm(peerList->peers, j - 1);
        }
    }

    if (peer == manager->downloadPeer) { // download peer disconnected
        manager->isConnected = 0;
        manager->downloadPeer = NULL;
        if (manager->privacyShieldRunning) _BRPeerManagerStopPrivacyShield(manager);
        if (manager->connectFailureCount > MAX_CONNECT_FAILURES) manager->connectFailureCount = MAX_CONNECT_FAILURES;
        if (BWPeerCompactFilterMode(peer)) _BWCfReplaceDownloadPeer(manager, peer);
    }

    if (peer == manager->verifyPeer) { // verification peer disconnected
        peer_log(peer, "PRIVACY: verification peer disconnected");
        _BRPeerManagerStopPrivacyShield(manager);
    }

    if (! manager->isConnected && manager->connectFailureCount == MAX_CONNECT_FAILURES) {
        _BRPeerManagerSyncStopped(manager);

        // clear out stored peers so we get a fresh list from DNS on next connect attempt
        array_clear(manager->peers);
        _BRPeerManagerApiPeersReset(manager);
        txError = ENOTCONN; // trigger any pending tx publish callbacks
        willSave = 1;
        peer_log(peer, "sync failed");
    }
    else if (manager->connectFailureCount < MAX_CONNECT_FAILURES) willReconnect = 1;

    if (txError) {
        UInt256 unrelayed[array_count(manager->publishedTx) + 1];
        size_t unrelayedCount = 0;

        for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
            if (manager->publishedTx[i - 1].callback == NULL) continue;

            BRTransaction *tx = manager->publishedTx[i - 1].tx;
            UInt256 txHash = manager->publishedTxHashes[i - 1];

            peer_log(peer, "transaction canceled: %s", strerror(txError));
            txInfo[txCount] = manager->publishedTx[i - 1].info;
            txCallback[txCount] = manager->publishedTx[i - 1].callback;
            txCount++;
            array_rm(manager->publishedTxHashes, i - 1);
            array_rm(manager->publishedTx, i - 1);

            if (BRWalletTransactionForHash(manager->wallet, txHash) == tx) {
                // the wallet registered this tx when a peer requested it, so the wallet owns it: don't free it here.
                // nothing relayed it back, so drop it (below) rather than leave a send the network never accepted
                // pending in the wallet, where its change output could be spent by the next send
                if (_BRTxPeerListCount(manager->txRelays, txHash) == 0 && tx->blockHeight == TX_UNCONFIRMED) {
                    unrelayed[unrelayedCount++] = txHash;
                }
            }
            else BRTransactionFree(tx);
        }

        if (unrelayedCount > 0) {
            // BRWalletRemoveTransaction() also frees any tx that spends the removed one, and those can still be in
            // publishedTx, so note which remaining entries the wallet owns, then drop the ones it freed
            size_t publishedCount = array_count(manager->publishedTx);
            int walletOwned[publishedCount + 1];

            for (size_t i = 0; i < publishedCount; i++) {
                walletOwned[i] = (BRWalletTransactionForHash(manager->wallet, manager->publishedTxHashes[i]) ==
                                  manager->publishedTx[i].tx);
            }

            for (size_t i = 0; i < unrelayedCount; i++) {
                peer_log(peer, "removing unrelayed tx: %s", u256hex(unrelayed[i]));
                BRWalletRemoveTransaction(manager->wallet, unrelayed[i]);
            }

            for (size_t i = publishedCount; i > 0; i--) {
                // entries left here have no callback (all pending ones were collected above), so just drop them
                if (! walletOwned[i - 1] || BRWalletTransactionForHash(manager->wallet, manager->publishedTxHashes[i - 1])) {
                    continue;
                }

                array_rm(manager->publishedTxHashes, i - 1);
                array_rm(manager->publishedTx, i - 1);
            }
        }
    }

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        if (manager->connectedPeers[i - 1] != peer) continue;
        array_rm(manager->connectedPeers, i - 1);
        break;
    }

    _BWCfPeerGone(manager, peer);
    _BWCfAfterPeerGone(manager);
    const char *cfWarning = manager->cfWarning;

    manager->cfWarning = NULL;
    BRPeerFree(peer);
    pthread_mutex_unlock(&manager->lock);
    _BWCfFlushWarning(manager, cfWarning);

    for (size_t i = 0; i < txCount; i++) {
        txCallback[i](txInfo[i], txError);
    }

    if (willSave && manager->savePeers) manager->savePeers(manager->info, 1, NULL, 0);
    if (willSave && manager->syncStopped) manager->syncStopped(manager->info, error);
    if (willReconnect) BRPeerManagerConnect(manager); // try connecting to another peer
    if (manager->txStatusUpdate) manager->txStatusUpdate(manager->info);
}

static void _peerRelayedPeers(void *info, const BRPeer peers[], size_t peersCount)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    time_t now = time(NULL);

    pthread_mutex_lock(&manager->lock);
    peer_log(peer, "relayed %zu peer(s)", peersCount);

    array_add_array(manager->peers, peers, peersCount);
    qsort(manager->peers, array_count(manager->peers), sizeof(*manager->peers), _peerTimestampCompare);

    // limit total to 2500 peers
    if (array_count(manager->peers) > 2500) array_set_count(manager->peers, 2500);
    peersCount = array_count(manager->peers);

    // remove peers more than 3 hours old, or until there are only 1000 left
    while (peersCount > 1000 && manager->peers[peersCount - 1].timestamp + 3*60*60 < now) peersCount--;
    array_set_count(manager->peers, peersCount);

    BRPeer save[peersCount];

    for (size_t i = 0; i < peersCount; i++) save[i] = manager->peers[i];
    pthread_mutex_unlock(&manager->lock);

    // peer relaying is complete when we receive <1000
    if (peersCount > 1 && peersCount < 1000 &&
        manager->savePeers) manager->savePeers(manager->info, 1, save, peersCount);
}

// a compact filter peer announced a block. headers are requested with the chain's block locators, which a node finds
// after a reorg too. during a header download only the download peer asks, other peers' headers would repeat its: a
// peer sent a full batch asks for the next one itself, so one request from another peer streams the rest of the chain
// from it too. no pending headers isn't enough to tell, headers a week before earliestKeyTime join the chain directly
static void _peerBlockAnnounced(void *info)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    pthread_mutex_lock(&manager->lock);

    if (_BWPeerManagerCompactFilterActive(manager) && BWPeerCompactFilterMode(peer) &&
        (peer == manager->downloadPeer ||
         (array_count(manager->cfHeaders) == 0 && manager->lastBlock->height >= manager->estimatedHeight))) {
        _BWCfSendGetheaders(manager, peer);
    }

    pthread_mutex_unlock(&manager->lock);
}

static void _peerRelayedTx(void *info, BRTransaction *tx)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    void *txInfo = NULL;
    void (*txCallback)(void *, int) = NULL;
    int isWalletTx = 0, hasPendingCallbacks = 0;
    size_t relayCount = 0;

    pthread_mutex_lock(&manager->lock);
    peer_log(peer, "relayed tx: %s", u256hex(tx->txHash));

    for (size_t i = array_count(manager->publishedTx); i > 0; i--) { // see if tx is in list of published tx
        if (UInt256Eq(manager->publishedTxHashes[i - 1], tx->txHash)) {
            txInfo = manager->publishedTx[i - 1].info;
            txCallback = manager->publishedTx[i - 1].callback;
            manager->publishedTx[i - 1].info = NULL;
            manager->publishedTx[i - 1].callback = NULL;
            relayCount = _BRTxPeerListAddPeer(&manager->txRelays, tx->txHash, peer);
        }
        else if (manager->publishedTx[i - 1].callback != NULL) hasPendingCallbacks = 1;
    }

    // cancel tx publish timeout if no publish callbacks are pending, and syncing is done or this is not downloadPeer
    if (! hasPendingCallbacks && (manager->syncStartHeight == 0 || peer != manager->downloadPeer) &&
        ! _BWCfAwaiting(manager, peer)) { // a compact filter reply it owes keeps its timeout
        BRPeerScheduleDisconnect(peer, -1); // cancel publish tx timeout
    }

    // a compact filter peer relays every transaction in its mempool (there's no bloom filter), so only wallet
    // transactions are registered from it. BRWalletRegisterTransaction() keeps every unconfirmed non-wallet tx it's
    // given, which would grow without bound
    if ((manager->syncStartHeight == 0 && ! BWPeerCompactFilterMode(peer)) ||
        BRWalletContainsTransaction(manager->wallet, tx)) {
        isWalletTx = BRWalletRegisterTransaction(manager->wallet, tx);
        if (isWalletTx) tx = BRWalletTransactionForHash(manager->wallet, tx->txHash);
    }
    else {
        BRTransactionFree(tx);
        tx = NULL;
    }

    if (tx && isWalletTx) {
        // reschedule sync timeout
        if (manager->syncStartHeight > 0 && peer == manager->downloadPeer) {
            BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT);
        }

        if (BRWalletAmountSentByTx(manager->wallet, tx) > 0 && BRWalletTransactionIsValid(manager->wallet, tx)) {
            _BRPeerManagerAddTxToPublishList(manager, tx, NULL, NULL); // add valid send tx to mempool
        }

        // keep track of how many peers have or relay a tx, this indicates how likely the tx is to confirm
        // (we only need to track this after syncing is complete)
        if (manager->syncStartHeight == 0) relayCount = _BRTxPeerListAddPeer(&manager->txRelays, tx->txHash, peer);

        _BRTxPeerListRemovePeer(manager->txRequests, tx->txHash, peer);

        if (manager->bloomFilter != NULL) { // check if bloom filter is already being updated
            BRAddress addrs[SEQUENCE_GAP_LIMIT_EXTERNAL + SEQUENCE_GAP_LIMIT_INTERNAL];
            UInt160 hash;

            // the transaction likely consumed one or more wallet addresses, so check that at least the next <gap limit>
            // unused addresses are still matched by the bloom filter
            BRWalletUnusedAddrs(manager->wallet, addrs, SEQUENCE_GAP_LIMIT_EXTERNAL, 0);
            BRWalletUnusedAddrs(manager->wallet, addrs + SEQUENCE_GAP_LIMIT_EXTERNAL, SEQUENCE_GAP_LIMIT_INTERNAL, 1);

            for (size_t i = 0; i < SEQUENCE_GAP_LIMIT_EXTERNAL + SEQUENCE_GAP_LIMIT_INTERNAL; i++) {
                if (! BRAddressHash160(&hash, addrs[i].s) ||
                    BRBloomFilterContainsData(manager->bloomFilter, hash.u8, sizeof(hash))) continue;
                if (manager->bloomFilter) BRBloomFilterFree(manager->bloomFilter);
                manager->bloomFilter = NULL; // reset bloom filter so it's recreated with new wallet addresses
                _BRPeerManagerUpdateFilter(manager);
                break;
            }
        }
    }

    // set timestamp when tx is verified
    if (tx && relayCount >= manager->maxConnectCount && tx->blockHeight == TX_UNCONFIRMED && tx->timestamp == 0) {
        _BRPeerManagerUpdateTx(manager, &tx->txHash, 1, TX_UNCONFIRMED, (uint32_t)time(NULL));
    }

    if (txCallback) _BRPeerManagerCancelPublishTimeouts(manager);
    pthread_mutex_unlock(&manager->lock);
    if (txCallback) txCallback(txInfo, 0);
}

static void _peerHasTx(void *info, UInt256 txHash)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRTransaction *tx;
    void *txInfo = NULL;
    void (*txCallback)(void *, int) = NULL;
    int isWalletTx = 0, hasPendingCallbacks = 0;
    size_t relayCount = 0;

    pthread_mutex_lock(&manager->lock);
    tx = BRWalletTransactionForHash(manager->wallet, txHash);
    peer_log(peer, "has tx: %s", u256hex(txHash));

    for (size_t i = array_count(manager->publishedTx); i > 0; i--) { // see if tx is in list of published tx
        if (UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) {
            if (! tx) tx = manager->publishedTx[i - 1].tx;
            txInfo = manager->publishedTx[i - 1].info;
            txCallback = manager->publishedTx[i - 1].callback;
            manager->publishedTx[i - 1].info = NULL;
            manager->publishedTx[i - 1].callback = NULL;
            relayCount = _BRTxPeerListAddPeer(&manager->txRelays, txHash, peer);
        }
        else if (manager->publishedTx[i - 1].callback != NULL) hasPendingCallbacks = 1;
    }

    // cancel tx publish timeout if no publish callbacks are pending, and syncing is done or this is not downloadPeer
    if (! hasPendingCallbacks && (manager->syncStartHeight == 0 || peer != manager->downloadPeer) &&
        ! _BWCfAwaiting(manager, peer)) { // a compact filter reply it owes keeps its timeout
        BRPeerScheduleDisconnect(peer, -1); // cancel publish tx timeout
    }

    if (tx) {
        isWalletTx = BRWalletRegisterTransaction(manager->wallet, tx);
        if (isWalletTx) tx = BRWalletTransactionForHash(manager->wallet, tx->txHash);

        // reschedule sync timeout
        if (manager->syncStartHeight > 0 && peer == manager->downloadPeer && isWalletTx) {
            BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT);
        }

        // keep track of how many peers have or relay a tx, this indicates how likely the tx is to confirm
        // (we only need to track this after syncing is complete)
        if (manager->syncStartHeight == 0) relayCount = _BRTxPeerListAddPeer(&manager->txRelays, txHash, peer);

        // set timestamp when tx is verified
        if (relayCount >= manager->maxConnectCount && tx && tx->blockHeight == TX_UNCONFIRMED && tx->timestamp == 0) {
            _BRPeerManagerUpdateTx(manager, &txHash, 1, TX_UNCONFIRMED, (uint32_t)time(NULL));
        }

        _BRTxPeerListRemovePeer(manager->txRequests, txHash, peer);
    }

    if (txCallback) _BRPeerManagerCancelPublishTimeouts(manager);
    pthread_mutex_unlock(&manager->lock);
    if (txCallback) txCallback(txInfo, 0);
}

static void _peerRejectedTx(void *info, UInt256 txHash, uint8_t code)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    BRTransaction *tx, *t;

    pthread_mutex_lock(&manager->lock);
    peer_log(peer, "rejected tx: %s", u256hex(txHash));
    tx = BRWalletTransactionForHash(manager->wallet, txHash);
    _BRTxPeerListRemovePeer(manager->txRequests, txHash, peer);

    if (tx) {
        if (_BRTxPeerListRemovePeer(manager->txRelays, txHash, peer) && tx->blockHeight == TX_UNCONFIRMED) {
            // set timestamp 0 to mark tx as unverified
            _BRPeerManagerUpdateTx(manager, &txHash, 1, TX_UNCONFIRMED, 0);
        }

        // if we get rejected for any reason other than double-spend, the peer is likely misconfigured
        if (code != REJECT_SPENT && BRWalletAmountSentByTx(manager->wallet, tx) > 0) {
            for (size_t i = 0; i < tx->inCount; i++) { // check that all inputs are confirmed before dropping peer
                t = BRWalletTransactionForHash(manager->wallet, tx->inputs[i].txHash);
                if (! t || t->blockHeight != TX_UNCONFIRMED) continue;
                tx = NULL;
                break;
            }

            if (tx) _BRPeerManagerPeerMisbehavin(manager, peer);
        }
    }

    pthread_mutex_unlock(&manager->lock);
    if (manager->txStatusUpdate) manager->txStatusUpdate(manager->info);
}

static int _BRPeerManagerVerifyBlock(BRPeerManager *manager, BRMerkleBlock *block, BRMerkleBlock *prev, BRPeer *peer)
{
    int r = 1;

    if (! prev || ! UInt256Eq(block->prevBlock, prev->blockHash) || block->height != prev->height + 1) r = 0;

    // check if we hit a difficulty transition, and find previous transition time
    if (r && (block->height % BLOCK_DIFFICULTY_INTERVAL) == 0) {
        BRMerkleBlock *b = block;
        UInt256 prevBlock;

        for (uint32_t i = 0; b && i < BLOCK_DIFFICULTY_INTERVAL; i++) {
            b = BRSetGet(manager->blocks, &b->prevBlock);
        }

        if (! b) {
            peer_log(peer, "missing previous difficulty tansition, can't verify block: %s", u256hex(block->blockHash));
            r = 0;
        }
        else prevBlock = b->prevBlock;

        while (b) { // free up some memory
            b = BRSetGet(manager->blocks, &prevBlock);
            if (b) prevBlock = b->prevBlock;

            if (b && (b->height % BLOCK_DIFFICULTY_INTERVAL) != 0) {
                BRSetRemove(manager->blocks, b);
                BRMerkleBlockFree(b);
            }
        }
    }

    // verify block difficulty
    if (r && ! manager->params->verifyDifficulty(block, manager->blocks)) {
        peer_log(peer, "relayed block with invalid difficulty target %x, blockHash: %s", block->target,
                 u256hex(block->blockHash));
        r = 0;
    }

    if (r) {
        BRMerkleBlock *checkpoint = BRSetGet(manager->checkpoints, block);

        // verify blockchain checkpoints
        if (checkpoint && ! BRMerkleBlockEq(block, checkpoint)) {
            peer_log(peer, "relayed a block that differs from the checkpoint at height %"PRIu32", blockHash: %s, "
                     "expected: %s", block->height, u256hex(block->blockHash), u256hex(checkpoint->blockHash));
            r = 0;
        }
    }

    return r;
}

// adds one relayed block to the chain and returns the orphan it connects, if any. sets *drain unless the block went to
// the privacy shield's comparison buffer
static BRMerkleBlock *_peerRelayedBlockOne(void *info, BRMerkleBlock *block, int *drain)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    // === PRIVACY SHIELD: blocks from the verification peer go into the comparison buffer ===
    if (manager->privacyShieldRunning && peer == manager->verifyPeer) {
        size_t txCount = BRMerkleBlockTxHashes(block, NULL, 0);
        UInt256 txHashes[txCount];
        txCount = BRMerkleBlockTxHashes(block, txHashes, txCount);

        pthread_mutex_lock(&manager->lock);
        BRMerkleBlock *prev = BRSetGet(manager->blocks, &block->prevBlock);
        if (prev) block->height = prev->height + 1;
        pthread_mutex_unlock(&manager->lock);

        // Buffer the verify peer's tx hashes for this block (for later cross-comparison)
        pthread_mutex_lock(&manager->privacyLock);
        _privacyBlockBufferAdd(manager, block->blockHash, block->height, txHashes, txCount);
        pthread_mutex_unlock(&manager->privacyLock);

        // Reschedule timeout so the verify peer doesn't get disconnected for being "idle"
        BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT);

        if ((block->height % 500) == 0) {
            peer_log(peer, "PRIVACY: verify peer relayed block #%"PRIu32, block->height);
        }

        // We don't process this block into the chain — the primary download peer does that.
        // We just keep the tx hash list for cross-validation.
        BRMerkleBlockFree(block);
        *drain = 0;
        return NULL;
    }

    // === PRIMARY download peer / normal peers: original block processing ===
    size_t txCount = BRMerkleBlockTxHashes(block, NULL, 0);
    UInt256 _txHashes[(sizeof(UInt256)*txCount <= 0x1000) ? txCount : 0],
            *txHashes = (sizeof(UInt256)*txCount <= 0x1000) ? _txHashes : malloc(txCount*sizeof(*txHashes));
    size_t i, j, fpCount = 0, saveCount = 0;
    BRMerkleBlock orphan, *b, *b2, *prev, *next = NULL;
    uint32_t txTime = 0;

    assert(txHashes != NULL);
    txCount = BRMerkleBlockTxHashes(block, txHashes, txCount);
    pthread_mutex_lock(&manager->lock);
    prev = BRSetGet(manager->blocks, &block->prevBlock);
    int cfActive = _BWPeerManagerCompactFilterActive(manager); // no bloom filter in compact filter mode

    if (prev) {
        txTime = block->timestamp/2 + prev->timestamp/2;
        block->height = prev->height + 1;
    }

    // track the observed bloom filter false positive rate using a low pass filter to smooth out variance
    // (skipped in fixed-peer mode: there the rate is deliberately pinned to
    // BLOOM_TRUSTED_FALSEPOSITIVE_RATE in _BRPeerManagerFindPeersV2() and must not be adapted
    // down or trip the "too high, disconnecting" sanity check below)
    if (peer == manager->downloadPeer && block->totalTx > 0 && UInt128IsZero(manager->fixedPeer.address) &&
        ! BWPeerCompactFilterMode(peer)) {
        for (i = 0; i < txCount; i++) { // wallet tx are not false-positives
            if (! BRWalletTransactionForHash(manager->wallet, txHashes[i])) fpCount++;
        }

        // moving average number of tx-per-block
        manager->averageTxPerBlock = manager->averageTxPerBlock*0.999 + block->totalTx*0.001;
        peer_log(peer, "user preferred fpRate: %f", manager->fpRate);

        // 1% low pass filter, also weights each block by total transactions, compared to the avarage
        manager->fpRate = manager->fpRate*(1.0 - 0.01*block->totalTx/manager->averageTxPerBlock) +
                          0.01*fpCount/manager->averageTxPerBlock;
        peer_log(peer, "adjusted preferred fpRate: %f", manager->fpRate);

        // false positive rate sanity check
        if (BRPeerConnectStatus(peer) == BRPeerStatusConnected &&
            manager->fpRate > BLOOM_DEFAULT_FALSEPOSITIVE_RATE*10.0) {
            peer_log(peer, "bloom filter false positive rate %f too high after %"PRIu32" blocks, disconnecting...",
                     manager->fpRate, manager->lastBlock->height + 1 - manager->filterUpdateHeight);

            //Resets the fpRate to the reduced fpRate to allow further connection
            manager->fpRate = BLOOM_REDUCED_FALSEPOSITIVE_RATE;

            BRPeerDisconnect(peer);
        }
        else if (manager->lastBlock->height + 500 < BRPeerLastBlock(peer) &&
                 manager->fpRate > BLOOM_REDUCED_FALSEPOSITIVE_RATE*10.0) {
            _BRPeerManagerUpdateFilter(manager); // rebuild bloom filter when it starts to degrade
        }
    }

    // ignore block headers that are newer than one week before earliestKeyTime (it's a header if it has 0 totalTx).
    // past that point every block in the chain must have been checked for wallet transactions: a merkleblock in bloom
    // filter mode, and in compact filter mode a block whose filter was checked. this keeps saved blocks and mode
    // switches safe
    if (block->totalTx == 0 && cfActive && (array_count(manager->cfHeaders) > 0 ||
        block->timestamp + 7*24*60*60 > manager->earliestKeyTime + 2*60*60)) {
        // compact filter headers past the cutoff wait in cfHeaders until their filters are checked
        if (_BWCfAddHeader(manager, peer, block)) _BWPeerManagerCompactFilterProgress(manager);
        block = NULL;
    }
    else if (block->totalTx == 0 && block->timestamp + 7*24*60*60 > manager->earliestKeyTime + 2*60*60) {
        BRMerkleBlockFree(block);
        block = NULL;
    }
    else if (manager->bloomFilter == NULL && ! cfActive) { // ignore incomplete blocks when a filter update is pending
        BRMerkleBlockFree(block);
        block = NULL;

        if (peer == manager->downloadPeer && manager->lastBlock->height < manager->estimatedHeight) {
            BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // reschedule sync timeout
            manager->connectFailureCount = 0; // reset failure count once we know our initial request didn't timeout
        }
    }
    else if (! prev) { // block is an orphan
        peer_log(peer, "relayed orphan block %s, previous %s, last block is %s, height %"PRIu32,
                 u256hex(block->blockHash), u256hex(block->prevBlock), u256hex(manager->lastBlock->blockHash),
                 manager->lastBlock->height);

        if (block->timestamp + 7*24*60*60 < time(NULL)) { // ignore orphans older than one week ago
            BRMerkleBlockFree(block);
            block = NULL;
        }
        else {
            // call getblocks, unless we already did with the previous block, or we're still syncing
            if (manager->lastBlock->height >= BRPeerLastBlock(peer) &&
                (! manager->lastOrphan || ! UInt256Eq(manager->lastOrphan->blockHash, block->prevBlock))) {
                UInt256 locators[_BRPeerManagerBlockLocators(manager, NULL, 0)];
                size_t locatorsCount = _BRPeerManagerBlockLocators(manager, locators,
                                                                   sizeof(locators)/sizeof(*locators));

                peer_log(peer, "calling getblocks");
                BRPeerSendGetblocks(peer, locators, locatorsCount, UINT256_ZERO);
            }

            BRSetAdd(manager->orphans, block); // BUG: limit total orphans to avoid memory exhaustion attack
            manager->lastOrphan = block;
        }
    }
    else if (! _BRPeerManagerVerifyBlock(manager, block, prev, peer)) { // block is invalid
        peer_log(peer, "relayed invalid block");
        BRMerkleBlockFree(block);
        block = NULL;
        _BRPeerManagerPeerMisbehavin(manager, peer);
    }
    else if (UInt256Eq(block->prevBlock, manager->lastBlock->blockHash)) { // new block extends main chain
        if ((block->height % 500) == 0 || txCount > 0 || block->height >= BRPeerLastBlock(peer)) {
            peer_log(peer, "adding block #%"PRIu32", false positive rate: %f", block->height, manager->fpRate);
        }

        BRSetAdd(manager->blocks, block);
        manager->lastBlock = block;
        if (txCount > 0) _BRPeerManagerUpdateTx(manager, txHashes, txCount, block->height, txTime);
        if (manager->downloadPeer) BRPeerSetCurrentBlockHeight(manager->downloadPeer, block->height);
        if (manager->verifyPeer) BRPeerSetCurrentBlockHeight(manager->verifyPeer, block->height);

        // Privacy shield: cross-validate this block's tx against what the verify peer reported
        if (manager->privacyShieldRunning && peer == manager->downloadPeer && txCount > 0) {
            _privacyCrossValidateBlock(manager, block->blockHash, txHashes, txCount);
        }

        // compact filter requests have their own timeouts, a checked block isn't a reply the download peer owed
        if (block->height < manager->estimatedHeight && peer == manager->downloadPeer && ! cfActive) {
            BRPeerScheduleDisconnect(peer, PROTOCOL_TIMEOUT); // reschedule sync timeout
            manager->connectFailureCount = 0; // reset failure count once we know our initial request didn't timeout
        }

        if ((block->height % BLOCK_DIFFICULTY_INTERVAL) == 0) saveCount = 1; // save transition block immediately

        if (block->height == manager->estimatedHeight) { // chain download is complete
            saveCount = (block->height % BLOCK_DIFFICULTY_INTERVAL) + BLOCK_DIFFICULTY_INTERVAL + 1;
            _BRPeerManagerLoadMempools(manager);

            // Privacy shield work is done once sync completes — verify peer becomes a regular peer
            if (manager->privacyShieldRunning) {
                manager_log("PRIVACY: sync complete, disabling privacy shield");
                _BRPeerManagerStopPrivacyShield(manager);
            }
        }
    }
    else if (BRSetContains(manager->blocks, block)) { // we already have the block (or at least the header)
        if ((block->height % 500) == 0 || txCount > 0 || block->height >= BRPeerLastBlock(peer)) {
            peer_log(peer, "relayed existing block #%"PRIu32, block->height);
        }

        b = manager->lastBlock;
        while (b && b->height > block->height) b = BRSetGet(manager->blocks, &b->prevBlock); // is block in main chain?

        if (BRMerkleBlockEq(b, block)) { // if it's not on a fork, set block heights for its transactions
            if (txCount > 0) _BRPeerManagerUpdateTx(manager, txHashes, txCount, block->height, txTime);
            if (block->height == manager->lastBlock->height) manager->lastBlock = block;
        }

        b = BRSetAdd(manager->blocks, block);

        if (b != block) {
            if (BRSetGet(manager->orphans, b) == b) BRSetRemove(manager->orphans, b);
            if (manager->lastOrphan == b) manager->lastOrphan = NULL;
            BRMerkleBlockFree(b);
        }
    }
    else if (manager->lastBlock->height < BRPeerLastBlock(peer) &&
             block->height > manager->lastBlock->height + 1) { // special case, new block mined durring rescan
        peer_log(peer, "marking new block #%"PRIu32" as orphan until rescan completes", block->height);
        BRSetAdd(manager->orphans, block); // mark as orphan til we're caught up
        manager->lastOrphan = block;
    }
    else if (block->height <= manager->params->checkpoints[manager->params->checkpointsCount - 1].height) { // old fork
        peer_log(peer, "ignoring block on fork older than most recent checkpoint, block #%"PRIu32", hash: %s",
                 block->height, u256hex(block->blockHash));
        BRMerkleBlockFree(block);
        block = NULL;
    }
    else { // new block is on a fork
        peer_log(peer, "chain fork reached height %"PRIu32, block->height);
        BRSetAdd(manager->blocks, block);

        if (block->height > manager->lastBlock->height) { // check if fork is now longer than main chain
            b = block;
            b2 = manager->lastBlock;

            while (b && b2 && ! BRMerkleBlockEq(b, b2)) { // walk back to where the fork joins the main chain
                b = BRSetGet(manager->blocks, &b->prevBlock);
                if (b && b->height < b2->height) b2 = BRSetGet(manager->blocks, &b2->prevBlock);
            }

            peer_log(peer, "reorganizing chain from height %"PRIu32", new height is %"PRIu32, b->height, block->height);

            _BWPeerManagerReorg(manager, b->height, block); // marks tx after the join point as unconfirmed

            b = block;

            while (b && b2 && b->height > b2->height) { // set transaction heights for new main chain
                size_t count = BRMerkleBlockTxHashes(b, NULL, 0);
                uint32_t height = b->height, timestamp = b->timestamp;

                if (count > txCount) {
                    txHashes = (txHashes != _txHashes) ? realloc(txHashes, count*sizeof(*txHashes)) :
                               malloc(count*sizeof(*txHashes));
                    assert(txHashes != NULL);
                    txCount = count;
                }

                count = BRMerkleBlockTxHashes(b, txHashes, count);
                b = BRSetGet(manager->blocks, &b->prevBlock);
                if (b) timestamp = timestamp/2 + b->timestamp/2;
                if (count > 0) BRWalletUpdateTransactions(manager->wallet, txHashes, count, height, timestamp);
            }

            manager->lastBlock = block;

            if (block->height == manager->estimatedHeight) { // chain download is complete
                saveCount = (block->height % BLOCK_DIFFICULTY_INTERVAL) + BLOCK_DIFFICULTY_INTERVAL + 1;
                _BRPeerManagerLoadMempools(manager);
            }
        }
    }

    if (txHashes != _txHashes) free(txHashes);

    if (block && block->height != BLOCK_UNKNOWN_HEIGHT) {
        if (block->height > manager->estimatedHeight) manager->estimatedHeight = block->height;

        // check if the next block was received as an orphan
        orphan.prevBlock = block->blockHash;
        next = BRSetRemove(manager->orphans, &orphan);
    }

    BWReorgEvent *reorg = manager->pendingReorg;
    BRMerkleBlock *saveFrom = block;
    int reorged = (reorg != NULL);

    manager->pendingReorg = NULL;

    if (reorg && ! block) { // a compact filter reorg moved lastBlock back to the fork, the saved chain is replaced
        saveFrom = manager->lastBlock;
        saveCount = (saveFrom->height % BLOCK_DIFFICULTY_INTERVAL) + BLOCK_DIFFICULTY_INTERVAL + 1;
    }

    BRMerkleBlock *saveBlocks[saveCount];

    for (i = 0, b = saveFrom; b && i < saveCount; i++) {
        assert(b->height != BLOCK_UNKNOWN_HEIGHT); // verify all blocks to be saved are in the chain
        saveBlocks[i] = b;
        b = BRSetGet(manager->blocks, &b->prevBlock);
    }

    // make sure the set of blocks to be saved starts at a difficulty interval
    j = (i > 0) ? saveBlocks[i - 1]->height % BLOCK_DIFFICULTY_INTERVAL : 0;
    if (j > 0) i -= (i > BLOCK_DIFFICULTY_INTERVAL - j) ? BLOCK_DIFFICULTY_INTERVAL - j : i;
    assert(i == 0 || (saveBlocks[i - 1]->height % BLOCK_DIFFICULTY_INTERVAL) == 0);
    pthread_mutex_unlock(&manager->lock);
    if (i > 0 && manager->saveBlocks) manager->saveBlocks(manager->info, (i > 1 ? 1 : 0), saveBlocks, i);

    if (reorg) { // before txStatusUpdate, so the app sees the reorg before the transactions it changed
        if (manager->reorgDetected) manager->reorgDetected(manager->info, reorg);
        _BWReorgEventFree(reorg);
    }

    if (((block && block->height != BLOCK_UNKNOWN_HEIGHT && block->height >= BRPeerLastBlock(peer)) || reorged) &&
        manager->txStatusUpdate) {
        manager->txStatusUpdate(manager->info); // notify that transaction confirmations may have changed
    }

    *drain = 1;
    return next;
}

static void _peerRelayedBlock(void *info, BRMerkleBlock *block)
{
    size_t drains = 0;
    int drain = 0;

    // a loop, not recursion per connected orphan: a long orphan chain overflowed the peer thread's stack
    while (block) {
        block = _peerRelayedBlockOne(info, block, &drain);
        if (drain) drains++;
    }

    // compact filter blocks a new header made ready, does nothing while already draining. as before, once per block
    // and after the whole orphan chain is in
    while (drains-- > 0) _BWCfDrain(info);
}

static void _peerDataNotfound(void *info, const UInt256 txHashes[], size_t txCount,
                             const UInt256 blockHashes[], size_t blockCount)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    pthread_mutex_lock(&manager->lock);

    for (size_t i = 0; i < txCount; i++) {
        _BRTxPeerListRemovePeer(manager->txRelays, txHashes[i], peer);
        _BRTxPeerListRemovePeer(manager->txRequests, txHashes[i], peer);
    }

    pthread_mutex_unlock(&manager->lock);
}

static void _peerSetFeePerKb(void *info, uint64_t feePerKb)
{
    BRPeer *p, *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
    uint64_t maxFeePerKb = 0, secondFeePerKb = 0;

    pthread_mutex_lock(&manager->lock);

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) { // find second highest fee rate
        p = manager->connectedPeers[i - 1];
        if (BRPeerConnectStatus(p) != BRPeerStatusConnected) continue;
        if (BRPeerFeePerKb(p) > maxFeePerKb) secondFeePerKb = maxFeePerKb, maxFeePerKb = BRPeerFeePerKb(p);
    }

    if (secondFeePerKb*3/2 > DEFAULT_FEE_PER_KB && secondFeePerKb*3/2 <= MAX_FEE_PER_KB &&
        secondFeePerKb*3/2 > BRWalletFeePerKb(manager->wallet)) {
        peer_log(peer, "increasing feePerKb to %"PRIu64" based on feefilter messages from peers", secondFeePerKb*3/2);
        BRWalletSetFeePerKb(manager->wallet, secondFeePerKb*3/2);
    }

    pthread_mutex_unlock(&manager->lock);
}

//static void _peerRequestedTxPingDone(void *info, int success)
//{
//    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
//    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
//    UInt256 txHash = ((BRPeerCallbackInfo *)info)->hash;
//
//    free(info);
//    pthread_mutex_lock(&manager->lock);
//
//    if (success && ! _BRTxPeerListHasPeer(manager->txRequests, txHash, peer)) {
//        _BRTxPeerListAddPeer(&manager->txRequests, txHash, peer);
//        BRPeerSendGetdata(peer, &txHash, 1, NULL, 0); // check if peer will relay the transaction back
//    }
//
//    pthread_mutex_unlock(&manager->lock);
//}

static BRTransaction *_peerRequestedTx(void *info, UInt256 txHash)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;
//    BRPeerCallbackInfo *pingInfo;
    BRTransaction *tx = NULL;
    void *txInfo = NULL;
    void (*txCallback)(void *, int) = NULL;
    int hasPendingCallbacks = 0, error = 0, canBeRelayedBack = 0;
    size_t connectedCount = 0;

    pthread_mutex_lock(&manager->lock);

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        if (BRPeerConnectStatus(manager->connectedPeers[i - 1]) == BRPeerStatusConnected) connectedCount++;
    }

    // A peer asking for the tx (getdata) hasn't validated it yet. With 2+ connected peers, BRPeerManagerPublishTx()
    // holds the downloadPeer back, so a valid tx is relayed back by the network (_peerHasTx/_peerRelayedTx), and only
    // then is the publish callback told it succeeded. A tx the network rejects (e.g. missing-inputs) is never relayed
    // back, so the publish times out (ETIMEDOUT in _peerDisconnected) instead of reporting a false success. With a
    // single peer (e.g. a trusted node) nothing can relay it back, so the getdata is still taken as success.
    canBeRelayedBack = (connectedCount > 1);

    for (size_t i = array_count(manager->publishedTx); i > 0; i--) {
        if (UInt256Eq(manager->publishedTxHashes[i - 1], txHash)) {
            tx = manager->publishedTx[i - 1].tx;

            if (tx && ! BRWalletTransactionIsValid(manager->wallet, tx)) {
                error = EINVAL;
                txInfo = manager->publishedTx[i - 1].info;
                txCallback = manager->publishedTx[i - 1].callback;
                array_rm(manager->publishedTx, i - 1);
                array_rm(manager->publishedTxHashes, i - 1);

                if (! BRWalletTransactionForHash(manager->wallet, txHash)) {
                    BRTransactionFree(tx);
                    tx = NULL;
                }
            }
            else if (! canBeRelayedBack) {
                txInfo = manager->publishedTx[i - 1].info;
                txCallback = manager->publishedTx[i - 1].callback;
                manager->publishedTx[i - 1].info = NULL;
                manager->publishedTx[i - 1].callback = NULL;
            }
            else if (manager->publishedTx[i - 1].callback != NULL) hasPendingCallbacks = 1; // wait for relay back
        }
        else if (manager->publishedTx[i - 1].callback != NULL) hasPendingCallbacks = 1;
    }

    // cancel tx publish timeout if no publish callbacks are pending, and syncing is done or this is not downloadPeer
    if (! hasPendingCallbacks && (manager->syncStartHeight == 0 || peer != manager->downloadPeer) &&
        ! _BWCfAwaiting(manager, peer)) { // a compact filter reply it owes keeps its timeout
        BRPeerScheduleDisconnect(peer, -1); // cancel publish tx timeout
    }

    if (tx && ! error) {
        // only count the requesting peer as a relay when nothing else can confirm the tx; otherwise a getdata would
        // keep a rejected tx looking relayed, and _requestUnrelayedTxGetdataDone() would never remove it
        if (! canBeRelayedBack) _BRTxPeerListAddPeer(&manager->txRelays, txHash, peer);
        BRWalletRegisterTransaction(manager->wallet, tx);
    }

//    pingInfo = calloc(1, sizeof(*pingInfo));
//    assert(pingInfo != NULL);
//    pingInfo->peer = peer;
//    pingInfo->manager = manager;
//    pingInfo->hash = txHash;
//    BRPeerSendPing(peer, pingInfo, _peerRequestedTxPingDone);
    pthread_mutex_unlock(&manager->lock);
    if (txCallback) txCallback(txInfo, error);
    return tx;
}

static int _peerNetworkIsReachable(void *info)
{
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    return (manager->networkIsReachable) ? manager->networkIsReachable(manager->info) : 1;
}

static void _peerThreadCleanup(void *info)
{
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    free(info);
    pthread_mutex_lock(&manager->lock);
    manager->peerThreadCount--;
    pthread_mutex_unlock(&manager->lock);
    if (manager->threadCleanup) manager->threadCleanup(manager->info);
}

static void _dummyThreadCleanup(void *info)
{
}

// returns a newly allocated BRPeerManager struct that must be freed by calling BRPeerManagerFree()
BRPeerManager *BRPeerManagerNew(const BRChainParams *params, BRWallet *wallet, uint32_t earliestKeyTime,
                                BRMerkleBlock *blocks[], size_t blocksCount,
                                const BRPeer peers[], size_t peersCount,
                                double fpRate)
{
    BRPeerManager *manager = calloc(1, sizeof(*manager));
    BRMerkleBlock orphan, *block = NULL;

    assert(manager != NULL);
    assert(params != NULL);
    assert(params->standardPort != 0);
    assert(wallet != NULL);
    assert(blocks != NULL || blocksCount == 0);
    assert(peers != NULL || peersCount == 0);
    manager->params = params;
    manager->wallet = wallet;
    manager->earliestKeyTime = earliestKeyTime;
    manager->averageTxPerBlock = 1400;
    manager->maxConnectCount = PEER_MAX_CONNECTIONS;
    manager->syncConnectCount = PEER_MAX_CONNECTIONS;
    array_new(manager->peers, peersCount);
    if (peers) array_add_array(manager->peers, peers, peersCount);
    qsort(manager->peers, array_count(manager->peers), sizeof(*manager->peers), _peerTimestampCompare);
    array_new(manager->apiPeers, 0);
    array_new(manager->cfApiPeers, 0);
    manager->filterMode = BWFilterModeBloom;
    array_new(manager->cfHeaders, 0);
    manager->cfHeaderWindow = BW_CF_HEADER_WINDOW;
    array_new(manager->cfFork, 0);
    array_new(manager->bannedPeers, 0);
    array_new(manager->cfCheckptResponses, 0);
    array_new(manager->cfCheckpoints, 0);
    array_new(manager->cfFilterHeaders, 0);
    array_new(manager->cfIntervals, 0);
    array_new(manager->cfIntervalPeers, 0);
    array_new(manager->cfResponses, 0);
    array_new(manager->cfResolve, 0);
    array_new(manager->cfResolveFilters, 0);
    array_new(manager->cfResolveFilterLens, 0);
    array_new(manager->cfFilters, 0);
    array_new(manager->cfFilterRequests, 0);
    array_new(manager->cfReady, 0);
    array_new(manager->cfWatch, 0);
    array_new(manager->cfWatchItems, 0);
    array_new(manager->cfWatchLens, 0);
    manager->cfWatchStale = 1;
    array_new(manager->connectedPeers, PEER_MAX_CONNECTIONS);
    manager->blocks = BRSetNew(BRMerkleBlockHash, BRMerkleBlockEq, blocksCount);
    manager->orphans = BRSetNew(_BRPrevBlockHash, _BRPrevBlockEq, blocksCount); // orphans are indexed by prevBlock
    manager->checkpoints = BRSetNew(_BRBlockHeightHash, _BRBlockHeightEq, 100); // checkpoints are indexed by height
    manager->fpRate = fpRate; //loading the preferred rate

    for (size_t i = 0; i < manager->params->checkpointsCount; i++) {
        block = BRMerkleBlockNew();
        block->height = manager->params->checkpoints[i].height;
        block->blockHash = UInt256Reverse(manager->params->checkpoints[i].hash);
        block->timestamp = manager->params->checkpoints[i].timestamp;
        block->target = manager->params->checkpoints[i].target;
        BRSetAdd(manager->checkpoints, block);
        BRSetAdd(manager->blocks, block);
        if (i == 0 || block->timestamp + 7*24*60*60 < manager->earliestKeyTime) manager->lastBlock = block;
    }

    block = NULL;

    for (size_t i = 0; blocks && i < blocksCount; i++) {
        assert(blocks[i]->height != BLOCK_UNKNOWN_HEIGHT); // height must be saved/restored along with serialized block
        BRSetAdd(manager->orphans, blocks[i]);

        if ((blocks[i]->height % BLOCK_DIFFICULTY_INTERVAL) == 0 &&
            (! block || blocks[i]->height > block->height)) block = blocks[i]; // find last transition block
    }

    while (block) {
        BRSetAdd(manager->blocks, block);
        manager->lastBlock = block;
        orphan.prevBlock = block->prevBlock;
        BRSetRemove(manager->orphans, &orphan);
        orphan.prevBlock = block->blockHash;
        block = BRSetGet(manager->orphans, &orphan);
    }

    array_new(manager->txRelays, 10);
    array_new(manager->txRequests, 10);
    array_new(manager->publishedTx, 10);
    array_new(manager->publishedTxHashes, 10);
    pthread_mutex_init(&manager->lock, NULL);
    manager->threadCleanup = _dummyThreadCleanup;

    // Initialize privacy shield state
    manager->verifyPeer = NULL;
    manager->verifyBloomFilter = NULL;
    manager->privacyShieldEnabled = 0; // disabled by default, enable via BRPeerManagerSetPrivacyShieldEnabled
    manager->privacyShieldRunning = 0;
    manager->privacyOmissionCount = 0;
    manager->privacyOmissionCountAlt = 0;
    manager->privacyBlockBuffer = calloc(PRIVACY_BLOCK_BUFFER_CAP, sizeof(BRPrivacyBlockRecord));
    assert(manager->privacyBlockBuffer != NULL);
    manager->privacyBlockBufCount = 0;
    pthread_mutex_init(&manager->privacyLock, NULL);

    return manager;
}

// not thread-safe, set callbacks once before calling BRPeerManagerConnect()
// info is a void pointer that will be passed along with each callback call
// void syncStarted(void *) - called when blockchain syncing starts
// void syncStopped(void *, int) - called when blockchain syncing stops, error is an errno.h code
// void txStatusUpdate(void *) - called when transaction status may have changed such as when a new block arrives
// void saveBlocks(void *, int, BRMerkleBlock *[], size_t) - called when blocks should be saved to the persistent store
// - if replace is true, remove any previously saved blocks first
// void savePeers(void *, int, const BRPeer[], size_t) - called when peers should be saved to the persistent store
// - if replace is true, remove any previously saved peers first
// int networkIsReachable(void *) - must return true when networking is available, false otherwise
// void threadCleanup(void *) - called before a thread terminates to faciliate any needed cleanup
void BRPeerManagerSetCallbacks(BRPeerManager *manager, void *info,
                               void (*syncStarted)(void *info),
                               void (*syncStopped)(void *info, int error),
                               void (*txStatusUpdate)(void *info),
                               void (*saveBlocks)(void *info, int replace, BRMerkleBlock *blocks[], size_t blocksCount),
                               void (*savePeers)(void *info, int replace, const BRPeer peers[], size_t peersCount),
                               int (*networkIsReachable)(void *info),
                               void (*threadCleanup)(void *info))
{
    assert(manager != NULL);
    manager->info = info;
    manager->syncStarted = syncStarted;
    manager->syncStopped = syncStopped;
    manager->txStatusUpdate = txStatusUpdate;
    manager->saveBlocks = saveBlocks;
    manager->savePeers = savePeers;
    manager->networkIsReachable = networkIsReachable;
    manager->threadCleanup = (threadCleanup) ? threadCleanup : _dummyThreadCleanup;
}

// optional: see declaration in BRPeerManager.h
void BRPeerManagerSetIntegrityWarningCallback(BRPeerManager *manager, void (*integrityWarning)(void *info, const char *warning))
{
    assert(manager != NULL);
    manager->integrityWarning = integrityWarning;
}

void BWPeerManagerSetReorgCallback(BRPeerManager *manager, void (*reorgDetected)(void *info, const BWReorgEvent *event))
{
    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    manager->reorgDetected = reorgDetected;
    pthread_mutex_unlock(&manager->lock);
}

// calls manager->integrityWarning (if set) with a short, static, human-readable message. Never call this
// while manager->lock is held, to stay consistent with how every other callback in this file is invoked.
static void _BRPeerManagerNotifyIntegrityWarning(BRPeerManager *manager, const char *warning)
{
    if (manager->integrityWarning) manager->integrityWarning(manager->info, warning);
}

// specifies a single fixed peer to use when connecting to the bitcoin network
// set address to UINT128_ZERO to revert to default behavior
void BRPeerManagerSetFixedPeer(BRPeerManager *manager, UInt128 address, uint16_t port)
{
    assert(manager != NULL);
    BRPeerManagerDisconnect(manager);
    pthread_mutex_lock(&manager->lock);
    manager->maxConnectCount = UInt128IsZero(address) ? PEER_MAX_CONNECTIONS : 1;
    manager->syncConnectCount = manager->maxConnectCount;
    manager->fixedPeer = ((BRPeer) { address, port, 0, 0, 0 });
    array_clear(manager->peers);
    _BRPeerManagerApiPeersReset(manager);
    pthread_mutex_unlock(&manager->lock);
}

// replaces *list with the peers that advertise all of services, deduplicated and capped at API_PEERS_MAX
// returns the number of peers accepted. called with manager->lock held
static size_t _BWPeerManagerSetApiPeerList(BRPeerManager *manager, BRPeer **list, const BRPeer peers[],
                                           size_t peersCount, uint64_t services)
{
    array_clear(*list);

    for (size_t i = 0; i < peersCount && array_count(*list) < API_PEERS_MAX; i++) {
        BRPeer peer = peers[i];
        int exists = 0;

        if (UInt128IsZero(peer.address) || (peer.services & services) != services) continue;
        if (_BWPeerManagerIsBanned(manager, &peer)) continue;
        if (peer.port == 0) peer.port = manager->params->standardPort;
        peer.flags = 0;

        for (size_t j = array_count(*list); j > 0 && ! exists; j--) exists = BRPeerEq(&(*list)[j - 1], &peer);
        if (! exists) array_add(*list, peer);
    }

    return array_count(*list);
}

// see declaration in BRPeerManager.h
size_t BRPeerManagerSetApiPeers(BRPeerManager *manager, const BRPeer peers[], size_t peersCount)
{
    size_t count;

    assert(manager != NULL);
    assert(peers != NULL || peersCount == 0);
    pthread_mutex_lock(&manager->lock);
    count = _BWPeerManagerSetApiPeerList(manager, &manager->apiPeers, peers, peersCount,
                                         SERVICES_NODE_NETWORK | SERVICES_NODE_BLOOM | manager->params->services);
    pthread_mutex_unlock(&manager->lock);
    manager_log("using %zu of %zu api peer(s)", count, peersCount);
    return count;
}

// see declaration in BRPeerManager.h
size_t BWPeerManagerSetCompactFilterApiPeers(BRPeerManager *manager, const BRPeer peers[], size_t peersCount)
{
    size_t count;

    assert(manager != NULL);
    assert(peers != NULL || peersCount == 0);
    pthread_mutex_lock(&manager->lock);
    count = _BWPeerManagerSetApiPeerList(manager, &manager->cfApiPeers, peers, peersCount,
                                         SERVICES_NODE_NETWORK | BW_SERVICES_NODE_COMPACT_FILTERS |
                                         manager->params->services);
    pthread_mutex_unlock(&manager->lock);
    manager_log("using %zu of %zu compact filter api peer(s)", count, peersCount);
    return count;
}

// see declaration in BRPeerManager.h
void BWPeerManagerSetFilterMode(BRPeerManager *manager, BWFilterMode mode)
{
    assert(manager != NULL);
    assert(mode == BWFilterModeBloom || mode == BWFilterModeCompact || mode == BWFilterModeBoth);
    pthread_mutex_lock(&manager->lock);

    if (manager->filterMode != mode) {
        manager_log("filter mode %d -> %d", manager->filterMode, mode);
        manager->filterMode = mode;
        if (mode == BWFilterModeBloom) _BWPeerManagerCompactFilterReset(manager); // bloom resumes from lastBlock

        // the disconnected peers are replaced by peers of the new mode when _peerDisconnected() reconnects
        for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
            BRPeer *p = manager->connectedPeers[i - 1];

            if (! _BWPeerManagerPeerModeAllowed(manager, p)) BRPeerDisconnect(p);
        }
    }

    pthread_mutex_unlock(&manager->lock);
}

// see declaration in BRPeerManager.h
BWFilterMode BWPeerManagerFilterMode(BRPeerManager *manager)
{
    BWFilterMode mode;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    mode = manager->filterMode;
    pthread_mutex_unlock(&manager->lock);
    return mode;
}

// see declaration in BRPeerManager.h
BWFilterMode BWPeerManagerActiveFilterMode(BRPeerManager *manager)
{
    BWFilterMode mode;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    if (! manager->downloadPeer) mode = manager->filterMode;
    else mode = (BWPeerCompactFilterMode(manager->downloadPeer)) ? BWFilterModeCompact : BWFilterModeBloom;
    pthread_mutex_unlock(&manager->lock);
    return mode;
}

// number of connected peers (handshake complete) advertising all of services
static size_t _BWPeerManagerConnectedPeerCount(BRPeerManager *manager, uint64_t services)
{
    size_t count = 0;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];

        if (BRPeerConnectStatus(p) == BRPeerStatusConnected && (p->services & services) == services) count++;
    }

    pthread_mutex_unlock(&manager->lock);
    return count;
}

// see declaration in BRPeerManager.h
size_t BWPeerManagerCompactFilterPeerCount(BRPeerManager *manager)
{
    return _BWPeerManagerConnectedPeerCount(manager, BW_SERVICES_NODE_COMPACT_FILTERS);
}

// see declaration in BRPeerManager.h
size_t BWPeerManagerBloomPeerCount(BRPeerManager *manager)
{
    return _BWPeerManagerConnectedPeerCount(manager, SERVICES_NODE_BLOOM);
}

uint16_t BRPeerManagerStandardPort(BRPeerManager *manager)
{
    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    uint16_t port = manager->params->standardPort;
    pthread_mutex_unlock(&manager->lock);
    return port;
}

// current connect status
BRPeerStatus BRPeerManagerConnectStatus(BRPeerManager *manager)
{
    BRPeerStatus status = BRPeerStatusDisconnected;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    if (manager->isConnected != 0) status = BRPeerStatusConnected;

    for (size_t i = array_count(manager->connectedPeers); i > 0 && status == BRPeerStatusDisconnected; i--) {
        if (BRPeerConnectStatus(manager->connectedPeers[i - 1]) == BRPeerStatusDisconnected) continue;
        status = BRPeerStatusConnecting;
    }

    pthread_mutex_unlock(&manager->lock);
    return status;
}

// connect to bitcoin peer-to-peer network (also call this whenever networkIsReachable() status changes)
void BRPeerManagerConnect(BRPeerManager *manager)
{
    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    if (manager->connectFailureCount >= MAX_CONNECT_FAILURES) manager->connectFailureCount = 0; //this is a manual retry

    if ((! manager->downloadPeer || manager->lastBlock->height < manager->estimatedHeight) &&
        manager->syncStartHeight == 0) {
        manager->syncStartHeight = manager->lastBlock->height + 1;
        if (manager->maxConnectCount > 0) manager->maxConnectCount = manager->syncConnectCount; // back from idle
        pthread_mutex_unlock(&manager->lock);
        if (manager->syncStarted) manager->syncStarted(manager->info);
        pthread_mutex_lock(&manager->lock);
    }

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        BRPeer *p = manager->connectedPeers[i - 1];

        if (BRPeerConnectStatus(p) == BRPeerStatusConnecting) BRPeerConnect(p);
    }

    if (array_count(manager->connectedPeers) < manager->maxConnectCount) {
        time_t now = time(NULL);
        BRPeer *peers, *apiPeers, *cfApiPeers, *pool;

        // if nothing from the api is connecting, drop it for this attempt so the hardcoded peers get a turn before
        // MAX_CONNECT_FAILURES is reached
        if (! manager->isConnected && manager->connectFailureCount >= API_PEERS_FAILURES) {
            for (size_t i = array_count(manager->apiPeers); i > 0; i--) manager->apiPeers[i - 1].flags = 1;
            for (size_t i = array_count(manager->cfApiPeers); i > 0; i--) manager->cfApiPeers[i - 1].flags = 1;
        }

        if (array_count(manager->peers) < manager->maxConnectCount ||
            manager->peers[manager->maxConnectCount - 1].timestamp + 3*24*60*60 < now) {
            //TODO: WIP here add logic enable/disable
//            _BRPeerManagerFindPeers(manager);
            _BRPeerManagerFindPeersV2(manager);
        }
        else if (UInt128IsZero(manager->fixedPeer.address) && ! manager->backupPeersAdded) {
            _BRPeerManagerAddBackupPeers(manager); // not FindPeersV2, it would reset fpRate mid-sync
        }

        array_new(peers, 175);
        array_add_array(peers, manager->peers,
                        (array_count(manager->peers) < 175) ? array_count(manager->peers) : 175);
        array_new(apiPeers, array_count(manager->apiPeers));
        array_new(cfApiPeers, array_count(manager->cfApiPeers));

        // bloom filter api peers in bloom and both modes, compact filter api peers in compact filter and both modes
        for (size_t i = 0; UInt128IsZero(manager->fixedPeer.address) && manager->filterMode != BWFilterModeCompact &&
             i < array_count(manager->apiPeers); i++) {
            if (manager->apiPeers[i].flags == 0) array_add(apiPeers, manager->apiPeers[i]);
        }

        for (int pass = 0; pass < 2 && array_count(cfApiPeers) == 0; pass++) {
            // nodes often drop idle connections, which marks api peers failed. once every compact filter api peer
            // is marked, give them another turn: the other peers mostly don't serve filters (banned ones stay out)
            for (size_t i = array_count(manager->cfApiPeers); pass == 1 && i > 0; i--) {
                manager->cfApiPeers[i - 1].flags = 0;
            }

            for (size_t i = 0; UInt128IsZero(manager->fixedPeer.address) && manager->filterMode != BWFilterModeBloom &&
                 i < array_count(manager->cfApiPeers); i++) {
                if (manager->cfApiPeers[i].flags == 0) array_add(cfApiPeers, manager->cfApiPeers[i]);
            }
        }

        while (array_count(cfApiPeers) + array_count(apiPeers) + array_count(peers) > 0 &&
               array_count(manager->connectedPeers) < manager->maxConnectCount) {
            // api peers first, up to the reserved connections, unless there's nothing else left to fill those with.
            // compact filter api peers come before bloom filter api peers
            pool = (array_count(cfApiPeers) + array_count(apiPeers) > 0 &&
                    (array_count(peers) == 0 ||
                     _BRPeerManagerApiConnections(manager) + API_PEERS_RESERVED < manager->maxConnectCount)) ?
                   ((array_count(cfApiPeers) > 0) ? cfApiPeers : apiPeers) : peers;

            size_t i = BRRand((uint32_t)array_count(pool)); // index of random peer
            BRPeerCallbackInfo *info;

            // bias random peer selection toward peers with more recent timestamp, api peers have no order
            if (pool == peers) i = i*i/array_count(pool);

            for (size_t j = array_count(manager->connectedPeers); i != SIZE_MAX && j > 0; j--) {
                if (! BRPeerEq(&pool[i], manager->connectedPeers[j - 1])) continue;
                array_rm(pool, i); // already in connectedPeers
                i = SIZE_MAX;
            }

            if (i != SIZE_MAX && _BWPeerManagerIsBanned(manager, &pool[i])) { // served bad compact filter data
                array_rm(pool, i);
                i = SIZE_MAX;
            }

            if (i != SIZE_MAX) {
                info = calloc(1, sizeof(*info));
                assert(info != NULL);
                info->manager = manager;
                info->peer = BRPeerNew(manager->params->magicNumber);
                *info->peer = pool[i];
                info->peer->flags = (pool == peers) ? 0 : PEER_FLAG_API;
                // a peer's mode is fixed before it connects, it decides the version message's relay flag
                BWPeerSetCompactFilterMode(info->peer, (pool == cfApiPeers) ||
                                           _BWPeerManagerUsesCompactFilters(manager, pool[i].services));
                BWPeerSetPowLimit(info->peer, manager->params->powLimit);
                array_rm(pool, i);
                array_add(manager->connectedPeers, info->peer);
                manager->peerThreadCount++;
                BRPeerSetCallbacks(info->peer, info, _peerConnected, _peerDisconnected, _peerRelayedPeers,
                                   _peerRelayedTx, _peerHasTx, _peerRejectedTx, _peerRelayedBlock, _peerDataNotfound,
                                   _peerSetFeePerKb, _peerRequestedTx, _peerNetworkIsReachable, _peerThreadCleanup);
                BRPeerSetEarliestKeyTime(info->peer, manager->earliestKeyTime);
                if (BWPeerCompactFilterMode(info->peer)) {
                    BWPeerSetCompactFilterCallbacks(info->peer, _peerRelayedCfcheckpt, _peerRelayedCfheaders,
                                                    _peerRelayedCfilter, _peerRelayedFullBlock);
                    BWPeerSetBlockAnnouncedCallback(info->peer, _peerBlockAnnounced);
                }
                BRPeerConnect(info->peer);

                if (BRPeerConnectStatus(info->peer) == BRPeerStatusDisconnected) {
                    pthread_mutex_unlock(&manager->lock);
                    _peerDisconnected(info, ENOTCONN);
                    pthread_mutex_lock(&manager->lock);
                    manager->peerThreadCount--;
                }
            }
        }

        array_free(cfApiPeers);
        array_free(apiPeers);
        array_free(peers);
    }

    if (array_count(manager->connectedPeers) == 0) {
        manager_log("sync failed");
        _BRPeerManagerSyncStopped(manager);
        pthread_mutex_unlock(&manager->lock);
        if (manager->syncStopped) manager->syncStopped(manager->info, ENETUNREACH);
    }
    else pthread_mutex_unlock(&manager->lock);
}

void BRPeerManagerDisconnect(BRPeerManager *manager)
{
    struct timespec ts;
    int peerThreadCount, dnsThreadCount, maxConnectCount;
    BRPeer *p;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);

    // Stop privacy shield before disconnecting peers
    _BRPeerManagerStopPrivacyShield(manager);

    // prevent new peers from being spawned
    maxConnectCount = manager->maxConnectCount;
    manager->maxConnectCount = 0;

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        p = manager->connectedPeers[i - 1];
        manager->connectFailureCount = MAX_CONNECT_FAILURES; // prevent futher automatic reconnect attempts
        BRPeerDisconnect(p);

        // Only peers still waiting for network reachability have no thread to run _peerThreadCleanup(), so only
        // they need their count released here. A peer whose thread is running but hasn't finished the handshake is
        // also BRPeerStatusConnecting; decrementing for it too double-counts once its thread exits, letting the wait
        // loop below return while that thread is still live, and BRPeerManagerFree() then frees the manager/peer out
        // from under it (Crashlytics a82fa4956025d87609f0f8ba2e87a11d: SIGSEGV at 0xfffffffc, i.e. array_count(NULL)
        // on zeroed, reused memory, from a native peer thread).
        if (BRPeerConnectStatus(p) == BRPeerStatusConnecting && BRPeerIsWaitingForNetwork(p)) {
            manager->peerThreadCount--;
        }
    }

    peerThreadCount = manager->peerThreadCount;
    dnsThreadCount = manager->dnsThreadCount;
    pthread_mutex_unlock(&manager->lock);
    ts.tv_sec = 0;
    ts.tv_nsec = 1;

    while (peerThreadCount > 0 || dnsThreadCount > 0) {
        nanosleep(&ts, NULL); // pthread_yield() isn't POSIX standard :(
        pthread_mutex_lock(&manager->lock);

        // BRPeerDisconnect() only closes a socket that's open. a peer whose thread was started by a connect just before
        // this disconnect may not have opened its socket yet, so the call above did nothing and it connects anyway: its
        // thread never exits and this loop never ends. disconnect again until every peer thread is gone, which is a no-op
        // for peers that are already closing. maxConnectCount is 0, so no new peers join connectedPeers meanwhile
        for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
            BRPeerDisconnect(manager->connectedPeers[i - 1]);
        }

        peerThreadCount = manager->peerThreadCount;
        dnsThreadCount = manager->dnsThreadCount;
        pthread_mutex_unlock(&manager->lock);
    }

    pthread_mutex_lock(&manager->lock);
    manager->maxConnectCount = maxConnectCount;
    pthread_mutex_unlock(&manager->lock);
}

// rescans blocks and transactions after earliestKeyTime (a new random download peer is also selected due to the
// possibility that a malicious node might lie by omitting transactions that match the bloom filter)
void BRPeerManagerRescan(BRPeerManager *manager)
{
    int checkpointMissing = 0;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);

    if (manager->isConnected) {
        // Stop privacy shield if running
        _BRPeerManagerStopPrivacyShield(manager);
        _BWPeerManagerCompactFilterReset(manager); // pending headers continue from the old lastBlock

        // start the chain download from the most recent checkpoint that's at least a week older than earliestKeyTime
        for (size_t i = manager->params->checkpointsCount; i > 0; i--) {
            if (i - 1 == 0 || manager->params->checkpoints[i - 1].timestamp + 7*24*60*60 < manager->earliestKeyTime) {
                UInt256 hash = UInt256Reverse(manager->params->checkpoints[i - 1].hash);
                BRMerkleBlock *checkpointBlock = BRSetGet(manager->blocks, &hash);

                // guard against a checkpoint missing from the block set (e.g. a params/persisted-block
                // mismatch) leaving lastBlock NULL and crashing every subsequent accessor
                if (checkpointBlock) manager->lastBlock = checkpointBlock;
                else checkpointMissing = 1;
                break;
            }
        }

        if (manager->downloadPeer) { // disconnect the current download peer so a new random one will be selected
            for (size_t i = array_count(manager->peers); i > 0; i--) {
                if (BRPeerEq(&manager->peers[i - 1], manager->downloadPeer)) array_rm(manager->peers, i - 1);
            }

            BRPeerDisconnect(manager->downloadPeer);
        }

        manager->syncStartHeight = 0; // a syncStartHeight of 0 indicates that syncing hasn't started yet
        pthread_mutex_unlock(&manager->lock);
        if (checkpointMissing) {
            _BRPeerManagerNotifyIntegrityWarning(manager, "BRPeerManagerRescan: checkpoint block missing from "
                                                  "block set, lastBlock left unchanged");
        }
        BRPeerManagerConnect(manager);
    }
    else pthread_mutex_unlock(&manager->lock);
}

// the (unverified) best block height reported by connected peers
uint32_t BRPeerManagerEstimatedBlockHeight(BRPeerManager *manager)
{
    uint32_t height;
    int lastBlockMissing;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    // lastBlock should always be non-NULL past construction, but guard against it anyway since this
    // is reachable from arbitrary JNI/background threads and shouldn't crash the process on a bug elsewhere
    lastBlockMissing = (manager->lastBlock == NULL);
    height = (lastBlockMissing) ? manager->estimatedHeight :
             (manager->lastBlock->height < manager->estimatedHeight) ? manager->estimatedHeight :
             manager->lastBlock->height;
    pthread_mutex_unlock(&manager->lock);
    if (lastBlockMissing) _BRPeerManagerNotifyIntegrityWarning(manager, "BRPeerManagerEstimatedBlockHeight: lastBlock is NULL");
    return height;
}

// current proof-of-work verified best block height
uint32_t BRPeerManagerLastBlockHeight(BRPeerManager *manager)
{
    uint32_t height;
    int lastBlockMissing;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    lastBlockMissing = (manager->lastBlock == NULL);
    height = (lastBlockMissing) ? 0 : manager->lastBlock->height;
    pthread_mutex_unlock(&manager->lock);
    if (lastBlockMissing) _BRPeerManagerNotifyIntegrityWarning(manager, "BRPeerManagerLastBlockHeight: lastBlock is NULL");
    return height;
}

// current proof-of-work verified best block timestamp (time interval since unix epoch)
uint32_t BRPeerManagerLastBlockTimestamp(BRPeerManager *manager)
{
    uint32_t timestamp;
    int lastBlockMissing;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    lastBlockMissing = (manager->lastBlock == NULL);
    timestamp = (lastBlockMissing) ? 0 : manager->lastBlock->timestamp;
    pthread_mutex_unlock(&manager->lock);
    if (lastBlockMissing) _BRPeerManagerNotifyIntegrityWarning(manager, "BRPeerManagerLastBlockTimestamp: lastBlock is NULL");
    return timestamp;
}

// current network sync progress from 0 to 1
// startHeight is the block height of the most recent fully completed sync
double BRPeerManagerSyncProgress(BRPeerManager *manager, uint32_t startHeight)
{
    double progress;
    int lastBlockMissing;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    if (startHeight == 0) startHeight = manager->syncStartHeight;
    lastBlockMissing = (manager->lastBlock == NULL);

    if (lastBlockMissing) { // guard: lastBlock should always be set past construction, but don't crash if not
        progress = 0.0;
    }
    else if (! manager->downloadPeer && manager->syncStartHeight == 0) {
        progress = 0.0;
    }
    else if (! manager->downloadPeer || manager->lastBlock->height < manager->estimatedHeight) {
        if (manager->lastBlock->height > startHeight && manager->estimatedHeight > startHeight) {
            progress = 0.1 + 0.9*(manager->lastBlock->height - startHeight)/(manager->estimatedHeight - startHeight);
        }
        else progress = 0.05;
    }
    else progress = 1.0;

    pthread_mutex_unlock(&manager->lock);
    if (lastBlockMissing) _BRPeerManagerNotifyIntegrityWarning(manager, "BRPeerManagerSyncProgress: lastBlock is NULL");
    return progress;
}

// returns the number of currently connected peers
size_t BRPeerManagerPeerCount(BRPeerManager *manager)
{
    size_t count = 0;

    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);

    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) {
        if (BRPeerConnectStatus(manager->connectedPeers[i - 1]) != BRPeerStatusDisconnected) count++;
    }

    pthread_mutex_unlock(&manager->lock);
    return count;
}

// description of the peer most recently used to sync blockchain data
const char *BRPeerManagerDownloadPeerName(BRPeerManager *manager)
{
    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);

    if (manager->downloadPeer) {
        sprintf(manager->downloadPeerName, "%s:%d", BRPeerHost(manager->downloadPeer), manager->downloadPeer->port);
    }
    else manager->downloadPeerName[0] = '\0';

    pthread_mutex_unlock(&manager->lock);
    return manager->downloadPeerName;
}

static void _publishTxInvDone(void *info, int success)
{
    BRPeer *peer = ((BRPeerCallbackInfo *)info)->peer;
    BRPeerManager *manager = ((BRPeerCallbackInfo *)info)->manager;

    free(info);
    pthread_mutex_lock(&manager->lock);
    _BRPeerManagerRequestUnrelayedTx(manager, peer);
    pthread_mutex_unlock(&manager->lock);
}

// publishes tx to bitcoin network (do not call BRTransactionFree() on tx afterward)
void BRPeerManagerPublishTx(BRPeerManager *manager, BRTransaction *tx, void *info,
                            void (*callback)(void *info, int error))
{
    assert(manager != NULL);
    assert(tx != NULL && BRTransactionIsSigned(tx));
    if (tx) pthread_mutex_lock(&manager->lock);

    if (tx && ! BRTransactionIsSigned(tx)) {
        pthread_mutex_unlock(&manager->lock);
        BRTransactionFree(tx);
        tx = NULL;
        if (callback) callback(info, EINVAL); // transaction not signed
    }
    else if (tx && ! manager->isConnected) {
        int connectFailureCount = manager->connectFailureCount;

        pthread_mutex_unlock(&manager->lock);

        if (connectFailureCount >= MAX_CONNECT_FAILURES ||
            (manager->networkIsReachable && ! manager->networkIsReachable(manager->info))) {
            BRTransactionFree(tx);
            tx = NULL;
            if (callback) callback(info, ENOTCONN); // not connected to bitcoin network
        }
        else pthread_mutex_lock(&manager->lock);
    }

    if (tx) {
        size_t i, count = 0;

        tx->timestamp = (uint32_t)time(NULL); // set timestamp to publish time
        _BRPeerManagerAddTxToPublishList(manager, tx, info, callback);

        for (i = array_count(manager->connectedPeers); i > 0; i--) {
            if (BRPeerConnectStatus(manager->connectedPeers[i - 1]) == BRPeerStatusConnected) count++;
        }

        for (i = array_count(manager->connectedPeers); i > 0; i--) {
            BRPeer *peer = manager->connectedPeers[i - 1];
            BRPeerCallbackInfo *peerInfo;

            if (BRPeerConnectStatus(peer) != BRPeerStatusConnected) continue;

            // instead of publishing to all peers, leave out downloadPeer to see if tx propogates/gets relayed back
            // TODO: XXX connect to a random peer with an empty or fake bloom filter just for publishing
            if (peer != manager->downloadPeer || count == 1) {
                _BRPeerManagerPublishPendingTx(manager, peer);
                peerInfo = calloc(1, sizeof(*peerInfo));
                assert(peerInfo != NULL);
                peerInfo->peer = peer;
                peerInfo->manager = manager;
                BRPeerSendPing(peer, peerInfo, _publishTxInvDone);
            }
        }

        pthread_mutex_unlock(&manager->lock);
    }
}

// number of connected peers that have relayed the given unconfirmed transaction
size_t BRPeerManagerRelayCount(BRPeerManager *manager, UInt256 txHash)
{
    size_t count = 0;

    assert(manager != NULL);
    assert(! UInt256IsZero(txHash));
    pthread_mutex_lock(&manager->lock);

    for (size_t i = array_count(manager->txRelays); i > 0; i--) {
        if (! UInt256Eq(manager->txRelays[i - 1].txHash, txHash)) continue;
        count = array_count(manager->txRelays[i - 1].peers);
        break;
    }

    pthread_mutex_unlock(&manager->lock);
    return count;
}

// enable or disable dual-peer privacy shield
void BRPeerManagerSetPrivacyShieldEnabled(BRPeerManager *manager, int enabled)
{
    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    manager->privacyShieldEnabled = enabled;
    if (!enabled && manager->privacyShieldRunning) {
        _BRPeerManagerStopPrivacyShield(manager);
    }
    pthread_mutex_unlock(&manager->lock);
}

// frees memory allocated for manager
void BRPeerManagerFree(BRPeerManager *manager)
{
    assert(manager != NULL);
    pthread_mutex_lock(&manager->lock);
    _BRPeerManagerStopPrivacyShield(manager);
    array_free(manager->peers);
    array_free(manager->apiPeers);
    array_free(manager->cfApiPeers);
    _BWPeerManagerCompactFilterReset(manager);
    array_free(manager->cfHeaders);
    array_free(manager->cfFork);
    array_free(manager->bannedPeers);
    array_free(manager->cfCheckptResponses);
    array_free(manager->cfCheckpoints);
    array_free(manager->cfFilterHeaders);
    array_free(manager->cfIntervals);
    array_free(manager->cfIntervalPeers);
    array_free(manager->cfResponses);
    array_free(manager->cfResolve);
    array_free(manager->cfResolveFilters);
    array_free(manager->cfResolveFilterLens);
    array_free(manager->cfFilters);
    array_free(manager->cfFilterRequests);
    for (size_t i = array_count(manager->cfReady); i > 0; i--) BRMerkleBlockFree(manager->cfReady[i - 1]);
    array_free(manager->cfReady);
    array_free(manager->cfWatch);
    array_free(manager->cfWatchItems);
    array_free(manager->cfWatchLens);
    for (size_t i = array_count(manager->connectedPeers); i > 0; i--) BRPeerFree(manager->connectedPeers[i - 1]);
    array_free(manager->connectedPeers);
    BRSetApply(manager->blocks, NULL, _setApplyFreeBlock);
    BRSetFree(manager->blocks);
    BRSetApply(manager->orphans, NULL, _setApplyFreeBlock);
    BRSetFree(manager->orphans);
    BRSetFree(manager->checkpoints);
    _BWReorgEventFree(manager->pendingReorg);
    for (size_t i = array_count(manager->txRelays); i > 0; i--) array_free(manager->txRelays[i - 1].peers);
    array_free(manager->txRelays);
    for (size_t i = array_count(manager->txRequests); i > 0; i--) array_free(manager->txRequests[i - 1].peers);
    array_free(manager->txRequests);
    array_free(manager->publishedTx);
    array_free(manager->publishedTxHashes);
    // Free privacy shield resources
    if (manager->privacyBlockBuffer) {
        for (size_t i = 0; i < manager->privacyBlockBufCount; i++) {
            if (manager->privacyBlockBuffer[i].txHashes) free(manager->privacyBlockBuffer[i].txHashes);
        }
        free(manager->privacyBlockBuffer);
    }
    if (manager->verifyBloomFilter) BRBloomFilterFree(manager->verifyBloomFilter);
    pthread_mutex_unlock(&manager->lock);
    pthread_mutex_destroy(&manager->lock);
    pthread_mutex_destroy(&manager->privacyLock);
    free(manager);
}

// for tests, not in BRPeerManager.h: a smaller header window, so a short test chain needs several, and the most headers
// cfHeaders has held
void BWPeerManagerSetHeaderWindowTest(BRPeerManager *manager, size_t window)
{
    pthread_mutex_lock(&manager->lock);
    manager->cfHeaderWindow = window;
    pthread_mutex_unlock(&manager->lock);
}

size_t BWPeerManagerPendingHeadersPeakTest(BRPeerManager *manager)
{
    pthread_mutex_lock(&manager->lock);
    size_t peak = manager->cfHeadersPeak;
    pthread_mutex_unlock(&manager->lock);
    return peak;
}
