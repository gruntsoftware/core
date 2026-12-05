//
//  BRPeerManager.h

#ifndef BRPeerManager_h
#define BRPeerManager_h

#include "BRPeer.h"
#include "BRMerkleBlock.h"
#include "BRTransaction.h"
#include "BRWallet.h"
#include "BRChainParams.h"
#include <stddef.h>
#include <inttypes.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PEER_MAX_CONNECTIONS 8

// how the chain is synced, see BWPeerManagerSetFilterMode()
typedef enum {
    BWFilterModeBloom = 0, // BIP37 bloom filters, the default
    BWFilterModeCompact,   // BIP157/158 compact block filters
    BWFilterModeBoth       // either: compact filters when a filter-serving download peer is connected, else bloom
} BWFilterMode;

typedef struct BRPeerManagerStruct BRPeerManager;

// returns a newly allocated BRPeerManager struct that must be freed by calling BRPeerManagerFree()
BRPeerManager *BRPeerManagerNew(const BRChainParams *params, BRWallet *wallet, uint32_t earliestKeyTime,
                                BRMerkleBlock *blocks[], size_t blocksCount, const BRPeer peers[], size_t peersCount,
                                double fpRate);

// not thread-safe, set callbacks once before calling BRPeerManagerConnect()
void BRPeerManagerSetCallbacks(BRPeerManager *manager, void *info,
                               void (*syncStarted)(void *info),
                               void (*syncStopped)(void *info, int error),
                               void (*txStatusUpdate)(void *info),
                               void (*saveBlocks)(void *info, int replace, BRMerkleBlock *blocks[], size_t blocksCount),
                               void (*savePeers)(void *info, int replace, const BRPeer peers[], size_t peersCount),
                               int (*networkIsReachable)(void *info),
                               void (*threadCleanup)(void *info));

// optional: called when the manager detects and recovers from unexpected internal state (e.g. a missing
// checkpoint block) instead of crashing, so the app can report it to its own crash/analytics tooling.
// info is the same info pointer passed to BRPeerManagerSetCallbacks(); warning is a short, static,
// human-readable string with no dynamic/sensitive content, safe to log as-is.
void BRPeerManagerSetIntegrityWarningCallback(BRPeerManager *manager, void (*integrityWarning)(void *info, const char *warning));

typedef struct {
    uint32_t forkHeight;   // height of the last block both branches share
    uint32_t oldTipHeight; // main chain tip before the reorg
    UInt256 oldTipHash;
    uint32_t newTipHeight; // tip of the branch switched to. in compact filter mode its blocks are checked after this,
    UInt256 newTipHash;    // so BRPeerManagerLastBlockHeight() is forkHeight until they are
    uint32_t depth;        // blocks disconnected from the old main chain, oldTipHeight - forkHeight
    BWFilterMode filterMode; // filter mode in use when the reorg happened
    int isSyncing;         // true if the chain download wasn't complete when the reorg happened
    const UInt256 *unconfirmedTxHashes; // wallet transactions confirmed above forkHeight, now unconfirmed
    size_t unconfirmedTxCount;
} BWReorgEvent;

// optional: called once for each chain reorganization the manager switches to, in either filter mode. info is the info
// pointer passed to BRPeerManagerSetCallbacks(). event and its unconfirmedTxHashes are only valid during the call. it's
// called without the manager lock held, so the callback may call BRPeerManager functions. wallet transactions that
// confirm again on the new branch are reported through txStatusUpdate and the wallet's callbacks, after this. not
// called for a fork that's ignored: at or below the last block checkpoint, or no taller than the main chain
void BWPeerManagerSetReorgCallback(BRPeerManager *manager, void (*reorgDetected)(void *info, const BWReorgEvent *event));

void BRPeerManagerSetFixedPeer(BRPeerManager *manager, UInt128 address, uint16_t port);

// sets the preferred peers, replacing any set earlier. core doesn't make http requests, so the app fetches these from
// https://api.grunt.ltd/v1/litecoin/nodes and passes them in, with each node's "flags" value as BRPeer.services
// - peers that don't advertise SERVICES_NODE_NETWORK and SERVICES_NODE_BLOOM are ignored
// - used in BWFilterModeBloom and BWFilterModeBoth, see BWPeerManagerSetCompactFilterApiPeers() for compact filter peers
// - a port of 0 means the standard port, timestamp and flags are ignored
// - they're tried before any other peer, except that 2 connections are reserved for non-api peers
// - other peers, including the hardcoded backup peers, take over if there are too few api peers or they don't work
// - ignored while a fixed peer is set (see BRPeerManagerSetFixedPeer)
// thread-safe, call before BRPeerManagerConnect(), or while connected to apply to the next connection made
// returns the number of peers accepted
size_t BRPeerManagerSetApiPeers(BRPeerManager *manager, const BRPeer peers[], size_t peersCount);

// sets the preferred compact filter peers, replacing any set earlier. the app fetches these from
// https://api.grunt.ltd/v1/litecoin/compact-filter-nodes and passes them in the same way as BRPeerManagerSetApiPeers()
// - peers that don't advertise SERVICES_NODE_NETWORK and BW_SERVICES_NODE_COMPACT_FILTERS are ignored
// - used in BWFilterModeCompact, and tried before the BRPeerManagerSetApiPeers() peers in BWFilterModeBoth
// - otherwise the same rules as BRPeerManagerSetApiPeers()
// returns the number of peers accepted
size_t BWPeerManagerSetCompactFilterApiPeers(BRPeerManager *manager, const BRPeer peers[], size_t peersCount);

// selects how the chain is synced, BWFilterModeBloom by default. the mobile clients choose, e.g. by network type and
// sync progress. thread-safe, and can be called while connected:
// - each peer's mode is fixed when it connects. in BWFilterModeCompact every new peer is a compact filter peer.
//   in BWFilterModeBoth a new peer is a compact filter peer if it is known to advertise compact filters, otherwise a
//   bloom filter peer. compact filter peers must advertise BW_SERVICES_NODE_COMPACT_FILTERS, bloom peers
//   SERVICES_NODE_BLOOM, or they're disconnected after the handshake
// - changing mode disconnects the connected peers the new mode doesn't use, and new peers are connected in their
//   place. the download peer, and so the active mode, changes at the next download peer selection
// - compact filter mode downloads every block filter since a week before the wallet's earliest key time, about
//   0.5-4 KB per recent block, plus each block that matches. wallet scripts are matched on the device, so peers see
//   which blocks it fetches but not the wallet's addresses. neither mode sees MWEB outputs
void BWPeerManagerSetFilterMode(BRPeerManager *manager, BWFilterMode mode);

// the mode set with BWPeerManagerSetFilterMode()
BWFilterMode BWPeerManagerFilterMode(BRPeerManager *manager);

// the mode the current download peer syncs with: BWFilterModeCompact or BWFilterModeBloom. when there's no download
// peer, this returns the mode set with BWPeerManagerSetFilterMode()
BWFilterMode BWPeerManagerActiveFilterMode(BRPeerManager *manager);

// number of connected peers (handshake complete) advertising BW_SERVICES_NODE_COMPACT_FILTERS
size_t BWPeerManagerCompactFilterPeerCount(BRPeerManager *manager);

// number of connected peers (handshake complete) advertising SERVICES_NODE_BLOOM
size_t BWPeerManagerBloomPeerCount(BRPeerManager *manager);

BRPeerStatus BRPeerManagerConnectStatus(BRPeerManager *manager);
uint16_t BRPeerManagerStandardPort(BRPeerManager *manager);
void BRPeerManagerConnect(BRPeerManager *manager);
void BRPeerManagerDisconnect(BRPeerManager *manager);
void BRPeerManagerRescan(BRPeerManager *manager);
uint32_t BRPeerManagerEstimatedBlockHeight(BRPeerManager *manager);
uint32_t BRPeerManagerLastBlockHeight(BRPeerManager *manager);
uint32_t BRPeerManagerLastBlockTimestamp(BRPeerManager *manager);
double BRPeerManagerSyncProgress(BRPeerManager *manager, uint32_t startHeight);
size_t BRPeerManagerPeerCount(BRPeerManager *manager);
const char *BRPeerManagerDownloadPeerName(BRPeerManager *manager);
void BRPeerManagerPublishTx(BRPeerManager *manager, BRTransaction *tx, void *info,
                            void (*callback)(void *info, int error));
size_t BRPeerManagerRelayCount(BRPeerManager *manager, UInt256 txHash);

// enable or disable dual-peer privacy shield (disabled by default)
// when enabled, a verification peer receives a differently-tweaked bloom filter and downloads
// the same blocks as the primary download peer. the manager cross-compares transaction sets
// from both peers to:
//   1) detect lying-by-omission (peer hiding wallet transactions)
//   2) prevent either peer from learning which transactions are real vs false positives
//   3) allow a tighter fpRate without sacrificing privacy (cover comes from filter divergence)
void BRPeerManagerSetPrivacyShieldEnabled(BRPeerManager *manager, int enabled);

// frees memory allocated for manager (call BRPeerManagerDisconnect() first if connected)
void BRPeerManagerFree(BRPeerManager *manager);

#ifdef __cplusplus
}
#endif

#endif // BRPeerManager_h
