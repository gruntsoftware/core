# Release Notes

All notable changes to `gruntsoftware/core` are documented in this file, newest first.

## v11.0.0

**Branch:** `release/v11.0.0` &middot; **Merged from:** `main` (PRs [#30](https://github.com/gruntsoftware/core/pull/30), [#31](https://github.com/gruntsoftware/core/pull/31), [#33](https://github.com/gruntsoftware/core/pull/33), [#34](https://github.com/gruntsoftware/core/pull/34), [#35](https://github.com/gruntsoftware/core/pull/35), [#36](https://github.com/gruntsoftware/core/pull/36), [#37](https://github.com/gruntsoftware/core/pull/37), [#38](https://github.com/gruntsoftware/core/pull/38), [#39](https://github.com/gruntsoftware/core/pull/39), [#40](https://github.com/gruntsoftware/core/pull/40))

Adds compact block filter sync (BIP157/158) as an option next to bloom filters, with a chain reorganization
callback for both modes. Also fixes a stack buffer overflow any peer could trigger with one block header. Bloom
stays the default, so apps that don't call the new API keep today's sync behaviour.

This is a major release because the C interface changed in ways that need apps to rebuild and update their native
builds. See **Breaking changes**.

On 2026-11-28, about 60% of reachable Litecoin nodes served compact filters, and about 5% served bloom filters. In a
live mainnet run on a 2019 wallet, compact filter mode found the same transactions, heights and balance as bloom
mode in 710 s, where bloom mode took 13,004 s. Its peak memory was 71 MB, against 11 MB for bloom mode.

### Added

- **Sync modes** ([#35](https://github.com/gruntsoftware/core/pull/35), [#40](https://github.com/gruntsoftware/core/pull/40)).
  `BWFilterMode` has three values:
  - `BWFilterModeBloom`, the default;
  - `BWFilterModeCompact`;
  - `BWFilterModeBoth`, which uses compact filters when a filter-serving download peer is connected, and bloom
    otherwise.

  `BWPeerManagerSetFilterMode()` is thread-safe and can be called while connected. Peers the new mode doesn't use are
  replaced, and the active mode changes at the next download peer selection. There are also
  `BWPeerManagerFilterMode()`, `BWPeerManagerActiveFilterMode()`, `BWPeerManagerCompactFilterPeerCount()` and
  `BWPeerManagerBloomPeerCount()`, so apps can choose a mode by network type, sync progress or peer availability.
- **`BWPeerManagerSetCompactFilterApiPeers()`** ([#35](https://github.com/gruntsoftware/core/pull/35)). The app
  fetches `https://api.grunt.ltd/v1/litecoin/compact-filter-nodes` and passes the nodes in. Peers must advertise
  `SERVICES_NODE_NETWORK` and `BW_SERVICES_NODE_COMPACT_FILTERS` (bit 6). Otherwise it follows the same rules as
  `BRPeerManagerSetApiPeers()`. In `BWFilterModeBoth`, these peers are tried before the bloom API peers.
- **Compact filter sync** ([#36](https://github.com/gruntsoftware/core/pull/36),
  [#38](https://github.com/gruntsoftware/core/pull/38)). The design follows ltcsuite/neutrino.
  - Filter headers are checked against 53 hardcoded mainnet filter-header checkpoints (31 on testnet), against
    `getcfcheckpt` from every connected filter peer, and against 2–3 peers past the last checkpoint.
  - When peers disagree, the manager finds the first differing height, checks each peer's filter against its own
    claim and then against the block, and takes a strict majority.
  - A peer serving bad data is banned for the session.
  - Filters are matched against the wallet's scripts on the device, one height at a time. A matched block is
    downloaded, checked against its filter, and enters the chain as a merkle block, so the wallet, `saveBlocks` and
    reorg code is shared with bloom mode.
  - Sync works in windows of 50,000 headers to bound memory. A filter download peer that disconnects is replaced by
    the best connected filter peer.
  - Unconfirmed transactions arrive through `inv` relay and are matched locally, and new blocks at the tip go
    through the same filter path.
- **`BWPeerManagerSetReorgCallback()`** ([#39](https://github.com/gruntsoftware/core/pull/39)). Optional. It's
  called once for each chain reorganization the manager switches to, in either filter mode, with a `BWReorgEvent`
  that carries:
  - the fork height;
  - the old and new tips;
  - the depth and the filter mode;
  - whether a sync was in progress;
  - the wallet transactions that went back to unconfirmed.

  It's called without the manager lock held, after `saveBlocks` and before `txStatusUpdate`. Ignored forks don't
  trigger it.
- **New primitives:**
  - `BWCompactBlockFilter.c/.h`, BIP158 basic filters, built and matched ([#30](https://github.com/gruntsoftware/core/pull/30));
  - `BWSipHash24()` ([#30](https://github.com/gruntsoftware/core/pull/30));
  - `BWWalletAllScriptPubKeys()` ([#31](https://github.com/gruntsoftware/core/pull/31));
  - the BIP157 peer messages and `BWFullBlock.c/.h` full block parsing ([#33](https://github.com/gruntsoftware/core/pull/33));
  - `BWMerkleBlockFromTxHashes()` ([#34](https://github.com/gruntsoftware/core/pull/34));
  - `BWCompactFilterSync.c/.h`, the filter-header rules ([#36](https://github.com/gruntsoftware/core/pull/36));
  - `BWMerkleBlockIsValidPow()`, `BWPeerSetPowLimit()` and `BWPeerSetHeaderSyncPaused()` ([#38](https://github.com/gruntsoftware/core/pull/38)).

### Fixed

- **Stack buffer overflow from a block header** ([#37](https://github.com/gruntsoftware/core/pull/37)).
  `BRMerkleBlockIsValid()` decoded the header's difficulty target even when its size byte was out of range. A peer
  could write 4 bytes up to 224 bytes past a 32-byte stack buffer with a single `headers`, `merkleblock` or block
  message. This affects bloom mode, which is in production. The target is now decoded only once its size is checked.
- **Crash loading the bloom filter for a wallet with a coinbase input**
  ([#39](https://github.com/gruntsoftware/core/pull/39)). `BRWalletTransactionForHash()` asserted on the all-zero
  hash of a coinbase input. It now returns NULL.
- **Wrong free in `BRPeerManagerFree()`** ([#39](https://github.com/gruntsoftware/core/pull/39)). The peer arrays of
  pending tx relays and requests were freed with `free()` where `array_free()` is needed. Found by ASan.

### Breaking changes

- **`BRChainParams` gains fields at the end** ([#36](https://github.com/gruntsoftware/core/pull/36),
  [#38](https://github.com/gruntsoftware/core/pull/38)): `filterCheckpoints`, `filterCheckpointsCount`,
  `backupPeers` (NULL-terminated) and `powLimit`. The hardcoded mainnet backup peers moved there from
  `BRPeerManager.c`. Testnet has none. The struct's size and layout changed, so anything compiled against the
  v10 header must be rebuilt.
- **New source files.** `BRPeer.c` and `BRPeerManager.c` now depend on `BWCompactBlockFilter.c`, `BWFullBlock.c`
  and `BWCompactFilterSync.c`. Add them to the Android and iOS native builds. Their headers are in
  `module.modulemap`.
- **Code that builds its own `BRChainParams`** with positional initializers still compiles. The new fields are left
  NULL or 0, which means no filter checkpoints, no backup peers and the default proof-of-work limit.

### Behaviour changes for apps

- **None by default.** Bloom mode syncs as before. The reorg callback is optional.
- **Compact filter mode costs:**
  - **data:** every block filter since a week before the wallet's earliest key time (about 0.5–4 KB per recent
    block), plus each matched block;
  - **memory:** a peak of 60–75 MB in live runs;
  - **speed:** set by the filter peers. Slow peers stretched a live sync to 2,000–2,800 s.
- **Compact filter mode privacy.** Peers see which blocks are fetched, but not the wallet's addresses. Neither mode
  sees MWEB outputs.

### Testing

- `make test`, `make testnet` and the CircleCI ASan build pass. New suites:
  - `BWCompactBlockFilterTests`, using the BIP158 vectors;
  - `BWWalletScriptPubKeysTests`;
  - `BWFullBlockTests` and `BWPeerCompactFilterTests`, using real mainnet block 3221073;
  - `BWMerkleBlockFromTxHashesTests`, with 135 cases;
  - `BWCompactFilterSyncTests`;
  - `BWPeerManagerFilterModeTests`.
- `BWPeerManagerCompactFilterNodeTests` runs 3 fake Litecoin nodes on localhost. It covers:
  - a node that never answers recent filter headers, as an ordinary peer and as the download peer;
  - block announcements during a header download;
  - a publish timeout;
  - reorgs in both filter modes, including a fork that isn't taller and a fork below a block checkpoint.
- Live mainnet runs with a throwaway harness, not in the repo:
  - compact filter mode matched the bloom baseline: 38 transactions, with identical heights and balance;
  - a 0-conf payment arrived through `inv` relay and confirmed in the next block;
  - lying-peer proxies (a changed filter hash, a changed checkpoint, a consistent fake filter) were each caught and
    banned.

### Known limitations

- Fork choice is by height, and `BRMainNetVerifyDifficulty()` doesn't check difficulty, in both modes. Comparing
  cumulative work and restoring the retarget check are planned as a separate fix.

**Full Changelog**: https://github.com/gruntsoftware/core/compare/v10.5.0...v11.0.0

## v10.5.0

**Branch:** `release/v10.5.0` &middot; **Merged from:** `main` (PRs [#27](https://github.com/gruntsoftware/core/pull/27), [#28](https://github.com/gruntsoftware/core/pull/28), [#29](https://github.com/gruntsoftware/core/pull/29))

Fixes a peer-thread crash on teardown, makes a publish report success only once the network relays the tx back,
and reworks peer discovery around a new API-supplied peer list with a refreshed set of hardcoded backup peers.

### Added

- **`BRPeerManagerSetApiPeers()`** ([#29](https://github.com/gruntsoftware/core/pull/29)). Core makes no HTTP
  requests, so the app fetches `https://api.grunt.ltd/v1/litecoin/nodes` and passes the nodes in, with each
  node's `flags` as `BRPeer.services`. Returns the number of peers accepted.
  - Peers without both `SERVICES_NODE_NETWORK` and `SERVICES_NODE_BLOOM` are ignored. A port of 0 means the
    standard port.
  - API peers are tried first, for up to 6 of the 8 connections. The other 2 are reserved for hardcoded, saved
    or gossiped peers, so the API never picks every peer. API peers take the reserved connections only when no
    other candidates are left.
  - With no API peers, or once they've failed, all 8 connections come from the other peers. API peers are
    dropped for the current attempt after 8 connect failures in a row while not connected, ahead of
    `MAX_CONNECT_FAILURES` (20).
  - Failed API peers become eligible again when a new list is set, or when the peer list is cleared after a
    failed sync or a fixed peer change.
  - Ignored while a fixed peer is set (`BRPeerManagerSetFixedPeer()`).
- **`BRPeerIsWaitingForNetwork()`** ([#27](https://github.com/gruntsoftware/core/pull/27)): true when
  `BRPeerConnect()` deferred connecting until the network is reachable, so no peer thread is running yet.

### Fixed

- **Crash on disconnect/teardown with peers mid-handshake** ([#27](https://github.com/gruntsoftware/core/pull/27),
  Crashlytics `a82fa4956025d87609f0f8ba2e87a11d`, SIGSEGV at `0xfffffffc` on a native peer thread).
  `BRPeerManagerDisconnect()` decremented `peerThreadCount` for every `BRPeerStatusConnecting` peer, including
  peers whose thread was running and would decrement again in `_peerThreadCleanup()`. The wait loop could exit
  with a live peer thread and `BRPeerManagerFree()` freed memory out from under it. The count is now released
  only for peers that never spawned a thread.
- **A publish rejected by the network was reported as sent** ([#28](https://github.com/gruntsoftware/core/pull/28)).
  `BRPeerManagerPublishTx()` called back with success as soon as a peer sent `getdata`, before that peer
  validated the tx. A tx rejected for `missing-inputs` (stale UTXO set) stayed pending forever and its change
  was spent by the next send. Found on iOS.
  - With 2+ connected peers, success now comes when the tx relays back through the network to the
    `downloadPeer`. With a single peer (trusted node) `getdata` still counts as success.
  - The requesting peer no longer counts as a relay, so `_requestUnrelayedTxGetdataDone()` removes a tx nobody
    relayed.
  - After a successful publish, the publish timeout is cancelled on every peer the tx was sent to.
  - On publish timeout, a tx the wallet owns is removed from the wallet when no peer relayed it (`txDeleted`
    fires, recommending a rescan when its inputs are confirmed) and is no longer freed twice.
- **A connect timeout cancelled pending publishes** ([#28](https://github.com/gruntsoftware/core/pull/28)).
  `_peerDisconnected` treated any `ETIMEDOUT` as a publish timeout, including a TCP connect timeout on a peer
  that never finished its handshake. With the up-to-20s relay-back window, that could cancel a send the network
  had accepted and remove it from the wallet. The timeout now counts only for peers that completed the handshake.
- **Hardcoded peers were never tried behind a long saved peer list** ([#29](https://github.com/gruntsoftware/core/pull/29)).
  They were appended past the 175 candidates `BRPeerManagerConnect()` considers, or skipped without an API list.
  They're now always added, at the front.
- **Rejected peers were picked again** ([#29](https://github.com/gruntsoftware/core/pull/29)). A peer rejected
  after connecting (no bloom, not synced, etc.) is now removed from the peer list.
- **Out-of-bounds stack read in peer logging** ([#29](https://github.com/gruntsoftware/core/pull/29)).
  `peer_log(&BR_PEER_NONE, ...)` passed a plain `BRPeer` to `BRPeerHost()`, which casts it to the larger
  `BRPeerContext`. Those calls now use `manager_log()`. Caught by ASan on the discovery path.

### Changed

- **Hardcoded backup peers refreshed** ([#29](https://github.com/gruntsoftware/core/pull/29)). Only 16 of the
  previous 108 still worked as SPV peers (86 refused connections, 4 dropped the handshake, 2 lacked bloom
  support). Replaced with 26 IPv4 nodes on port 9333 from a mainnet crawl on 2026-11-22: `NODE_NETWORK|NODE_BLOOM`
  nodes that returned a merkleblock for a loaded bloom filter in at least two of three repeat runs.

### Behaviour changes for apps

- A successful publish now completes after the tx relays back, typically a few seconds after sending.
- A rejected tx now fails with `ETIMEDOUT` after `PROTOCOL_TIMEOUT` (20s). When it times out, the peers it was
  sent to (up to 7) are disconnected. This adds to `connectFailureCount`, which resets on the next successful
  connect and stays under `MAX_CONNECT_FAILURES`.
- Apps get no API peers until they call `BRPeerManagerSetApiPeers()`; until then discovery uses the refreshed
  hardcoded, saved and DNS-seeded peers.

### Testing

- `make test` passes on mainnet, including new `BRPeerManagerTests` for `BRPeerManagerSetApiPeers()` (flag
  filtering, duplicates, default port, list replacement, 175-peer cap). Also passes under ASan on macOS.
- Peer selection and fallback were exercised by a local harness against mainnet under ASan (live, timing-out,
  refusing and absent API lists, plus fixed peer mode); all runs connected within about 1s. That harness is not
  in the repo.
- The test suite does not cover publishing or the teardown race.

## v10.4.1

**Branch:** `release/v10.4.1` &middot; **Merged from:** `main` (PR [#25](https://github.com/gruntsoftware/core/pull/25))

Fixes the trusted-node ("fixed peer") sync path introduced in v10.4.0: setting a trusted node had no effect on
sync, and once that was fixed, tunes the bloom filter and connection behavior for that mode.

### Fixed

- **`BRPeerManagerSetFixedPeer()` was ignored by `_BRPeerManagerFindPeersV2()`** — the newer V2 peer-discovery
  path never checked whether a fixed peer was configured, so `BRPeerManagerConnect()` picked a random
  hardcoded/DNS peer regardless of a user-selected trusted node. `_BRPeerManagerFindPeers()` (the original path)
  already handled this correctly; `_BRPeerManagerFindPeersV2()` now mirrors it.
- **Fixed-peer sync used the same adaptive bloom false-positive rate as normal multi-peer sync**, including the
  misbehaving-peer sanity check that disconnects a peer whose observed false-positive rate climbs too high.
  That check assumes peer diversity (drop one, pick another) that fixed-peer mode doesn't have by design — a
  single pinned peer has no fallback, so the adaptive/disconnect logic is now skipped while a fixed peer is
  set, and `BLOOM_TRUSTED_FALSEPOSITIVE_RATE` is used as the pinned rate instead. Restarting a sync without a
  fixed peer still resets to `BLOOM_DEFAULT_FALSEPOSITIVE_RATE` and resumes adaptive behavior as before.

### Tuning

- `BLOOM_TRUSTED_FALSEPOSITIVE_RATE` moved twice this release: `0.1` → `0.0001` → **`0.0005`**. The original
  `0.1` was chosen so a single trusted node can't distinguish real matches from noise; live device testing
  (Pixel 4a, fixed-peer sync against a real Litecoin Core node) showed this rate has essentially no bandwidth
  cost against a *compliant* peer once tightened, since expected false positives per block approach zero well
  before `0.0001`. Settled on `0.0005` rather than staying at `0.0001` to keep more headroom against
  `BRBloomFilterNew`'s `BLOOM_MAX_FILTER_LENGTH` clamp for wallets with larger address/UTXO/transaction
  histories than the one this was tested against — past that clamp, the filter's hash-function count can round
  down to 0, which makes it match unconditionally (see `BRBloomFilterContainsData()`), the same
  "relays-everything" symptom this tuning is meant to avoid, just self-inflicted rather than peer-caused.
- Note for anyone chasing an unexpectedly slow fixed-peer sync: this rate only matters against a peer that
  actually applies a loaded bloom filter. Testing against a real node also surfaced one that accepted a
  correctly-sized `filterload` but never used it to restrict `merkleblock`/`tx` relay — every value of this
  constant is equally ineffective against a peer like that. That's a peer-side limitation outside this
  library's control, not something this release can fix, but it's why sync speed on a trusted-node connection
  should be diagnosed against the peer's own behavior (e.g. its `getpeerinfo` message byte counts) before
  assuming a client-side rate is the bottleneck.

### Performance

- **`TCP_NODELAY` set on peer sockets** (`BRPeer.c`) — the wire protocol is small-message/request-response
  heavy (version/verack, ping/pong, getheaders/getdata), and Nagle's algorithm plus the remote side's delayed
  ACKs added latency to every one of those round trips for no bandwidth benefit. Doesn't affect the bulk
  merkleblock/tx stream, which already sends full-size segments, but benefits fixed-peer sync in particular,
  which is chatty with small round trips over a single connection. Non-fatal like the neighboring
  `SO_KEEPALIVE`/`SO_NOSIGPIPE` calls — a platform where `TCP_NODELAY` fails just keeps Nagle's default
  behavior.

## v10.4.0

**Branch:** `release/v10.4.0` &middot; **Merged from:** `develop` (PRs [#21](https://github.com/gruntsoftware/core/pull/21)/[#22](https://github.com/gruntsoftware/core/pull/22))

Resolves both items carried as "Known issues" from v10.3.0, plus a broader correctness/memory-safety pass this
work surfaced along the way. What started as fixing a CircleCI compile failure grew into root-causing every
subsequent CI failure it exposed, rather than working around them.

### Fixed

- **`BRChainParams.h` failed to compile under GCC** (`initializer element is not constant`) — the exact
  GCC-vs-Clang gap flagged as a known issue in v10.3.0. The `uint256(...)` macro expands to a `UInt256`
  compound literal; GCC only accepts a compound literal as a static-storage-duration object's initializer when
  it's the object's *entire* initializer, not nested as a member's sub-initializer inside the checkpoint
  tables' larger aggregate initializer. Added `uint256_init()`, which expands to a bare `{ .u8 = {...} }`
  brace list instead — ordinary constant-expression syntax with no such restriction.
- **The three pre-existing test failures from v10.3.0** (`BRKeyTests`, `BRBIP32SequenceTests`,
  `BRMerkleBlockTests`) — all three turned out to be leftover Bitcoin-mainnet test fixtures and WIF strings
  from this fork's breadwallet-core origin that Litecoin's own code correctly rejects. `BRKeySetPrivKey()`'s
  return value was never checked, so a rejected Bitcoin-format WIF silently left the test reusing a stale key
  from the previous sub-test instead of failing loudly. Converted every fixture to genuine Litecoin-derived
  vectors; `BRMerkleBlockTests` in particular used a real Bitcoin block whose SHA256d difficulty target has no
  relation to Litecoin's Scrypt proof-of-work, so it never could have passed — replaced with a synthetic block
  whose nonce was mined for real against Litecoin's own proof-of-work using this library's own `BRScrypt()`.
- **`BRBIP38KeyTests` had been permanently disabled** rather than fixed, for the same reason: BIP38's
  addresshash is network-specific by construction, so Bitcoin's canonical vectors could never pass under
  Litecoin. Converted 4 of the 8 vectors to genuine Litecoin WIF/BIP38 pairs and re-enabled the suite; the
  4 EC-multiplied vectors are intentionally left out (documented in a comment) since this library only ever
  implemented BIP38 EC-multiply *decode*, not encode, and hand-rolling new encode-side crypto solely to
  manufacture test fixtures wasn't worth the risk.
- **A real strict-aliasing miscompilation under GCC** in `UIntNSetBE()`/`UIntNSetLE()` (`BRInt.h`), found by
  installing real GCC locally and reproducing `BRMerkleBlockTests`' failure directly (previously it looked
  Clang-only-diagnosable: every individual field checked out correct by hand, which turned out to mean the
  *data* was fine and the *compiled code* wasn't). These functions wrote via a whole-object assignment through
  a pointer cast to a locally-declared union type; GCC's optimizer used the resulting strict-aliasing violation
  to justify silently dropping the write. Fixed by writing byte-by-byte instead, matching the alias-safe
  pattern the `Get` counterparts already used. This is used throughout wire-format serialization (transactions,
  blocks, peer protocol), so this miscompilation was plausibly affecting more than the one test that surfaced
  it.
- **Two more genuine undefined-behavior bugs** found investigating the above, neither of which turned out to be
  the root cause but both real: `BRHMACDRBG()` called `memcpy()` with a `NULL` source at length 0 (UB in C even
  at length 0) on every "generate more output" call, which was causing all 8 `BRDrbgTests` NIST vectors to fail
  under GCC; and `BRMurmur3_32()` cast an arbitrary, non-4-byte-aligned buffer to `uint32_t*` and dereferenced
  it directly, a genuine unaligned-read + strict-aliasing violation reachable from `BRBloomFilterTests`.
- **Several real memory leaks**, found once `build-asan`'s LeakSanitizer could finally run to completion (it
  couldn't, until the above fixes landed): `BRPaymentProtocolPaymentFree()` freed its transactions array's
  container without freeing the transactions it held, and separately never freed the struct itself; and — the
  highest-impact one — `BRWalletCreateTransaction()`, `BRWalletCreateOpsTransaction()`, and
  `BRWalletFeeForTxAmount()` each leak a local output's script buffer on every call, affecting every successful
  call to the most commonly used function in the wallet API, not just this test suite.
- Renamed `BITCOIN_PUBKEY_ADDRESS`/`BITCOIN_SCRIPT_ADDRESS`/`BITCOIN_PRIVKEY` (+ testnet variants) to
  `LITECOIN_*` (`BRAddress.h`/`.c`, `BRKey.c`). Pure rename, same values — the misleading naming is exactly
  what made the test-vector bugs above easy to introduce and hard to notice for 8 years.

### Verification

- `make test` / `make testnet` pass locally under both Clang and real GCC (Homebrew `gcc-16` — this machine's
  `cc`/`gcc` is Apple Clang, which never reproduced the strict-aliasing bug above).
- CI green on both `build-and-test` and `build-asan`.
- The one change that touches computed wire-format output (`UIntNSetBE`/`UIntNSetLE`) was independently
  verified against real, on-chain Litecoin transactions pulled from an independent block explorer — parsed,
  re-serialized to byte-identical output, and hash-matched against the real network's txids. That verification
  is now a permanent part of the test suite: `BRRealChainDataTests()` embeds 25 real pre-SegWit-activation
  transactions (spanning genesis block 1 through block 806400) that are round-tripped end to end, plus 10 real
  post-activation SegWit transactions used to verify the marker/flag detection that documents this library's
  known SegWit-unsupported limitation, since `BRTransactionParse`/`BRTransactionSerialize` have no SegWit
  wire-format support.

## v10.3.0

**Branch:** `release/v10.3.0` &middot; **Merged from:** `develop` (PR [#17](https://github.com/gruntsoftware/core/pull/17))

### Fixed

- **Native SIGSEGV crash** (`BRPeerManagerLastBlockHeight`, offset `0xb8`) — `BRPeerManagerRescan()` assigned
  `BRSetGet()`'s result directly to `manager->lastBlock` with no `NULL` check. When a checkpoint block wasn't
  found in the block set, this left every subsequent read of `manager->lastBlock->height`/`->timestamp`
  dereferencing `NULL`. Root-caused from a symbolicated Firebase Crashlytics tombstone
  (issue `a82fa4956025d87609f0f8ba2e87a11d`, 3 crashes, regressed) that pointed at the exact function and byte
  offset. `BRPeerManagerRescan()` now keeps the previous `lastBlock` instead of nulling it out when the
  checkpoint lookup misses.
- **Defense in depth**: `BRPeerManagerEstimatedBlockHeight`, `BRPeerManagerLastBlockHeight`,
  `BRPeerManagerLastBlockTimestamp`, and `BRPeerManagerSyncProgress` — the full public accessor surface that
  reads `manager->lastBlock` — now guard against it being `NULL` so a future regression degrades gracefully
  instead of crashing the host process.
- **`make test` was silently unbuildable**: `BRTransactionTests()` had a whole `BRTransactionCopy` test block
  duplicated verbatim, causing a `redefinition of 'src'`/`'tgt'` compile error; and `test.c` guarded `main()`
  with `#ifndef BITCOIN_TEST_NO_MAIN`, which only checks definedness (not value) and so always excluded
  `main()` given the Makefile's `-DBITCOIN_TEST_NO_MAIN=0`. Both fixed — `make test` now builds, links, and
  runs end-to-end.

### Added

- **`BRPeerManagerSetIntegrityWarningCallback()`** — a new optional callback fired when the manager detects and
  recovers from unexpected internal state (e.g. the missing-checkpoint case above) instead of crashing, so
  embedding apps (Android, iOS) can route these recovered-from states into their own crash/analytics tooling
  rather than them going unmonitored.

### Known issues (not fixed in this release)

- Three pre-existing test failures unrelated to the above: `BRKeyTests`, `BRBIP32SequenceTests`
  (`BRBIP32BitIDKey`), `BRMerkleBlockTests` (`BRMerkleBlockParse`).
- A GCC-vs-Clang compiler portability gap in `BRChainParams.h`'s checkpoint tables: the `uint256(...)` macro
  used inside file-scope `static const` array initializers is accepted by Clang (used locally and on this
  release's CI setup) but rejected by strict GCC (`initializer element is not constant`), as hit on CircleCI's
  GCC-based build image. Tracked for a follow-up release.
