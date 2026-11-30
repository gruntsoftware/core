//
//  BRChainParams.h
//
//  Created by Aaron Voisine on 1/10/18.
//  Copyright (c) 2019 breadwallet LLC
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

#ifndef BRChainParams_h
#define BRChainParams_h

#include "BRMerkleBlock.h"
#include "BRSet.h"
#include <assert.h>

typedef struct {
    uint32_t height;
    UInt256 hash;
    uint32_t timestamp;
    uint32_t target;
} BRCheckPoint;

// BIP157 basic filter header at a block height that's a multiple of 1000, the heights getcfcheckpt reports. used to
// catch peers serving a wrong filter header chain, even when every connected peer is dishonest. the hash is in the
// usual reversed (display) byte order, like BRCheckPoint
typedef struct {
    uint32_t height;
    UInt256 filterHeader;
} BWFilterCheckPoint;

typedef struct {
    const char * const *dnsSeeds; // NULL terminated array of dns seeds
    uint16_t standardPort;
    uint32_t magicNumber;
    uint64_t services;
    int (*verifyDifficulty)(const BRMerkleBlock *block, const BRSet *blockSet); // blockSet must have last 2016 blocks
    const BRCheckPoint *checkpoints;
    size_t checkpointsCount;
    const BWFilterCheckPoint *filterCheckpoints; // sorted by height, may be NULL
    size_t filterCheckpointsCount;
    const char * const *backupPeers; // NULL terminated array of hardcoded peer ips, used without the api, may be NULL
    uint32_t powLimit; // highest difficulty target a header may have, in compact format, 0 for 0x1e0fffff
} BRChainParams;

static const char *BRMainNetDNSSeeds[] = {
    "dnsseed.litecoinpool.org.", "seed-a.litecoin.loshan.co.uk.", "dnsseed.thrasher.io.",
    "dnsseed.koin-project.com.", "dnsseed.litecointools.com.", NULL};

// hardcoded mainnet peers, the backup for when the api (BRPeerManagerSetApiPeers) is unavailable or its peers don't
// work. Mainnet crawl, 2026-11-22: 381 reachable IPv4 nodes on the standard port, 29 advertising
// NODE_NETWORK|NODE_BLOOM. These are the ones that also returned a merkleblock for a loaded bloom filter in most of
// the repeat runs, except 24.99.84.12, which passed but identifies itself as /Satoshi:0.13.2/. Newer software
// first, since all get the same timestamp and peer selection favors the front of the list.
static const char *BRMainNetBackupPeers[] = {
    "86.107.187.54",
    "31.7.59.196",
    "70.63.170.86",
    "193.164.140.87",
    "31.172.68.217",
    "213.141.198.207",
    "37.187.135.199",
    "77.247.178.158",
    "51.75.147.82",
    "147.182.167.48",
    "152.42.139.133",
    "162.19.204.41",
    "91.121.62.2",
    "193.198.34.24",
    "77.42.113.13",
    "81.78.153.250",
    "46.4.105.19",
    "78.46.46.22",
    "95.216.118.33",
    "212.92.101.189",
    "5.189.187.89",
    "95.216.21.47",
    "97.181.180.4",
    "54.38.92.54",
    "54.38.222.61",
    "92.75.134.75",
    NULL};

static const char *BRTestNetDNSSeeds[] = {
    "testnet-seed.ltc.xurious.com.", "seed-b.litecoin.loshan.co.uk.", "dnsseed-testnet.thrasher.io.", NULL
};

// blockchain checkpoints - these are also used as starting points for partial chain downloads, so they must be at
// difficulty transition boundaries in order to verify the block difficulty at the immediately following transition
// BRCheckPoint description
// height == Litecoin blockheight
// hash == Litecoin transaction hash
// timestamp == Unix timestamp
// target == Bits
//
// To verify use curl https://api.blockcypher.com/v1/ltc/main/blocks/#hash

static const BRCheckPoint BRMainNetCheckpoints[] = {
    {       0, uint256_init("12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"), 1317972665, 0x1e0ffff0 },
    {   20160, uint256_init("633036c8df655531c2449b2d09b264cc0b49d945a89be23fd3c1a97361ca198c"), 1319798300, 0x1d055262 },
    {   40320, uint256_init("d148cdd2cf44069cef4b63f0feaf30a8d291ca9ea9ba7e83f226b9738c1d5e9c"), 1322522019, 0x1d018053 },
    {   60480, uint256_init("3250f0a560d55f039c34bfaee1b71297aa5104ac6641778f9a87d73232d12c6c"), 1325540574, 0x1d00e848 },
    {   80640, uint256_init("bedc0a090b740b1902d870aeb6caa89040a24e7d670d46f8ef035fd9d2e9ce80"), 1328779944, 0x1d00ab92 },
    {  100800, uint256_init("7b0b620d15f781faaaa73b43607a49d5becb2b803ef19b4010014646cc177a61"), 1331873688, 0x1d00ae9f },
    {  120960, uint256_init("dbd6249f30e5690890bc03dabcc0a526c46adcde572be06af4075b6ea28aa251"), 1334881566, 0x1d009e48 },
    {  141120, uint256_init("5d5e15a45cecf2b9528e36e63c407167423a2f9963a96bbce3b67b75fd10be2a"), 1338009318, 0x1d00d6a6 },
    {  161280, uint256_init("f595c754d0abcfe3616573bfabee01b230ec0ea6b2f2894c40214ea23d772b6c"), 1340918301, 0x1d008881 },
    {  181440, uint256_init("d7fa3152959f3c25e33edf825f7cbef75ee651d5f9183cc4ed8d19d57b8f35a4"), 1343534530, 0x1c1cd430 },
    {  201600, uint256_init("d481df8e8ce144fca9ae6b3157cc706e903c6ea161a13d2c421270354a02d6d0"), 1346567025, 0x1c1c89e8 },
    {  282240, uint256_init("8932095fba44bd6860fd71745c0dca908769221a47166ab1fb442b6cefcd53fb"), 1358801720, 0x1c0ced21 },
    {  342720, uint256_init("33f62e026a202be550e8a9df37d638d38991553544e279cb264123378bf46042"), 1367113967, 0x1c0095a5 },
    {  383040, uint256_init("5c0a443361c1356796a7db472c69433b6ce6108d61e4403fd9a9d91e01009ce3"), 1372971948, 0x1b481262 },
    {  443520, uint256_init("37d668803ed1efc24ffab4a2a90da9ac92679acf68370d7570f042c2bd6d651b"), 1382034998, 0x1b3f864f },
    {  504000, uint256_init("97db0624d3d5137bc085f0d731607314972bb4124b85b73420ef9aa5fc10d640"), 1390892377, 0x1b1aa868 },
    {  564480, uint256_init("c876276bf12754c2b265787d9e7ab83d429e59761dc63057f728529018db7834"), 1399724592, 0x1b099dce },
    {  624960, uint256_init("ccac71fafe98107b81ac3e0eed41190e4d47600962c93c49db8843b53f760bda"), 1408389228, 0x1b02552d },
    {  685440, uint256_init("29d2328990dda4c4870846d4e3d573785452bed68e6013930a83fc8d5fe89b09"), 1417289378, 0x1b01473b },
    {  745920, uint256_init("04809a35ff6e5054e21d14582072605b812b7d4ae11d3450e7c03a7237e1d35d"), 1426441593, 0x1b019b8c },
    {  806400, uint256_init("e2363e8b3e8f237b9b1bfc1c72ede80fef2c7bd1aabcd78afed82065a194b960"), 1435516150, 0x1b019268 },
    {  846720, uint256_init("6f5d94d7cfd01f1dbf4aa631b987f8e2ec9d0c57720604787b816bafe34192a8"), 1441561050, 0x1b0187a3 },
    {  901152, uint256_init("cfccdf8e3830ae4879e910051ac3dc583b4fb45b83be3a38019e5d9326dfa223"), 1449698771, 0x1b015b0e },
    {  953568, uint256_init("e46e01cf1239cffa69408ac162d517bac5a4899972e0328fd0ba4d93e8ad3764"), 1457542869, 0x1b013c91 },
    { 1058400, uint256_init("76ce37c66d449a4ffbfc35674cf932da701066a001dc223754f9250dd2bdbc62"), 1473296285, 0x1b013ca7 },
    { 1260000, uint256_init("85a22b528d805bf7a641d1d7c6d96ef5054beda3dcab6be7b83f2e3df24b33a8"), 1502976600, 0x1a25a0d3 },
    { 1411200, uint256_init("92c85b76f3d4bffca76b23717e4eb1b667c77c96fd52d4dd5dd843bbee64cd73"), 1524838967, 0x1a0203a7 },
	{ 1632960, uint256_init("8e9313981432a4f352cef82dc45cc9f914588dd84529a57944ead9f1062d165e"), 1558020155, 0x1a015f03 },
    { 1814400, uint256_init("e6869446f389dede0fffb15c56903bf9f1428b22708af8812d486fdba9fd745b"), 1585544448, 0x1a03638f },
    { 2036160, uint256_init("97ab7a0bf3cd7d694c1b369090aea9449e93f92763808de2a073cc8ab0657292"), 1618643881, 0x1a01ab48 },
	{ 2237760, uint256_init("976df9ca4a1ff4671c81768e186619da25d9ecc8a93c1d3344e64a966b71a789"), 1648791852, 0x1a0110f6 },
    { 2419200, uint256_init("6a4f7acc6be7b59a1814c1ce29820f2775c8ca8270ba03cde25867cf433aecfe"), 1675905681, 0x1a00b518 },
	{ 2620800, uint256_init("f6612cd3992216f53a915d92030f1fd25f1ff20915db250fbb7b4ff7ac519b2f"), 1706095690, 0x1a008b1e }
};

static const BRCheckPoint BRTestNetCheckpoints[] = {
    {       0, uint256_init("4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0"), 1486949366, 0x1e0ffff0 },
	{ 2282112, uint256_init("b64455a7630d72d982d7e00966e04e3c148a482d2f2b52e20bd7acc3aadbcd69"), 1649496420, 0x1e03ffff }
};

static int BRMainNetVerifyDifficulty(const BRMerkleBlock *block, const BRSet *blockSet)
{
    // const BRMerkleBlock *previous, *b = NULL;
    // uint32_t i;

    // assert(block != NULL);
    // assert(blockSet != NULL);

    // // check if we hit a difficulty transition, and find previous transition block
    // if ((block->height % BLOCK_DIFFICULTY_INTERVAL) == 0) {
    //     for (i = 0, b = block; b && i < BLOCK_DIFFICULTY_INTERVAL; i++) {
    //         b = BRSetGet(blockSet, &b->prevBlock);
    //     }
    // }

    // previous = BRSetGet(blockSet, &block->prevBlock);
    // return BRMerkleBlockVerifyDifficulty(block, previous, (b) ? b->timestamp : 0);
    return 1;
}

// filter header checkpoints. every 100,000 blocks, plus the heights ltcsuite/neutrino hardcodes
// (chainsync/filtercontrol.go). values from getcfcheckpt on 2026-11-29: mainnet agreed by 8 nodes in different /16
// networks, testnet by 4, and both agree with every neutrino value at a height that's a multiple of 1000
static const BWFilterCheckPoint BWMainNetFilterCheckpoints[] = {
    {   50000, uint256_init("40ef276cc92c0edf323ee0be4cda6d72007846470329a150547947d52064841c") },
    {  100000, uint256_init("16481d67008768cbbfde5a5a4440cb53cc7c6bf6fa7d619aafbcfaa4a708830e") },
    {  150000, uint256_init("60f41c9a1e84590c14783413df2b4d865d4b09fee90ee50b48999a3877e8bc5f") },
    {  200000, uint256_init("1d8ae5508739c0d545312b210d2f17cb0bf84ced29ab2dacbd47485b12036766") },
    {  250000, uint256_init("60f3a67c5f95e4b34048b9c6df43580f587da749d3adab6cc7293c255155de08") },
    {  300000, uint256_init("c3ce44651b1cce4b7b2fcd07861948363759f95c9a7e03e1ac7e4f79b9cc7763") },
    {  350000, uint256_init("43d979781b215b365cc94be7e5205aaf24607d64088a81e8c87e686051da720b") },
    {  400000, uint256_init("aeee99ab1ebb87053bfb0956f2482320a6f1aa18b76b90066fcb6da7303a7aa7") },
    {  500000, uint256_init("f8aaf8bb9ec1b9e2dae9c9e37e12d0be9712572bfbd1de15a4fda4b39539136c") },
    {  550000, uint256_init("6657d5df5779ee936841b3979a950467666e47d6dae74b77b8249fac1d226c6d") },
    {  600000, uint256_init("491a699439130c8898d488f4eb88528604ac6721dc2775b8567ef62847840174") },
    {  650000, uint256_init("8e0d153a67219128c5be6c1eafecb358d7c32fb78f7188dcce067a3340b57f54") },
    {  700000, uint256_init("9c458879fc6ec919c9040400618699e64b7ff175cf420788b3c68dadfdf8582a") },
    {  800000, uint256_init("255c19740ce1a58c7949d0e46f70531e6b7c3bb350628678547bebb33c33d575") },
    {  801000, uint256_init("c4fd4b38ecc56f1cb35037c2ff8395b48c477368d0edeec16bc7dd065314685e") },
    {  900000, uint256_init("a77129696be339d07a46836c8cda71e93d1812b5806a1a4c047c3e35913c7b89") },
    {  901000, uint256_init("62752d9fd50e1876a731087f6fcc28abad5f25d51d7eb04351f81bf80096f31f") },
    { 1000000, uint256_init("e03c30f2a04b22fe47567199fea2688f1f113cded3e4d367429061c038b8a33e") },
    { 1001000, uint256_init("2e73db026373af029f37201515870f607b9ad9f541811e65208e228f3719ba95") },
    { 1100000, uint256_init("f583e403d23f35665f91b6a4e53428b7adc741f1a482650612d7ac38cb282ba1") },
    { 1101000, uint256_init("2f157ca9fd36cb5cf7bd5a881e40c112c82a35dab578dd8b57747211a68fe296") },
    { 1200000, uint256_init("62fe92d209d85aed226b674882340933d4ef2932995b118d2582f319d2009237") },
    { 1201000, uint256_init("9bfb167a5b3e41567315fe1ba8ecbb964cc7fac11b37c9e874a3beb79f6fca5d") },
    { 1300000, uint256_init("0810cb0a8d04b7e06159d59afedc795b6ed487d9686e362c3a5ca81485cf9a79") },
    { 1301000, uint256_init("0074cd8e4c41407320ca0b3d640265114ec184ae29970a9ab04d6d7e6c67cc43") },
    { 1400000, uint256_init("9ea23bd8815ff3fc7f03054f9dc16c3cb41af64f69955ea4e54f3ff65fe1f1c4") },
    { 1403000, uint256_init("b99e248cea04bdcf8cc988ea5ebc91b6e7a190c6896a9df718f1b702cf636b28") },
    { 1500000, uint256_init("baf7307324a94c0330716d592c87797e8e7f3a3c4e3c7d94480b24dd50308576") },
    { 1505000, uint256_init("ffdf8b4637b533a5848563d8541a116c3cf1584bef07a05fd11ed4ba0b61e10c") },
    { 1600000, uint256_init("b86855d64d492c65f5ca5bdca38d601e06455f6b6ece3f73be70f6f22bd1e74a") },
    { 1603000, uint256_init("c9c115714f37e5e325effc9a386a5659844a5abfa6c25695fd591c4a61933b13") },
    { 1700000, uint256_init("94b73a1855a184b6081f2b86de01f04e03f50d39c998ba3b1a74f7def952ced8") },
    { 1701000, uint256_init("f6bee45920a347c2b245a5c9796c20268c27bc7143c7c62ac0ac2cc9b5dcdace") },
    { 1781000, uint256_init("6d2505ff9d8ecaa573db0bb3aa34fc48986de30a39d29c3137333d753ae2b868") },
    { 1800000, uint256_init("c6647e3a3f1a268d78a2127a812c44c9a95d02494b23dee542a7589294be70f8") },
    { 1865000, uint256_init("ed28ca668aafad16b94dea78e2ed738dcfb64eedc2f49ccab670071c26d210ee") },
    { 1900000, uint256_init("214b12ea43795245d13f53322cbcf276934d19d4ad54332d97a982e5913c6bcf") },
    { 1999000, uint256_init("01569255d7f6b3f1297b1b59538d443ac8f5a3e0dd8dcf48a4ca564f2e017ce1") },
    { 2000000, uint256_init("50af3d09477d5e9305f75c6e2ecf817fcd773f69dfdf2e3fa4e2ae196cbcf8c8") },
    { 2100000, uint256_init("7b1de61102e88d6b6144f056300550f884316b6e44a893242910461e076262b3") },
    { 2101000, uint256_init("c52a617fe976ff7a1ddb282cf0d86f966ffe6f83c1d8f56fce115a1228ef59de") },
    { 2200000, uint256_init("01e01c1cacb1646c7c52fbf3432e3fec68d61370b89905d7e0a5d074e5c583b4") },
    { 2215000, uint256_init("da27b1459b1105d9e95f8709215a9e990d1a5f827b3f0603e8759a4b9915e3b6") },
    { 2300000, uint256_init("e65b83afb84629c65b5f7ada2e65130ca63610578bd370f10950ede053fe7a09") },
    { 2400000, uint256_init("2c745df81978836ef5302fd843be08490b48ef6367734e0014772655545a017d") },
    { 2500000, uint256_init("bf45a3d7faa113ff6688a61b626ab3bac2bf88770a0d208fd163d732250a29b6") },
    { 2600000, uint256_init("a6cf2ddba61f3ac2e138adddcb0e65f7567002abd50e04a35a72b81ff8feab8f") },
    { 2700000, uint256_init("4aadb9f3988a0db24c70dd04db11689d6ff16f18153a25f4e30606175e4e30f3") },
    { 2800000, uint256_init("c37780ddbec7355c59e4841ee61f186880e56cde527db1a6bb041d8f6fcd7964") },
    { 2900000, uint256_init("631d1af4700fd80287bc1dfb6a33fe2cd690a04d61dc1455f554b731ee650040") },
    { 3000000, uint256_init("7de081e269c26203aa194df87292d4124c8bd5d931a82a3cf28376e171934ccb") },
    { 3100000, uint256_init("72f9357b08ea3ea0d31a267bf7ff762731caf585fc00a26f9529c6751487d179") },
    { 3200000, uint256_init("089698dd97e4437e5e4412031ea5d637a438c4ab12923d658a2f8a402fe9e43f") }
};

static const BWFilterCheckPoint BWTestNetFilterCheckpoints[] = {
    {   10000, uint256_init("3b98491e48c3f89e6aba3466ab2f1ba802faef6e5ea92c7b0bcc20682ba44465") },
    {  100000, uint256_init("365a055e51358323a168400e199f08a7ffb23224adee57bb720a4ddad32076c3") },
    {  101000, uint256_init("8b54ceec6cde1f1b20e6ac2b28dcf3d72c51799760e625b156fca8b7c5c0a558") },
    {  200000, uint256_init("c1e3c9cd99c19b07afa3ebafb462998dac56f833cad3b7015c88c518dd65acad") },
    {  300000, uint256_init("791145d2e680661828853fed77bc0010793c3f3665fdcf81488e6e785add1662") },
    {  303000, uint256_init("3ff217c2f372bc3bb7273e085906183f8afac1858922c710e05d2f961357b21f") },
    {  400000, uint256_init("5aa219a7ba01426aba2819482cb74d5364a39f858e35b1cc9f630e8d4d869222") },
    {  500000, uint256_init("d9b4c8876f45387ad9b0cf5fe76139a6d21656671b438c64e545aa0ec572f49e") },
    {  505000, uint256_init("1b7ebeabbcc37731932b09a68f36b4a3a54aa6067805a3ea6c057d866e8549d1") },
    {  600000, uint256_init("48b8ccc095d108c5d3f8e3723a8d38ba40a0ffdf9423c0eb8079fbfc12078770") },
    {  700000, uint256_init("44b006ff299b0009d7cc31ab7bfbc60555392be2b21c5a5d7f74da0d2b7ebd89") },
    {  707000, uint256_init("ec15c1a28981cb19096b5b9aea2f2389fc41e755a1b0228f27f2976d50851e21") },
    {  800000, uint256_init("719974590f48011251eea3629becf7a616e882103566441e3003491641adaf91") },
    {  900000, uint256_init("88603531ecb7b25c88e457fa0cb724575ba35820b7cbe0b21896586544bb5cd2") },
    {  909000, uint256_init("cd51428ecfbe42bcd3920c42eaa1ad14d5b2eecff7d8a57d70df9e0b247f5b4a") },
    { 1000000, uint256_init("a532b6546a503a07c94d7948a59b939b8c70ee8e5985414f946a20384648812a") },
    { 1100000, uint256_init("9117586a987fb0875647a978a5ef09122d74022be51f14d97863fb6e37c537bd") },
    { 1111000, uint256_init("52a74833414ded5b7bdc7e274b0107569adcdb09cdd9f75bf25ad8793aac437c") },
    { 1200000, uint256_init("7de8ff29c9f7827b6016747805cc005a1daea744e79efed257405394ffd21751") },
    { 1300000, uint256_init("b388a9fbbcf9aa60c0bbcff3a60f204db5b6d4ab045347f3e5fc16c79801d0a6") },
    { 1313000, uint256_init("c81c0db37c5bcf27ba973215770a8a17630cb85db5035f898c94d1964b9b856a") },
    { 1351000, uint256_init("fd0d8cd62d0ce53ae003c5bd32db4943f330e4a1cc9ea09be6a34325085016e4") },
    { 1400000, uint256_init("df35a87116c3c09de9007f22973523fd0671505d24e5ff78298b642811568823") },
    { 1500000, uint256_init("174b526c613696b18b795dd60a051a988afba0bd61fed8fe15d270729e654b4f") },
    { 1600000, uint256_init("b9e663ac8c985c5e54668aeac59a76210835e256980c5211e195990464ceacc0") },
    { 1700000, uint256_init("401217b32249c7ca0a6386523211785d04111b2611db1e4edd9b378e0adfcfa3") },
    { 1800000, uint256_init("dbe3868a1746730584bd93a059f4f9ae48d9886f4dad1c67b279b7142cab9073") },
    { 1900000, uint256_init("f3109d76a35c7500dbf17f51bc306914ee3084f34837730c8a44c6bbadc25975") },
    { 2000000, uint256_init("3522c596f8ce1e0befedd2b39972dfd0d019271fcc884a44aef11d2550643e6c") },
    { 2100000, uint256_init("86902f271933144af0e2d239b5f22c24a5da11c0161402246fb5618ae0a3efd5") },
    { 2200000, uint256_init("99a561d5ab3ac3a597179effd9106d13ca00623ff80f2e2b14af41a71793b2f6") }
};

static int BRTestNetVerifyDifficulty(const BRMerkleBlock *block, const BRSet *blockSet)
{
    return 1; // XXX skip testnet difficulty check for now
}

static const BRChainParams BRMainNetParams = {
    BRMainNetDNSSeeds,
    9333,       // standardPort
    0xdbb6c0fb, // magicNumber
    0,          // services
    BRMainNetVerifyDifficulty,
    BRMainNetCheckpoints,
    sizeof(BRMainNetCheckpoints) / sizeof(*BRMainNetCheckpoints),
    BWMainNetFilterCheckpoints,
    sizeof(BWMainNetFilterCheckpoints) / sizeof(*BWMainNetFilterCheckpoints),
    BRMainNetBackupPeers,
    0x1e0fffff}; // powLimit

static const BRChainParams BRTestNetParams = {
    BRTestNetDNSSeeds,
    19335,      // standardPort
    0xf1c8d2fd, // magicNumber
    0,          // services
    BRTestNetVerifyDifficulty,
    BRTestNetCheckpoints,
    sizeof(BRTestNetCheckpoints) / sizeof(*BRTestNetCheckpoints),
    BWTestNetFilterCheckpoints,
    sizeof(BWTestNetFilterCheckpoints) / sizeof(*BWTestNetFilterCheckpoints),
    NULL,       // backupPeers, the mainnet ones don't serve testnet
    0x1e0fffff}; // powLimit

#endif // BRChainParams_h
