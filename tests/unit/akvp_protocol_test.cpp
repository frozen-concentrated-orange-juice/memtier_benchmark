/*
 * Unit tests for AKVP v1 (Atoll-KV Native Binary Protocol) codec, rapidhash v3
 * cross-language golden vectors, tablet routing, and response parsing.
 *
 * This file is part of memtier_benchmark (GPLv2).
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

#include "akvp_protocol.h"
#include "protocol.h"

void benchmark_log_file_line(int, const char *, unsigned int, const char *, ...) {}
void benchmark_log(int, const char *, ...) {}
bool is_redis_protocol(enum PROTOCOL_TYPE type)
{
    return type == PROTOCOL_REDIS_DEFAULT || type == PROTOCOL_RESP2 || type == PROTOCOL_RESP3;
}

static int failures = 0;

static void check(bool condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        ++failures;
    }
}

static void put_u16_le(std::vector<uint8_t> &v, uint16_t x)
{
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
}

static void put_u32_le(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back(static_cast<uint8_t>(x & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
}

static void put_u64_le(std::vector<uint8_t> &v, uint64_t x)
{
    put_u32_le(v, static_cast<uint32_t>(x & 0xFFFFFFFFULL));
    put_u32_le(v, static_cast<uint32_t>((x >> 32) & 0xFFFFFFFFULL));
}

static uint16_t get_u16_le(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static uint32_t get_u32_le(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static uint64_t get_u64_le(const uint8_t *p)
{
    return static_cast<uint64_t>(get_u32_le(p)) | (static_cast<uint64_t>(get_u32_le(p + 4)) << 32);
}

static std::vector<uint8_t> build_resp_frame(uint8_t status, uint8_t meta, uint8_t op, uint32_t req_id,
                                             const std::vector<uint8_t> &body, bool with_crc = false)
{
    std::vector<uint8_t> out;
    out.push_back(AKVP_MAGIC);
    out.push_back(AKVP_VERSION);
    out.push_back(status);
    uint8_t m = meta;
    if (with_crc) m |= static_cast<uint8_t>(AKVP_RESP_FLAG_HAS_CRC32C << 4);
    out.push_back(m);
    out.push_back(op);
    out.push_back(0);
    out.push_back(0);
    out.push_back(0);
    put_u32_le(out, req_id);
    put_u32_le(out, static_cast<uint32_t>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
    if (with_crc) {
        put_u32_le(out, akvp_crc32c(out.data(), out.size()));
    }
    return out;
}

// Golden vectors verified against atoll-kv/src/proto.zig (RapidhashV3)
static void test_rapidhash_v3_golden_vectors()
{
    const uint8_t empty[1] = {0};
    check(akvp_rapidhash_v3(0, empty, 0) == 0x0338dc4be2cecdaeULL, "rapidhash v3 empty seed=0");
    check(akvp_rapidhash_v3(AKVP_DEFAULT_HASH_SEED, empty, 0) == 0xb9e419151a7e0178ULL,
          "rapidhash v3 empty default seed");

    const char *abc = "abc";
    check(akvp_rapidhash_v3(0, reinterpret_cast<const uint8_t *>(abc), 3) == 0xcb475beafa9c0da2ULL,
          "rapidhash v3 'abc' seed=0");
    check(akvp_rapidhash_v3(AKVP_DEFAULT_HASH_SEED, reinterpret_cast<const uint8_t *>(abc), 3) == 0xb1d569fb9bc63be8ULL,
          "rapidhash v3 'abc' default seed");

    const char *md = "message digest";
    check(akvp_rapidhash_v3(0, reinterpret_cast<const uint8_t *>(md), strlen(md)) == 0x489e17c8eba5e6e7ULL,
          "rapidhash v3 'message digest' seed=0");
    check(akvp_rapidhash_v3(AKVP_DEFAULT_HASH_SEED, reinterpret_cast<const uint8_t *>(md), strlen(md)) ==
              0x053bfeabe0afd095ULL,
          "rapidhash v3 'message digest' default seed");

    // SMHasher3 256-prefix verification (matches proto.zig SMHasher3 test).
    uint8_t key[256];
    uint8_t hashes[256 * 8];
    for (size_t i = 0; i < 256; i++) {
        key[i] = static_cast<uint8_t>(i);
        uint64_t h = akvp_rapidhash_v3(256 - i, key, i);
        for (int b = 0; b < 8; b++) {
            hashes[i * 8 + b] = static_cast<uint8_t>((h >> (8 * b)) & 0xFFu);
        }
    }
    uint64_t final_h = akvp_rapidhash_v3(0, hashes, sizeof(hashes));
    check(final_h == 0x6d8188a01fdc65eeULL, "rapidhash v3 SMHasher3 256-prefix verification");
    check(static_cast<uint32_t>(final_h) == 0x1fdc65eeu, "rapidhash v3 SMHasher3 low32 checksum");

    // Tablet mapping: power-of-two shift and non-power-of-two fastrange.
    check(akvp_tablet_for_hash(0xFF00000000000000ULL, 256) == 255, "tabletForHash pow2 top byte");
    check(akvp_tablet_for_hash(0x0100000000000000ULL, 256) == 1, "tabletForHash pow2=1");
    check(akvp_tablet_for_hash(0x8000000000000000ULL, 3) == 1, "tabletForHash non-pow2 fastrange");
    check(akvp_tablet_for_hash(0x123456789ABCDEF0ULL, 1) == 0, "tabletForHash single tablet");

    // CRC-32C standard check value ("123456789" -> 0xE3069283).
    const char *check_str = "123456789";
    check(akvp_crc32c(reinterpret_cast<const uint8_t *>(check_str), 9) == 0xE3069283u, "CRC-32C check value");
}

static void test_request_encoding()
{
    abstract_protocol *base = protocol_factory(PROTOCOL_AKVP);
    check(base != NULL, "protocol_factory(PROTOCOL_AKVP) returns non-null");
    akvp_protocol *proto = static_cast<akvp_protocol *>(base);
    evbuffer *in = evbuffer_new();
    evbuffer *out = evbuffer_new();
    proto->set_buffers(in, out);
    proto->set_routing_params(AKVP_DEFAULT_HASH_SEED, 256, 3);

    // 1. HELLO
    int n = proto->configure_protocol(PROTOCOL_AKVP);
    check(n > static_cast<int>(AKVP_HEADER_LEN), "HELLO encodes bytes");
    check(proto->supports_request_id() && proto->get_last_sent_request_id() == 1,
          "HELLO tracks last_sent_request_id=1");
    size_t len = evbuffer_get_length(out);
    check(len == static_cast<size_t>(n), "HELLO evbuffer length matches return");
    const uint8_t *w = evbuffer_pullup(out, -1);
    check(w[0] == AKVP_MAGIC && w[1] == AKVP_VERSION && w[2] == AKVP_OP_HELLO && w[3] == 0, "HELLO header fields");
    check(get_u32_le(w + 8) == 1, "HELLO request_id=1");
    check(get_u32_le(w + 12) == len - AKVP_HEADER_LEN, "HELLO body_len matches");
    evbuffer_drain(out, len);

    // 2. TOPOLOGY
    n = proto->write_command_cluster_slots();
    check(n == static_cast<int>(AKVP_HEADER_LEN + 8), "TOPOLOGY is 24 bytes");
    w = evbuffer_pullup(out, -1);
    check(w[2] == AKVP_OP_TOPOLOGY && get_u16_le(w + 6) == 3 && get_u32_le(w + 8) == 2 && get_u32_le(w + 12) == 8 &&
              get_u64_le(w + 16) == 0,
          "TOPOLOGY header & known_epoch=0");
    evbuffer_drain(out, evbuffer_get_length(out));

    // 3. PUT with expiry
    const char *k = "memtier-42";
    const char *v = "hello-akvp";
    n = proto->write_command_set(k, static_cast<int>(strlen(k)), v, static_cast<int>(strlen(v)), 7, 0);
    const size_t expected_put = AKVP_HEADER_LEN + 15 + strlen(k) + strlen(v);
    check(n == static_cast<int>(expected_put), "PUT encoded size");
    w = evbuffer_pullup(out, -1);
    const uint16_t expected_tid =
        akvp_tablet_for_key_premixed(akvp_rapidhash_premix_seed(AKVP_DEFAULT_HASH_SEED), k, strlen(k), 256);
    check(w[2] == AKVP_OP_PUT && w[3] == 0 && get_u16_le(w + 4) == expected_tid && get_u16_le(w + 6) == 3,
          "PUT header tablet_id & shard_hint");
    check(w[16] == 0 && get_u64_le(w + 17) == 7000ULL && get_u16_le(w + 25) == strlen(k) &&
              get_u32_le(w + 27) == strlen(v),
          "PUT body flags, ttl_ms=7000, key_len, val_len");
    check(memcmp(w + 31, k, strlen(k)) == 0 && memcmp(w + 31 + strlen(k), v, strlen(v)) == 0, "PUT key/val bytes");
    evbuffer_drain(out, evbuffer_get_length(out));

    // 4. GET with allow_follower_read toggled
    proto->set_allow_follower_read(true);
    n = proto->write_command_get(k, static_cast<int>(strlen(k)), 0);
    check(n == static_cast<int>(AKVP_HEADER_LEN + 3 + strlen(k)), "GET encoded size");
    w = evbuffer_pullup(out, -1);
    check(w[2] == AKVP_OP_GET && w[3] == AKVP_REQ_FLAG_ALLOW_FOLLOWER_READ && get_u16_le(w + 4) == expected_tid,
          "GET follower-read flag and tablet_id");
    check(w[16] == 0 && get_u16_le(w + 17) == strlen(k) && memcmp(w + 19, k, strlen(k)) == 0, "GET body");
    evbuffer_drain(out, evbuffer_get_length(out));

    // 5. Multi-GET -> BATCH
    keylist kl(4);
    kl.add_key("k1", 2);
    kl.add_key("key2", 4);
    n = proto->write_command_multi_get(&kl);
    check(n == static_cast<int>(AKVP_HEADER_LEN + 4 + (8 + 3 + 2) + (8 + 3 + 4)), "BATCH multi-get size");
    check(proto->get_last_sent_request_id() == 5, "BATCH tracks last_sent_request_id=5");
    w = evbuffer_pullup(out, -1);
    check(w[2] == AKVP_OP_BATCH && get_u16_le(w + 16) == 2 && w[18] == 0 && w[19] == 0, "BATCH header count=2");
    check(w[20] == AKVP_OP_GET && w[21] == AKVP_REQ_FLAG_ALLOW_FOLLOWER_READ && get_u32_le(w + 24) == 5,
          "BATCH item 0 header");

    // 6. Replay request_id rewrite (with and without CRC-32C)
    std::vector<uint8_t> replay_buf(w, w + n);
    uint32_t rewritten_id = 0;
    check(proto->rewrite_replay_request_id(reinterpret_cast<char *>(replay_buf.data()), replay_buf.size(),
                                           &rewritten_id),
          "rewrite_replay_request_id succeeds");
    check(rewritten_id == 6 && proto->get_last_sent_request_id() == 6 && get_u32_le(replay_buf.data() + 8) == 6,
          "rewrite_replay_request_id patches header req_id");
    replay_buf[3] |= AKVP_REQ_FLAG_HAS_CRC32C;
    put_u32_le(replay_buf, 0);
    check(proto->rewrite_replay_request_id(reinterpret_cast<char *>(replay_buf.data()), replay_buf.size(),
                                           &rewritten_id),
          "rewrite_replay_request_id with CRC succeeds");
    check(rewritten_id == 7 && get_u32_le(replay_buf.data() + 8) == 7 &&
              get_u32_le(replay_buf.data() + replay_buf.size() - 4) ==
                  akvp_crc32c(replay_buf.data(), replay_buf.size() - 4),
          "rewrite_replay_request_id updates trailing CRC-32C");
    evbuffer_drain(out, evbuffer_get_length(out));

    delete proto;
    evbuffer_free(in);
    evbuffer_free(out);
}

static void test_response_parsing()
{
    akvp_protocol *proto = static_cast<akvp_protocol *>(protocol_factory(PROTOCOL_AKVP));
    evbuffer *in = evbuffer_new();
    evbuffer *out = evbuffer_new();
    proto->set_buffers(in, out);

    // 1. HELLO response (with CRC-32C + partial TCP split)
    std::vector<uint8_t> hbody;
    put_u16_le(hbody, AKVP_VERSION);
    put_u16_le(hbody, 0);
    put_u16_le(hbody, 2);   // shard_id
    put_u16_le(hbody, 4);   // shard_count
    put_u16_le(hbody, 128); // tablet_count
    hbody.push_back(7);     // tablet_bits
    hbody.push_back(0);     // cluster_enabled
    put_u64_le(hbody, 99);
    put_u64_le(hbody, 1);
    put_u64_le(hbody, 0x1122334455667788ULL); // custom seed
    put_u32_le(hbody, 64u * 1024u * 1024u);
    put_u32_le(hbody, 0x0B);
    std::vector<uint8_t> hframe = build_resp_frame(AKVP_STATUS_OK, 0, AKVP_OP_HELLO, 1, hbody, true);

    evbuffer_add(in, hframe.data(), 10);
    check(proto->parse_response() == 0, "partial header returns 0");
    evbuffer_add(in, hframe.data() + 10, 20);
    check(proto->parse_response() == 0, "partial body returns 0");
    evbuffer_add(in, hframe.data() + 30, hframe.size() - 30);
    check(proto->parse_response() == 1, "complete HELLO frame parses");
    check(proto->get_response()->has_request_id() && proto->get_response()->get_request_id() == 1,
          "HELLO response records request_id=1");
    check(!proto->get_response()->is_error() && proto->has_hello(), "HELLO decoded cleanly");
    check(proto->get_tablet_count() == 128 && proto->get_hash_seed() == 0x1122334455667788ULL,
          "HELLO updates routing params");
    check(evbuffer_get_length(in) == 0, "HELLO drained buffer");

    // 2. TOPOLOGY response (1 node with 0.0.0.0 wildcard IP, 2 shards, 2 tablets)
    std::vector<uint8_t> tbody;
    put_u64_le(tbody, 5); // topology_epoch
    put_u64_le(tbody, AKVP_DEFAULT_HASH_SEED);
    put_u64_le(tbody, 1); // local_node_id
    put_u16_le(tbody, 2); // tablet_count
    put_u16_le(tbody, 1); // node_count
    tbody.push_back(1); // rf
    tbody.push_back(0); // cluster_enabled
    tbody.push_back(1); // topo_flags: per_shard_ports=true
    tbody.push_back(0); // reserved
    // Node 0
    put_u64_le(tbody, 1);
    tbody.push_back(0);
    tbody.push_back(0);
    tbody.push_back(0);
    tbody.push_back(0);
    put_u16_le(tbody, 6379);
    put_u16_le(tbody, 2);
    tbody.push_back(0); // status
    tbody.push_back(0); // explicit_ports_count
    // Tablets 0, 1
    for (uint16_t tid = 0; tid < 2; tid++) {
        put_u16_le(tbody, tid);
        put_u16_le(tbody, 0);
        put_u16_le(tbody, tid);
        tbody.push_back(0); // state
        tbody.push_back(1); // replica_count
        put_u64_le(tbody, 1);
        put_u32_le(tbody, 1); // isr_mask
        put_u16_le(tbody, 0);
        put_u16_le(tbody, tid);
    }
    std::vector<uint8_t> tframe = build_resp_frame(AKVP_STATUS_OK, 0, AKVP_OP_TOPOLOGY, 2, tbody);
    evbuffer_add(in, tframe.data(), tframe.size());
    check(proto->parse_response() == 1, "TOPOLOGY frame parses");
    check(proto->has_cluster_topology(), "has_cluster_topology() is true");
    check(proto->get_topology().per_shard_ports, "TOPOLOGY per_shard_ports flag decoded");
    check(proto->get_topology().nodes.size() == 1 && proto->get_topology().tablets.size() == 2,
          "TOPOLOGY node/tablet counts");
    check(proto->get_topology().nodes[0].is_wildcard_ip() &&
              proto->get_topology().nodes[0].port_for_shard(1, true) == 6380 &&
              proto->get_topology().nodes[0].port_for_shard(1, false) == 6379,
          "TOPOLOGY wildcard IP and per-shard vs single-port math");

    // 2b. Single-port TOPOLOGY (`per_shard_ports=false`, byte 30 = 0)
    tbody[30] = 0;
    std::vector<uint8_t> tframe_sp = build_resp_frame(AKVP_STATUS_OK, 0, AKVP_OP_TOPOLOGY, 20, tbody);
    evbuffer_add(in, tframe_sp.data(), tframe_sp.size());
    check(proto->parse_response() == 1, "single-port TOPOLOGY frame parses");
    check(!proto->get_topology().per_shard_ports, "single-port TOPOLOGY per_shard_ports == false");
    check(proto->get_topology().nodes[0].port_for_shard(1, proto->get_topology().per_shard_ports) == 6379,
          "single-port TOPOLOGY maps all shards to base port");

    // 3. GET hit with keep_value + TTL prefix, and GET miss
    proto->set_keep_value(true);
    std::vector<uint8_t> gbody;
    put_u64_le(gbody, 5000); // TTL prefix
    const char *payload = "val123";
    gbody.insert(gbody.end(), payload, payload + 6);
    uint8_t gmeta = 1u | static_cast<uint8_t>(AKVP_RESP_FLAG_HAS_TTL_PREFIX << 4);
    std::vector<uint8_t> gframe = build_resp_frame(AKVP_STATUS_OK, gmeta, AKVP_OP_GET, 3, gbody);
    evbuffer_add(in, gframe.data(), gframe.size());
    check(proto->parse_response() == 1, "GET hit parses");
    unsigned int vlen = 0;
    const char *val = proto->get_response()->get_value(&vlen);
    check(proto->get_response()->get_hits() == 1 && vlen == 6 && memcmp(val, "val123", 6) == 0,
          "GET hit strips TTL prefix and preserves value");

    std::vector<uint8_t> empty_body;
    std::vector<uint8_t> mframe = build_resp_frame(AKVP_STATUS_NOT_FOUND, 0, AKVP_OP_GET, 4, empty_body);
    evbuffer_add(in, mframe.data(), mframe.size());
    check(proto->parse_response() == 1, "GET miss parses");
    check(proto->get_response()->has_request_id() && proto->get_response()->get_request_id() == 4,
          "GET miss records request_id=4");
    check(!proto->get_response()->is_error() && proto->get_response()->get_hits() == 0, "GET miss is non-error 0 hits");

    // 4. BATCH response (1 hit, 1 miss)
    std::vector<uint8_t> bbody;
    put_u16_le(bbody, 2);
    put_u16_le(bbody, 0);
    // Item 0: ok, "ab"
    bbody.push_back(AKVP_STATUS_OK);
    bbody.push_back(1);
    put_u16_le(bbody, 0);
    put_u32_le(bbody, 2);
    bbody.push_back('a');
    bbody.push_back('b');
    // Item 1: not_found
    bbody.push_back(AKVP_STATUS_NOT_FOUND);
    bbody.push_back(0);
    put_u16_le(bbody, 0);
    put_u32_le(bbody, 0);
    std::vector<uint8_t> bframe = build_resp_frame(AKVP_STATUS_OK, 0, AKVP_OP_BATCH, 5, bbody);
    evbuffer_add(in, bframe.data(), bframe.size());
    check(proto->parse_response() == 1, "BATCH response parses");
    check(!proto->get_response()->is_error() && proto->get_response()->get_hits() == 1, "BATCH counts 1 hit / 1 miss");

    // 5. REDIRECT with explicit IP and wildcard 0.0.0.0 IP
    std::vector<uint8_t> rbody;
    put_u64_le(rbody, 2);
    put_u64_le(rbody, 3);
    put_u64_le(rbody, 7);
    rbody.push_back(192);
    rbody.push_back(168);
    rbody.push_back(8);
    rbody.push_back(237);
    put_u16_le(rbody, 6381);
    put_u16_le(rbody, 2);
    std::vector<uint8_t> rframe = build_resp_frame(AKVP_STATUS_REDIRECT, 0, AKVP_OP_GET, 6, rbody);
    evbuffer_add(in, rframe.data(), rframe.size());
    check(proto->parse_response() == 1, "REDIRECT parses");
    check(proto->get_response()->is_error() &&
              strcmp(proto->get_response()->get_status(), "-MOVED 0 192.168.8.237:6381") == 0,
          "REDIRECT maps to -MOVED ip:port");

    rbody[24] = rbody[25] = rbody[26] = rbody[27] = 0;
    std::vector<uint8_t> rframe2 = build_resp_frame(AKVP_STATUS_REDIRECT, 0, AKVP_OP_GET, 7, rbody);
    evbuffer_add(in, rframe2.data(), rframe2.size());
    check(proto->parse_response() == 1, "wildcard REDIRECT parses");
    check(proto->get_response()->is_error() && strcmp(proto->get_response()->get_status(), "-MOVED 0 :6381") == 0,
          "wildcard 0.0.0.0 REDIRECT maps to -MOVED 0 :port");

    // 6. CLUSTER_DOWN
    std::vector<uint8_t> cdframe = build_resp_frame(AKVP_STATUS_CLUSTER_DOWN, 0, AKVP_OP_TOPOLOGY, 8, empty_body);
    evbuffer_add(in, cdframe.data(), cdframe.size());
    check(proto->parse_response() == 1, "CLUSTER_DOWN parses");
    check(proto->get_response()->is_error() && !proto->has_cluster_topology() &&
              strncmp(proto->get_response()->get_status(), "-CLUSTERDOWN ", 13) == 0,
          "CLUSTER_DOWN clears topology and sets -CLUSTERDOWN");

    delete proto;
    evbuffer_free(in);
    evbuffer_free(out);
}

int main()
{
    test_rapidhash_v3_golden_vectors();
    test_request_encoding();
    test_response_parsing();
    if (failures > 0) {
        fprintf(stderr, "akvp_protocol_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("akvp_protocol_test: PASS\n");
    return 0;
}
