/*
 * AKVP v1 (Atoll-KV Native Binary Protocol) implementation for memtier_benchmark.
 *
 * Wire specification: atoll-kv/docs/primers/native-binary-protocol.md
 * Reference codec:    atoll-kv/src/proto.zig
 *
 * This file is part of memtier_benchmark (GPLv2).
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "akvp_protocol.h"
#include "memtier_benchmark.h"

// ============================================================================
// Little-Endian Encoding Helpers
// ============================================================================

static inline uint16_t read_u16_le(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static inline uint32_t read_u32_le(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t read_u64_le(const uint8_t *p)
{
    return static_cast<uint64_t>(read_u32_le(p)) | (static_cast<uint64_t>(read_u32_le(p + 4)) << 32);
}

static inline void write_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

static inline void write_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static inline void write_u64_le(uint8_t *p, uint64_t v)
{
    write_u32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    write_u32_le(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFULL));
}

// ============================================================================
// Pure C++11 Rapidhash v3 (pinned to Nicoshev/rapidhash 1ae7842f / proto.zig)
// ============================================================================

static const uint64_t RAPIDHASH_DEFAULT_SECRET[8] = {
    0x2d358dccaa6c78a5ULL, 0x8bb84b93962eacc9ULL, 0x4b33a62ed433d4a3ULL, 0x4d5a2da51de1aa47ULL,
    0xa0761d6478bd642fULL, 0xe7037ed1a0b428dbULL, 0x90ed1765281c388cULL, 0xaaaaaaaaaaaaaaaaULL,
};

static inline void rapid_mum(uint64_t *a, uint64_t *b)
{
#if defined(__SIZEOF_INT128__)
    __uint128_t r = static_cast<__uint128_t>(*a) * static_cast<__uint128_t>(*b);
    *a = static_cast<uint64_t>(r);
    *b = static_cast<uint64_t>(r >> 64);
#else
    uint64_t ha = *a >> 32, hb = *b >> 32, la = static_cast<uint32_t>(*a), lb = static_cast<uint32_t>(*b);
    uint64_t rh = ha * hb, rm0 = ha * lb, rm1 = hb * la, rl = la * lb;
    uint64_t t = rl + (rm0 << 32);
    uint64_t c = t < rl ? 1 : 0;
    uint64_t lo = t + (rm1 << 32);
    c += lo < t ? 1 : 0;
    uint64_t hi = rh + (rm0 >> 32) + (rm1 >> 32) + c;
    *a = lo;
    *b = hi;
#endif
}

static inline uint64_t rapid_mix(uint64_t a, uint64_t b)
{
    rapid_mum(&a, &b);
    return a ^ b;
}

uint64_t akvp_rapidhash_premix_seed(uint64_t seed)
{
    return seed ^ rapid_mix(seed ^ RAPIDHASH_DEFAULT_SECRET[2], RAPIDHASH_DEFAULT_SECRET[1]);
}

uint64_t akvp_rapidhash_v3_premixed(uint64_t premixed_seed, const uint8_t *key, size_t len)
{
    const uint64_t *secret = RAPIDHASH_DEFAULT_SECRET;
    uint64_t seed = premixed_seed;
    uint64_t a = 0;
    uint64_t b = 0;
    size_t i = len;

    if (len <= 16) {
        if (len >= 4) {
            seed ^= static_cast<uint64_t>(len);
            if (len >= 8) {
                a = read_u64_le(key);
                b = read_u64_le(key + len - 8);
            } else {
                a = static_cast<uint64_t>(read_u32_le(key));
                b = static_cast<uint64_t>(read_u32_le(key + len - 4));
            }
        } else if (len > 0) {
            a = (static_cast<uint64_t>(key[0]) << 45) | static_cast<uint64_t>(key[len - 1]);
            b = static_cast<uint64_t>(key[len >> 1]);
        } else {
            a = 0;
            b = 0;
        }
    } else {
        size_t p = 0;
        if (len > 112) {
            uint64_t see1 = seed;
            uint64_t see2 = seed;
            uint64_t see3 = seed;
            uint64_t see4 = seed;
            uint64_t see5 = seed;
            uint64_t see6 = seed;
            while (i > 112) {
                seed = rapid_mix(read_u64_le(key + p) ^ secret[0], read_u64_le(key + p + 8) ^ seed);
                see1 = rapid_mix(read_u64_le(key + p + 16) ^ secret[1], read_u64_le(key + p + 24) ^ see1);
                see2 = rapid_mix(read_u64_le(key + p + 32) ^ secret[2], read_u64_le(key + p + 40) ^ see2);
                see3 = rapid_mix(read_u64_le(key + p + 48) ^ secret[3], read_u64_le(key + p + 56) ^ see3);
                see4 = rapid_mix(read_u64_le(key + p + 64) ^ secret[4], read_u64_le(key + p + 72) ^ see4);
                see5 = rapid_mix(read_u64_le(key + p + 80) ^ secret[5], read_u64_le(key + p + 88) ^ see5);
                see6 = rapid_mix(read_u64_le(key + p + 96) ^ secret[6], read_u64_le(key + p + 104) ^ see6);
                p += 112;
                i -= 112;
            }
            seed ^= see1;
            see2 ^= see3;
            see4 ^= see5;
            seed ^= see6;
            see2 ^= see4;
            seed ^= see2;
        }
        if (i > 16) {
            seed = rapid_mix(read_u64_le(key + p) ^ secret[2], read_u64_le(key + p + 8) ^ seed);
            if (i > 32) {
                seed = rapid_mix(read_u64_le(key + p + 16) ^ secret[2], read_u64_le(key + p + 24) ^ seed);
                if (i > 48) {
                    seed = rapid_mix(read_u64_le(key + p + 32) ^ secret[1], read_u64_le(key + p + 40) ^ seed);
                    if (i > 64) {
                        seed = rapid_mix(read_u64_le(key + p + 48) ^ secret[1], read_u64_le(key + p + 56) ^ seed);
                        if (i > 80) {
                            seed = rapid_mix(read_u64_le(key + p + 64) ^ secret[2], read_u64_le(key + p + 72) ^ seed);
                            if (i > 96) {
                                seed =
                                    rapid_mix(read_u64_le(key + p + 80) ^ secret[1], read_u64_le(key + p + 88) ^ seed);
                            }
                        }
                    }
                }
            }
        }
        a = read_u64_le(key + len - 16) ^ static_cast<uint64_t>(i);
        b = read_u64_le(key + len - 8);
    }

    a ^= secret[1];
    b ^= seed;
    rapid_mum(&a, &b);
    return rapid_mix(a ^ secret[7], b ^ secret[1] ^ static_cast<uint64_t>(i));
}

uint64_t akvp_rapidhash_v3(uint64_t seed, const uint8_t *key, size_t len)
{
    return akvp_rapidhash_v3_premixed(akvp_rapidhash_premix_seed(seed), key, len);
}

uint16_t akvp_tablet_for_hash(uint64_t hash, uint16_t tablet_count)
{
    assert(tablet_count > 0);
    if (tablet_count == 1) return 0;
    if ((tablet_count & static_cast<uint16_t>(tablet_count - 1)) == 0) {
        unsigned int tz = 0;
        uint16_t v = tablet_count;
        while ((v & 1u) == 0) {
            v >>= 1;
            tz++;
        }
        return static_cast<uint16_t>(hash >> (64u - tz));
    }
    uint64_t lo = hash;
    uint64_t hi = static_cast<uint64_t>(tablet_count);
    rapid_mum(&lo, &hi);
    return static_cast<uint16_t>(hi);
}

uint16_t akvp_tablet_for_key_premixed(uint64_t premixed_seed, const char *key, size_t len, uint16_t tablet_count)
{
    uint64_t h = akvp_rapidhash_v3_premixed(premixed_seed, reinterpret_cast<const uint8_t *>(key), len);
    return akvp_tablet_for_hash(h, tablet_count);
}

// ============================================================================
// Castagnoli CRC-32C (0x82F63B78, matching std.hash.crc.CRC-32/ISCSI)
// ============================================================================

uint32_t akvp_crc32c(const uint8_t *data, size_t len)
{
    static uint32_t table[256];
    static bool initialized = false;
    if (!initialized) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) {
                c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
            }
            table[i] = c;
        }
        initialized = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

// ============================================================================
// Status Text Helpers
// ============================================================================

static const char *akvp_error_status_text(uint8_t status)
{
    switch (status) {
    case AKVP_STATUS_INVALID_REQUEST:
        return "-ERR INVALID_REQUEST";
    case AKVP_STATUS_WRONG_TYPE:
        return "-WRONGTYPE Operation against a key holding the wrong kind of value";
    case AKVP_STATUS_OVERFLOW:
        return "-ERR OVERFLOW";
    case AKVP_STATUS_PAYLOAD_TOO_LARGE:
        return "-ERR PAYLOAD_TOO_LARGE";
    case AKVP_STATUS_CLUSTER_DOWN:
        return "-CLUSTERDOWN Cluster is down";
    case AKVP_STATUS_NOT_ENOUGH_REPLICAS:
        return "-TRYAGAIN NOT_ENOUGH_REPLICAS";
    case AKVP_STATUS_NOT_ENOUGH_REPLICAS_AFTER_APPEND:
        return "-ERR NOT_ENOUGH_REPLICAS_AFTER_APPEND";
    case AKVP_STATUS_TRY_AGAIN:
        return "-TRYAGAIN Topology or leadership change in progress";
    case AKVP_STATUS_TRY_AGAIN_AFTER_APPEND:
        return "-ERR TRY_AGAIN_AFTER_APPEND";
    case AKVP_STATUS_LEASE_EXPIRED:
        return "-TRYAGAIN LEASE_EXPIRED";
    case AKVP_STATUS_FOLLOWER_NOT_READY:
        return "-TRYAGAIN FOLLOWER_NOT_READY";
    case AKVP_STATUS_OOM:
        return "-OOM command not allowed when used memory > 'maxmemory'";
    case AKVP_STATUS_WAL_FAILED:
        return "-ERR WAL_FAILED";
    case AKVP_STATUS_UNSUPPORTED:
        return "-ERR UNSUPPORTED";
    case AKVP_STATUS_INTERNAL_ERROR:
        return "-ERR INTERNAL_ERROR";
    default:
        return "-ERR AKVP_UNKNOWN_STATUS";
    }
}

static bool akvp_is_valid_op(uint8_t op)
{
    switch (op) {
    case AKVP_OP_HELLO:
    case AKVP_OP_PING:
    case AKVP_OP_TOPOLOGY:
    case AKVP_OP_GET:
    case AKVP_OP_PUT:
    case AKVP_OP_DEL:
    case AKVP_OP_ADD_I64:
    case AKVP_OP_EXPIRE:
    case AKVP_OP_BATCH:
    case AKVP_OP_SCAN:
    case AKVP_OP_STATS:
    case AKVP_OP_ADMIN:
        return true;
    default:
        return false;
    }
}

// ============================================================================
// akvp_protocol Lifecycle & Framing
// ============================================================================

akvp_protocol::akvp_protocol() :
        m_next_req_id(1),
        m_last_sent_req_id(0),
        m_hash_seed(AKVP_DEFAULT_HASH_SEED),
        m_premixed_seed(akvp_rapidhash_premix_seed(AKVP_DEFAULT_HASH_SEED)),
        m_tablet_count(256),
        m_shard_hint(0),
        m_allow_follower_read(false),
        m_has_hello(false),
        m_has_topology(false)
{
}

akvp_protocol::~akvp_protocol() {}

akvp_protocol *akvp_protocol::clone(void)
{
    akvp_protocol *copy = new akvp_protocol();
    copy->m_hash_seed = m_hash_seed;
    copy->m_premixed_seed = m_premixed_seed;
    copy->m_tablet_count = m_tablet_count;
    return copy;
}

void akvp_protocol::reset_state()
{
    abstract_protocol::reset_state();
    m_has_hello = false;
    m_has_topology = false;
    m_topology.clear();
}

bool akvp_protocol::has_cluster_topology(void)
{
    return m_has_topology && !m_topology.nodes.empty() && !m_topology.tablets.empty();
}

void akvp_protocol::set_allow_follower_read(bool allow)
{
    m_allow_follower_read = allow;
}

void akvp_protocol::set_routing_params(uint64_t seed, uint16_t tablet_count, uint16_t shard_hint)
{
    m_hash_seed = seed;
    m_premixed_seed = akvp_rapidhash_premix_seed(seed);
    if (tablet_count > 0) m_tablet_count = tablet_count;
    m_shard_hint = shard_hint;
}

uint32_t akvp_protocol::alloc_req_id()
{
    uint32_t id = m_next_req_id++;
    m_last_sent_req_id = id;
    return id;
}

bool akvp_protocol::rewrite_replay_request_id(char *data, size_t len, uint32_t *out_req_id)
{
    if (data == NULL || len < AKVP_HEADER_LEN) return false;
    uint8_t *bytes = reinterpret_cast<uint8_t *>(data);
    if (bytes[0] != AKVP_MAGIC || bytes[1] != AKVP_VERSION) return false;

    const uint32_t id = alloc_req_id();
    write_u32_le(bytes + 8, id);
    if ((bytes[3] & AKVP_REQ_FLAG_HAS_CRC32C) != 0 && len >= AKVP_HEADER_LEN + AKVP_CRC_LEN) {
        const uint32_t crc = akvp_crc32c(bytes, len - AKVP_CRC_LEN);
        write_u32_le(bytes + len - AKVP_CRC_LEN, crc);
    }
    if (out_req_id != NULL) *out_req_id = id;
    return true;
}

void akvp_protocol::write_req_header(uint8_t out[AKVP_HEADER_LEN], uint8_t opcode, uint8_t flags, uint16_t tablet_id,
                                     uint16_t shard_hint, uint32_t req_id, uint32_t body_len) const
{
    out[0] = AKVP_MAGIC;
    out[1] = AKVP_VERSION;
    out[2] = opcode;
    out[3] = flags;
    write_u16_le(out + 4, tablet_id);
    write_u16_le(out + 6, shard_hint);
    write_u32_le(out + 8, req_id);
    write_u32_le(out + 12, body_len);
}

int akvp_protocol::select_db(int db)
{
    (void) db;
    benchmark_error_log("error: --select-db is not supported by AKVP v1.\n");
    return -1;
}

int akvp_protocol::authenticate(const char *credentials)
{
    (void) credentials;
    benchmark_error_log("error: --authenticate is not supported by AKVP v1.\n");
    return -1;
}

int akvp_protocol::configure_protocol(enum PROTOCOL_TYPE type)
{
    assert(type == PROTOCOL_AKVP);
    (void) type;
    static const char CLIENT_NAME[] = "memtier_benchmark";
    const uint16_t name_len = static_cast<uint16_t>(sizeof(CLIENT_NAME) - 1);
    const uint32_t body_len = 6u + name_len;

    uint8_t buf[AKVP_HEADER_LEN + 6 + sizeof(CLIENT_NAME) - 1];
    write_req_header(buf, AKVP_OP_HELLO, 0, 0, 0, alloc_req_id(), body_len);
    write_u32_le(buf + AKVP_HEADER_LEN, 0);
    write_u16_le(buf + AKVP_HEADER_LEN + 4, name_len);
    memcpy(buf + AKVP_HEADER_LEN + 6, CLIENT_NAME, name_len);

    if (evbuffer_add(m_write_buf, buf, sizeof(buf)) != 0) return -1;
    return static_cast<int>(sizeof(buf));
}

int akvp_protocol::write_command_cluster_slots()
{
    uint8_t buf[AKVP_HEADER_LEN + 8];
    write_req_header(buf, AKVP_OP_TOPOLOGY, 0, 0, m_shard_hint, alloc_req_id(), 8);
    // known_epoch = 0 always requests a full topology snapshot.
    write_u64_le(buf + AKVP_HEADER_LEN, 0);
    if (evbuffer_add(m_write_buf, buf, sizeof(buf)) != 0) return -1;
    return static_cast<int>(sizeof(buf));
}

int akvp_protocol::write_command_readonly()
{
    // AKVP v1 uses per-request ReqFlags.allow_follower_read instead of a sticky READONLY command.
    return 0;
}

int akvp_protocol::write_command_set(const char *key, int key_len, const char *value, int value_len, int expiry,
                                     unsigned int offset)
{
    assert(key != NULL);
    assert(key_len >= 0 && key_len <= AKVP_MAX_KEY_LEN);
    assert(value != NULL);
    assert(value_len >= 0);

    if (offset != 0) {
        benchmark_error_log("error: --data-offset is not supported by AKVP v1.\n");
        return -1;
    }

    const uint16_t tid = akvp_tablet_for_key_premixed(m_premixed_seed, key, static_cast<size_t>(key_len),
                                                      m_tablet_count > 0 ? m_tablet_count : 1);
    const uint32_t body_len = 15u + static_cast<uint32_t>(key_len) + static_cast<uint32_t>(value_len);
    const int64_t ttl_ms = (expiry > 0) ? static_cast<int64_t>(expiry) * 1000LL : 0LL;

    uint8_t hdr[AKVP_HEADER_LEN + 15];
    write_req_header(hdr, AKVP_OP_PUT, 0, tid, m_shard_hint, alloc_req_id(), body_len);
    hdr[AKVP_HEADER_LEN + 0] = 0; // PutFlags = none
    write_u64_le(hdr + AKVP_HEADER_LEN + 1, static_cast<uint64_t>(ttl_ms));
    write_u16_le(hdr + AKVP_HEADER_LEN + 9, static_cast<uint16_t>(key_len));
    write_u32_le(hdr + AKVP_HEADER_LEN + 11, static_cast<uint32_t>(value_len));

    if (evbuffer_add(m_write_buf, hdr, sizeof(hdr)) != 0) return -1;
    if (key_len > 0 && evbuffer_add(m_write_buf, key, static_cast<size_t>(key_len)) != 0) return -1;
    if (value_len > 0 && evbuffer_add(m_write_buf, value, static_cast<size_t>(value_len)) != 0) return -1;

    return static_cast<int>(AKVP_HEADER_LEN + body_len);
}

int akvp_protocol::write_command_get(const char *key, int key_len, unsigned int offset)
{
    assert(key != NULL);
    assert(key_len >= 0 && key_len <= AKVP_MAX_KEY_LEN);

    if (offset != 0) {
        benchmark_error_log("error: --data-offset is not supported by AKVP v1.\n");
        return -1;
    }

    const uint16_t tid = akvp_tablet_for_key_premixed(m_premixed_seed, key, static_cast<size_t>(key_len),
                                                      m_tablet_count > 0 ? m_tablet_count : 1);
    const uint8_t req_flags = m_allow_follower_read ? AKVP_REQ_FLAG_ALLOW_FOLLOWER_READ : 0;
    const uint32_t body_len = 3u + static_cast<uint32_t>(key_len);

    uint8_t hdr[AKVP_HEADER_LEN + 3];
    write_req_header(hdr, AKVP_OP_GET, req_flags, tid, m_shard_hint, alloc_req_id(), body_len);
    hdr[AKVP_HEADER_LEN + 0] = 0; // GetFlags = none
    write_u16_le(hdr + AKVP_HEADER_LEN + 1, static_cast<uint16_t>(key_len));

    if (evbuffer_add(m_write_buf, hdr, sizeof(hdr)) != 0) return -1;
    if (key_len > 0 && evbuffer_add(m_write_buf, key, static_cast<size_t>(key_len)) != 0) return -1;

    return static_cast<int>(AKVP_HEADER_LEN + body_len);
}

int akvp_protocol::write_command_multi_get(const keylist *kl)
{
    assert(kl != NULL);
    const unsigned int count = kl->get_keys_count();
    assert(count > 0);
    if (count > 0xFFFFu) {
        benchmark_error_log("error: AKVP BATCH supports at most 65535 keys.\n");
        return -1;
    }

    const uint16_t tcount = m_tablet_count > 0 ? m_tablet_count : 1;
    uint32_t body_len = 4; // BatchReqHeader
    uint16_t first_tid = 0;
    for (unsigned int i = 0; i < count; i++) {
        unsigned int klen = 0;
        const char *k = kl->get_key(i, &klen);
        assert(k != NULL);
        if (klen > AKVP_MAX_KEY_LEN) return -1;
        if (i == 0) {
            first_tid = akvp_tablet_for_key_premixed(m_premixed_seed, k, klen, tcount);
        }
        body_len += 8u + 3u + klen; // BatchItem hdr (8) + GetReq hdr (3) + key
    }

    const uint8_t req_flags = m_allow_follower_read ? AKVP_REQ_FLAG_ALLOW_FOLLOWER_READ : 0;
    uint8_t top[AKVP_HEADER_LEN + 4];
    write_req_header(top, AKVP_OP_BATCH, req_flags, first_tid, m_shard_hint, alloc_req_id(), body_len);
    write_u16_le(top + AKVP_HEADER_LEN, static_cast<uint16_t>(count));
    top[AKVP_HEADER_LEN + 2] = 0; // BatchFlags = none
    top[AKVP_HEADER_LEN + 3] = 0; // reserved

    if (evbuffer_add(m_write_buf, top, sizeof(top)) != 0) return -1;

    for (unsigned int i = 0; i < count; i++) {
        unsigned int klen = 0;
        const char *k = kl->get_key(i, &klen);
        const uint16_t tid = akvp_tablet_for_key_premixed(m_premixed_seed, k, klen, tcount);
        uint8_t item_hdr[8 + 3];
        item_hdr[0] = AKVP_OP_GET;
        item_hdr[1] = req_flags;
        write_u16_le(item_hdr + 2, tid);
        write_u32_le(item_hdr + 4, 3u + klen);
        item_hdr[8] = 0; // GetFlags = none
        write_u16_le(item_hdr + 9, static_cast<uint16_t>(klen));

        if (evbuffer_add(m_write_buf, item_hdr, sizeof(item_hdr)) != 0) return -1;
        if (klen > 0 && evbuffer_add(m_write_buf, k, klen) != 0) return -1;
    }

    return static_cast<int>(AKVP_HEADER_LEN + body_len);
}

int akvp_protocol::write_command_wait(unsigned int num_slaves, unsigned int timeout)
{
    (void) num_slaves;
    (void) timeout;
    benchmark_error_log("error: --wait-ratio is not supported by AKVP v1.\n");
    return -1;
}

bool akvp_protocol::format_arbitrary_command(arbitrary_command &cmd)
{
    (void) cmd;
    benchmark_error_log("error: --command is not supported by AKVP v1.\n");
    return false;
}

int akvp_protocol::write_arbitrary_command(const command_arg *arg)
{
    (void) arg;
    return -1;
}

int akvp_protocol::write_arbitrary_command(const char *val, int val_len)
{
    (void) val;
    (void) val_len;
    return -1;
}

// ============================================================================
// Response Decoding
// ============================================================================

bool akvp_protocol::decode_hello_resp(const uint8_t *body, size_t len)
{
    if (len != AKVP_HELLO_RESP_LEN) return false;
    if (body[2] != 0 || body[3] != 0 || body[11] > 1) return false;

    akvp_hello_resp hr;
    hr.protocol_ver = read_u16_le(body + 0);
    hr.shard_id = read_u16_le(body + 4);
    hr.shard_count = read_u16_le(body + 6);
    hr.tablet_count = read_u16_le(body + 8);
    hr.tablet_bits = body[10];
    hr.cluster_enabled = body[11] != 0;
    hr.node_id = read_u64_le(body + 12);
    hr.topology_epoch = read_u64_le(body + 20);
    hr.seed = read_u64_le(body + 28);
    hr.max_frame_bytes = read_u32_le(body + 36);
    hr.capabilities = read_u32_le(body + 40);

    if (hr.protocol_ver != AKVP_VERSION || hr.tablet_count == 0) return false;

    m_hello_resp = hr;
    m_has_hello = true;
    set_routing_params(hr.seed, hr.tablet_count, hr.shard_id);
    return true;
}

bool akvp_protocol::decode_topology_resp(const uint8_t *body, size_t len)
{
    if (len < AKVP_TOPOLOGY_HDR_LEN) return false;
    if (body[29] > 1) return false;
    if ((body[30] & ~0x01u) != 0 || body[31] != 0) return false;

    akvp_topology topo;
    topo.topology_epoch = read_u64_le(body + 0);
    topo.seed = read_u64_le(body + 8);
    topo.local_node_id = read_u64_le(body + 16);
    topo.tablet_count = read_u16_le(body + 24);
    topo.node_count = read_u16_le(body + 26);
    topo.replication_factor = body[28];
    topo.cluster_enabled = body[29] != 0;
    topo.per_shard_ports = (body[30] & 0x01u) != 0;

    size_t pos = AKVP_TOPOLOGY_HDR_LEN;
    topo.nodes.reserve(topo.node_count);
    for (uint16_t i = 0; i < topo.node_count; i++) {
        if (len - pos < 18) return false;
        akvp_topology_node n;
        n.node_id = read_u64_le(body + pos);
        pos += 8;
        memcpy(n.client_ip, body + pos, 4);
        pos += 4;
        n.client_port = read_u16_le(body + pos);
        pos += 2;
        n.shard_count = read_u16_le(body + pos);
        pos += 2;
        n.status = body[pos++];
        const uint8_t pc = body[pos++];
        if (len - pos < static_cast<size_t>(pc) * 2) return false;
        n.explicit_ports.reserve(pc);
        for (uint8_t p = 0; p < pc; p++) {
            n.explicit_ports.push_back(read_u16_le(body + pos));
            pos += 2;
        }
        topo.nodes.push_back(n);
    }

    topo.tablets.reserve(topo.tablet_count);
    for (uint16_t i = 0; i < topo.tablet_count; i++) {
        if (len - pos < 20) return false;
        akvp_topology_tablet t;
        t.tablet_id = read_u16_le(body + pos);
        pos += 2;
        t.leader_node_idx = read_u16_le(body + pos);
        pos += 2;
        t.leader_shard_id = read_u16_le(body + pos);
        pos += 2;
        t.state = body[pos++];
        const uint8_t rc = body[pos++];
        t.leader_epoch = read_u64_le(body + pos);
        pos += 8;
        t.isr_mask = read_u32_le(body + pos);
        pos += 4;
        if (len - pos < static_cast<size_t>(rc) * 4) return false;
        t.replicas.reserve(rc);
        for (uint8_t r = 0; r < rc; r++) {
            akvp_topology_replica rep;
            rep.node_idx = read_u16_le(body + pos);
            pos += 2;
            rep.shard_id = read_u16_le(body + pos);
            pos += 2;
            t.replicas.push_back(rep);
        }
        topo.tablets.push_back(t);
    }

    if (pos != len) return false;

    m_topology = topo;
    m_has_topology = true;
    if (topo.tablet_count > 0) {
        set_routing_params(topo.seed, topo.tablet_count, m_shard_hint);
    }
    return true;
}

void akvp_protocol::set_redirect_status(const uint8_t *body, size_t len, uint16_t fallback_tablet)
{
    m_last_response.set_error();
    if (len != AKVP_REDIRECT_LEN) {
        m_last_response.set_status(strdup("-ERR MALFORMED_REDIRECT"));
        return;
    }
    const uint8_t *ip = body + 24;
    const uint16_t port = read_u16_le(body + 28);
    char buf[96];
    if (ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0) {
        // Empty host instructs cluster_client::redirect_target_conn() to use
        // the replying connection's address (matches 0.0.0.0 standalone bind).
        snprintf(buf, sizeof(buf), "-MOVED %u :%u", static_cast<unsigned int>(fallback_tablet),
                 static_cast<unsigned int>(port));
    } else {
        snprintf(buf, sizeof(buf), "-MOVED %u %u.%u.%u.%u:%u", static_cast<unsigned int>(fallback_tablet),
                 static_cast<unsigned int>(ip[0]), static_cast<unsigned int>(ip[1]), static_cast<unsigned int>(ip[2]),
                 static_cast<unsigned int>(ip[3]), static_cast<unsigned int>(port));
    }
    m_last_response.set_status(strdup(buf));
}

bool akvp_protocol::decode_batch_resp(const uint8_t *body, size_t len)
{
    if (len < 4) return false;
    const uint16_t count = read_u16_le(body);
    if (read_u16_le(body + 2) != 0) return false;

    size_t pos = 4;
    bool saw_error = false;
    for (uint16_t i = 0; i < count; i++) {
        if (len - pos < 8) return false;
        const uint8_t item_status = body[pos];
        const uint8_t item_meta = body[pos + 1];
        if (read_u16_le(body + pos + 2) != 0) return false;
        const uint32_t plen = read_u32_le(body + pos + 4);
        pos += 8;
        if ((item_meta & 0x0Fu) > 2u || ((item_meta >> 4) & 0x0Cu) != 0) return false;
        if (len - pos < plen) return false;
        const uint8_t *payload = body + pos;
        pos += plen;

        if (item_status == AKVP_STATUS_OK) {
            m_last_response.incr_hits();
        } else if (item_status == AKVP_STATUS_NOT_FOUND || item_status == AKVP_STATUS_CONDITION_FAILED ||
                   item_status == AKVP_STATUS_NOT_MODIFIED) {
            // Valid non-error miss/no-op.
        } else if (!saw_error) {
            saw_error = true;
            if (item_status == AKVP_STATUS_REDIRECT) {
                set_redirect_status(payload, plen, 0);
            } else {
                m_last_response.set_error();
                m_last_response.set_status(strdup(akvp_error_status_text(item_status)));
            }
        }
    }
    return pos == len;
}

int akvp_protocol::parse_response()
{
    const size_t avail = evbuffer_get_length(m_read_buf);
    if (avail < AKVP_HEADER_LEN) return 0;

    uint8_t hdr[AKVP_HEADER_LEN];
    ev_ssize_t copied = evbuffer_copyout(m_read_buf, hdr, AKVP_HEADER_LEN);
    if (copied != static_cast<ev_ssize_t>(AKVP_HEADER_LEN)) return -1;

    if (hdr[0] != AKVP_MAGIC || hdr[1] != AKVP_VERSION) {
        benchmark_error_log("error: invalid AKVP response header magic=0x%02x ver=0x%02x\n", hdr[0], hdr[1]);
        return -1;
    }

    const uint8_t status = hdr[2];
    const uint8_t meta = hdr[3];
    const uint8_t opcode = hdr[4];
    if (hdr[5] != 0 || hdr[6] != 0 || hdr[7] != 0) {
        benchmark_error_log("error: non-zero reserved bytes in AKVP response header\n");
        return -1;
    }
    if (!akvp_is_valid_op(opcode)) {
        benchmark_error_log("error: unknown opcode 0x%02x in AKVP response\n", opcode);
        return -1;
    }

    const uint8_t value_kind = meta & 0x0Fu;
    const uint8_t resp_flags = (meta >> 4) & 0x0Fu;
    if (value_kind > 2u || (resp_flags & 0x0Cu) != 0) {
        benchmark_error_log("error: invalid meta byte 0x%02x in AKVP response\n", meta);
        return -1;
    }

    const uint32_t req_id = read_u32_le(hdr + 8);
    const uint32_t body_len = read_u32_le(hdr + 12);
    if (body_len > AKVP_DEFAULT_MAX_FRAME_BYTES) {
        benchmark_error_log("error: AKVP response body_len=%u exceeds maximum\n", body_len);
        return -1;
    }

    const bool has_crc = (resp_flags & AKVP_RESP_FLAG_HAS_CRC32C) != 0;
    const size_t trailer = has_crc ? AKVP_CRC_LEN : 0;
    const size_t total = AKVP_HEADER_LEN + static_cast<size_t>(body_len) + trailer;
    if (avail < total) return 0;

    // Fast path: when no CRC, no value retention, and simple GET/PUT/DEL/ADD_I64/EXPIRE reply,
    // drain directly without evbuffer_pullup or heap allocation.
    m_last_response.clear();
    m_last_response.set_request_id(req_id);
    m_last_response.set_total_len(static_cast<unsigned int>(total));
    if (opcode == AKVP_OP_TOPOLOGY) {
        m_has_topology = false;
        m_topology.clear();
    } else if (opcode == AKVP_OP_HELLO) {
        m_has_hello = false;
    }

    const bool need_body_bytes =
        has_crc || status == AKVP_STATUS_REDIRECT ||
        (status == AKVP_STATUS_OK &&
         (opcode == AKVP_OP_HELLO || opcode == AKVP_OP_TOPOLOGY || opcode == AKVP_OP_BATCH ||
          (opcode == AKVP_OP_GET && m_keep_value)));

    const uint8_t *frame = NULL;
    const uint8_t *body = NULL;
    if (need_body_bytes) {
        frame = reinterpret_cast<const uint8_t *>(evbuffer_pullup(m_read_buf, static_cast<ev_ssize_t>(total)));
        if (frame == NULL) return -1;
        body = frame + AKVP_HEADER_LEN;
        if (has_crc) {
            const uint32_t expected_crc = read_u32_le(frame + AKVP_HEADER_LEN + body_len);
            const uint32_t actual_crc = akvp_crc32c(frame, AKVP_HEADER_LEN + body_len);
            if (actual_crc != expected_crc) {
                benchmark_error_log("error: AKVP response CRC-32C mismatch (expected 0x%08x, got 0x%08x)\n",
                                    expected_crc, actual_crc);
                return -1;
            }
        }
    }

    if (status == AKVP_STATUS_OK) {
        switch (opcode) {
        case AKVP_OP_GET:
            m_last_response.incr_hits();
            if (m_keep_value) {
                size_t val_off = 0;
                if ((resp_flags & AKVP_RESP_FLAG_HAS_TTL_PREFIX) != 0) {
                    if (body_len < 8) return -1;
                    val_off = 8;
                }
                const size_t val_len = static_cast<size_t>(body_len) - val_off;
                char *val_copy = static_cast<char *>(malloc(val_len > 0 ? val_len : 1));
                if (val_copy == NULL) return -1;
                if (val_len > 0) memcpy(val_copy, body + val_off, val_len);
                m_last_response.set_value(val_copy, static_cast<unsigned int>(val_len));
            }
            break;
        case AKVP_OP_HELLO:
            if (!decode_hello_resp(body, body_len)) {
                benchmark_error_log("error: malformed AKVP HELLO response (len=%u)\n", body_len);
                return -1;
            }
            break;
        case AKVP_OP_TOPOLOGY:
            if (!decode_topology_resp(body, body_len)) {
                benchmark_error_log("error: malformed AKVP TOPOLOGY response (len=%u)\n", body_len);
                return -1;
            }
            break;
        case AKVP_OP_BATCH:
            if (!decode_batch_resp(body, body_len)) {
                benchmark_error_log("error: malformed AKVP BATCH response (len=%u)\n", body_len);
                return -1;
            }
            break;
        default:
            break;
        }
    } else if (status == AKVP_STATUS_NOT_FOUND || status == AKVP_STATUS_CONDITION_FAILED ||
               status == AKVP_STATUS_NOT_MODIFIED) {
        // Non-error miss or conditional no-op.
    } else if (status == AKVP_STATUS_REDIRECT) {
        set_redirect_status(body, body_len, 0);
    } else {
        m_last_response.set_error();
        m_last_response.set_status(strdup(akvp_error_status_text(status)));
    }

    if (evbuffer_drain(m_read_buf, total) != 0) return -1;
    return 1;
}
