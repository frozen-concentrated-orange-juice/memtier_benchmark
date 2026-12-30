/*
 * AKVP v1 (Atoll-KV Native Binary Protocol) implementation for memtier_benchmark.
 *
 * Wire specification: atoll-kv/docs/primers/native-binary-protocol.md
 * Reference codec:    atoll-kv/src/proto.zig
 *
 * This file is part of memtier_benchmark (GPLv2).
 */

#ifndef _AKVP_PROTOCOL_H
#define _AKVP_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "protocol.h"

// ============================================================================
// AKVP v1 Wire Constants & Enums (matching atoll-kv/src/proto.zig)
// ============================================================================

static const uint8_t AKVP_MAGIC = 0xA7;
static const uint8_t AKVP_VERSION = 0x01;
static const size_t AKVP_HEADER_LEN = 16;
static const size_t AKVP_CRC_LEN = 4;
static const uint32_t AKVP_DEFAULT_MAX_FRAME_BYTES = 64u * 1024u * 1024u;
static const uint16_t AKVP_MAX_KEY_LEN = 0xFFFFu;
static const uint16_t AKVP_SHARD_WIDE_TABLET = 0xFFFFu;
static const uint16_t AKVP_INVALID_NODE_IDX = 0xFFFFu;
static const uint64_t AKVP_DEFAULT_HASH_SEED = 0xA7011B00CAFEBABEULL;

static const size_t AKVP_HELLO_RESP_LEN = 44;
static const size_t AKVP_REDIRECT_LEN = 32;
static const size_t AKVP_TOPOLOGY_HDR_LEN = 32;

enum akvp_op
{
    AKVP_OP_HELLO = 0x01,
    AKVP_OP_PING = 0x02,
    AKVP_OP_TOPOLOGY = 0x03,
    AKVP_OP_GET = 0x10,
    AKVP_OP_PUT = 0x11,
    AKVP_OP_DEL = 0x12,
    AKVP_OP_ADD_I64 = 0x13,
    AKVP_OP_EXPIRE = 0x14,
    AKVP_OP_BATCH = 0x20,
    AKVP_OP_SCAN = 0x21,
    AKVP_OP_STATS = 0x30,
    AKVP_OP_ADMIN = 0x31,
};

enum akvp_status
{
    AKVP_STATUS_OK = 0x00,
    AKVP_STATUS_NOT_FOUND = 0x01,
    AKVP_STATUS_CONDITION_FAILED = 0x02,
    AKVP_STATUS_NOT_MODIFIED = 0x03,

    AKVP_STATUS_INVALID_REQUEST = 0x10,
    AKVP_STATUS_WRONG_TYPE = 0x11,
    AKVP_STATUS_OVERFLOW = 0x12,
    AKVP_STATUS_PAYLOAD_TOO_LARGE = 0x13,

    AKVP_STATUS_REDIRECT = 0x20,
    AKVP_STATUS_CLUSTER_DOWN = 0x21,
    AKVP_STATUS_NOT_ENOUGH_REPLICAS = 0x22,
    AKVP_STATUS_NOT_ENOUGH_REPLICAS_AFTER_APPEND = 0x23,
    AKVP_STATUS_TRY_AGAIN = 0x24,
    AKVP_STATUS_TRY_AGAIN_AFTER_APPEND = 0x25,
    AKVP_STATUS_LEASE_EXPIRED = 0x26,
    AKVP_STATUS_FOLLOWER_NOT_READY = 0x27,

    AKVP_STATUS_OOM = 0x30,
    AKVP_STATUS_WAL_FAILED = 0x31,
    AKVP_STATUS_UNSUPPORTED = 0x32,
    AKVP_STATUS_INTERNAL_ERROR = 0x33,
};

enum akvp_req_flag_bits
{
    AKVP_REQ_FLAG_ALLOW_FOLLOWER_READ = 1u << 0,
    AKVP_REQ_FLAG_REQUIRE_LEASE = 1u << 1,
    AKVP_REQ_FLAG_HAS_CRC32C = 1u << 2,
    AKVP_REQ_FLAG_NO_REPLY = 1u << 3,
    AKVP_REQ_FLAG_HAS_ROUTING_KEY = 1u << 4,
};

enum akvp_resp_flag_bits
{
    AKVP_RESP_FLAG_HAS_CRC32C = 1u << 0,
    AKVP_RESP_FLAG_HAS_TTL_PREFIX = 1u << 1,
};

// ============================================================================
// Pure C++11 Rapidhash v3 & Tablet Routing (bit-identical to proto.zig)
// ============================================================================

uint64_t akvp_rapidhash_premix_seed(uint64_t seed);
uint64_t akvp_rapidhash_v3_premixed(uint64_t premixed_seed, const uint8_t *key, size_t len);
uint64_t akvp_rapidhash_v3(uint64_t seed, const uint8_t *key, size_t len);
uint16_t akvp_tablet_for_hash(uint64_t hash, uint16_t tablet_count);
uint16_t akvp_tablet_for_key_premixed(uint64_t premixed_seed, const char *key, size_t len, uint16_t tablet_count);
uint32_t akvp_crc32c(const uint8_t *data, size_t len);

// ============================================================================
// Decoded Metadata Payloads
// ============================================================================

struct akvp_hello_resp
{
    uint16_t protocol_ver;
    uint16_t shard_id;
    uint16_t shard_count;
    uint16_t tablet_count;
    uint8_t tablet_bits;
    bool cluster_enabled;
    uint64_t node_id;
    uint64_t topology_epoch;
    uint64_t seed;
    uint32_t max_frame_bytes;
    uint32_t capabilities;

    akvp_hello_resp() :
            protocol_ver(AKVP_VERSION),
            shard_id(0),
            shard_count(1),
            tablet_count(256),
            tablet_bits(8),
            cluster_enabled(false),
            node_id(0),
            topology_epoch(0),
            seed(AKVP_DEFAULT_HASH_SEED),
            max_frame_bytes(AKVP_DEFAULT_MAX_FRAME_BYTES),
            capabilities(0)
    {
    }
};

struct akvp_topology_node
{
    uint64_t node_id;
    uint8_t client_ip[4];
    uint16_t client_port;
    uint16_t shard_count;
    uint8_t status;
    std::vector<uint16_t> explicit_ports;

    akvp_topology_node() : node_id(0), client_port(0), shard_count(1), status(0)
    {
        client_ip[0] = 127;
        client_ip[1] = 0;
        client_ip[2] = 0;
        client_ip[3] = 1;
    }

    uint16_t port_for_shard(uint16_t sid, bool per_shard_ports = false) const
    {
        if (!per_shard_ports) return client_port;
        if (sid < explicit_ports.size()) return explicit_ports[sid];
        if (client_port == 0) return 0;
        uint32_t p = static_cast<uint32_t>(client_port) + static_cast<uint32_t>(sid);
        return (p <= 0xFFFFu) ? static_cast<uint16_t>(p) : 0;
    }

    bool is_wildcard_ip() const
    {
        return client_ip[0] == 0 && client_ip[1] == 0 && client_ip[2] == 0 && client_ip[3] == 0;
    }
};

struct akvp_topology_replica
{
    uint16_t node_idx;
    uint16_t shard_id;
};

struct akvp_topology_tablet
{
    uint16_t tablet_id;
    uint16_t leader_node_idx;
    uint16_t leader_shard_id;
    uint8_t state;
    uint64_t leader_epoch;
    uint32_t isr_mask;
    std::vector<akvp_topology_replica> replicas;

    akvp_topology_tablet() :
            tablet_id(0),
            leader_node_idx(AKVP_INVALID_NODE_IDX),
            leader_shard_id(0),
            state(0),
            leader_epoch(0),
            isr_mask(0)
    {
    }
};

struct akvp_topology
{
    uint64_t topology_epoch;
    uint64_t seed;
    uint64_t local_node_id;
    uint16_t tablet_count;
    uint16_t node_count;
    uint8_t replication_factor;
    bool cluster_enabled;
    bool per_shard_ports;
    std::vector<akvp_topology_node> nodes;
    std::vector<akvp_topology_tablet> tablets;

    akvp_topology() :
            topology_epoch(0),
            seed(AKVP_DEFAULT_HASH_SEED),
            local_node_id(0),
            tablet_count(0),
            node_count(0),
            replication_factor(1),
            cluster_enabled(false),
            per_shard_ports(false)
    {
    }

    void clear()
    {
        topology_epoch = 0;
        seed = AKVP_DEFAULT_HASH_SEED;
        local_node_id = 0;
        tablet_count = 0;
        node_count = 0;
        replication_factor = 1;
        cluster_enabled = false;
        per_shard_ports = false;
        nodes.clear();
        tablets.clear();
    }
};

// ============================================================================
// AKVP v1 Protocol Implementation
// ============================================================================

class akvp_protocol : public abstract_protocol
{
protected:
    uint32_t m_next_req_id;
    uint32_t m_last_sent_req_id;
    uint64_t m_hash_seed;
    uint64_t m_premixed_seed;
    uint16_t m_tablet_count;
    uint16_t m_shard_hint;
    bool m_allow_follower_read;
    bool m_has_hello;
    akvp_hello_resp m_hello_resp;
    bool m_has_topology;
    akvp_topology m_topology;

    uint32_t alloc_req_id();
    void write_req_header(uint8_t out[AKVP_HEADER_LEN], uint8_t opcode, uint8_t flags, uint16_t tablet_id,
                          uint16_t shard_hint, uint32_t req_id, uint32_t body_len) const;
    bool decode_hello_resp(const uint8_t *body, size_t len);
    bool decode_topology_resp(const uint8_t *body, size_t len);
    bool decode_batch_resp(const uint8_t *body, size_t len);
    void set_redirect_status(const uint8_t *body, size_t len, uint16_t fallback_tablet);

public:
    akvp_protocol();
    virtual ~akvp_protocol();
    virtual akvp_protocol *clone(void);

    virtual void reset_state();
    virtual bool has_cluster_topology(void);
    virtual void set_allow_follower_read(bool allow);
    virtual bool supports_request_id(void) const { return true; }
    virtual uint32_t get_last_sent_request_id(void) const { return m_last_sent_req_id; }
    virtual bool rewrite_replay_request_id(char *data, size_t len, uint32_t *out_req_id);

    virtual int select_db(int db);
    virtual int authenticate(const char *credentials);
    virtual int configure_protocol(enum PROTOCOL_TYPE type);
    virtual int write_command_cluster_slots();
    virtual int write_command_readonly();
    virtual int write_command_set(const char *key, int key_len, const char *value, int value_len, int expiry,
                                  unsigned int offset);
    virtual int write_command_get(const char *key, int key_len, unsigned int offset);
    virtual int write_command_multi_get(const keylist *keylist);
    virtual int write_command_wait(unsigned int num_slaves, unsigned int timeout);
    virtual int parse_response();

    virtual bool format_arbitrary_command(arbitrary_command &cmd);
    virtual int write_arbitrary_command(const command_arg *arg);
    virtual int write_arbitrary_command(const char *val, int val_len);

    bool has_hello() const { return m_has_hello; }
    const akvp_hello_resp &get_hello_resp() const { return m_hello_resp; }
    const akvp_topology &get_topology() const { return m_topology; }
    uint16_t get_tablet_count() const { return m_tablet_count; }
    uint64_t get_hash_seed() const { return m_hash_seed; }
    void set_routing_params(uint64_t seed, uint16_t tablet_count, uint16_t shard_hint);
};

#endif /* _AKVP_PROTOCOL_H */
