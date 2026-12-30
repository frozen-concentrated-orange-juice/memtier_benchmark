/*
 * Unit test for AKVP v1 out-of-order pipelined reply correlation by request_id
 * in shard_connection::process_response().
 *
 * This file is part of memtier_benchmark (GPLv2).
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "platform_compat.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <string>
#include <vector>
#include <event2/buffer.h>
#include <event2/event.h>
#include "akvp_protocol.h"
#include "client.h"

void benchmark_log_file_line(int, const char *, unsigned int, const char *, ...) {}
void benchmark_log(int, const char *, ...) {}
void report_connection_stage_failure(const char *) {}
void report_connection_stage_success() {}
bool connection_stage_steady_state_reached()
{
    return false;
}
int failure_exit_code()
{
    return 1;
}
bool is_redis_protocol(PROTOCOL_TYPE type)
{
    return type == PROTOCOL_REDIS_DEFAULT || type == PROTOCOL_RESP2 || type == PROTOCOL_RESP3;
}

static void require(bool condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        abort();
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

static uint32_t get_u32_le(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static std::vector<uint8_t> build_akvp_resp(uint8_t status, uint8_t meta, uint8_t op, uint32_t req_id,
                                            const std::vector<uint8_t> &body)
{
    std::vector<uint8_t> out;
    out.push_back(AKVP_MAGIC);
    out.push_back(AKVP_VERSION);
    out.push_back(status);
    out.push_back(meta);
    out.push_back(op);
    out.push_back(0);
    out.push_back(0);
    out.push_back(0);
    put_u32_le(out, req_id);
    put_u32_le(out, static_cast<uint32_t>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

struct recorded_reply
{
    request_type req_type;
    uint32_t req_id;
    uint32_t resp_id;
    unsigned int hits;
    bool error;
};

class ooo_client : public client
{
public:
    std::vector<recorded_reply> replies;

    ooo_client(event_base *base, benchmark_config *cfg, abstract_protocol *protocol, object_generator *generator) :
            client(base, cfg, protocol, generator)
    {
    }

    virtual void handle_response(unsigned int conn_id, struct timeval timestamp, request *req,
                                 protocol_response *response)
    {
        recorded_reply rec;
        rec.req_type = req->m_type;
        rec.req_id = req->m_request_id;
        rec.resp_id = response->get_request_id();
        rec.hits = response->get_hits();
        rec.error = response->is_error();
        replies.push_back(rec);
        client::handle_response(conn_id, timestamp, req, response);
    }
};

class loopback_akvp_server
{
public:
    event_base *base;
    evutil_socket_t listener;
    evutil_socket_t accepted = -1;
    sockaddr_in address = {};
    connect_info endpoint = {};
    std::vector<uint8_t> rx_buf;

    explicit loopback_akvp_server(event_base *eb) : base(eb)
    {
        listener = socket(AF_INET, SOCK_STREAM, 0);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof(address);
        require(listener >= 0 && bind(listener, (sockaddr *) &address, len) == 0 &&
                    getsockname(listener, (sockaddr *) &address, &len) == 0 && listen(listener, 4) == 0,
                "loopback listener bind/listen");
        evutil_make_socket_nonblocking(listener);
        endpoint.ci_family = AF_INET;
        endpoint.ci_socktype = SOCK_STREAM;
        endpoint.ci_protocol = IPPROTO_TCP;
        endpoint.ci_addr = (sockaddr *) &address;
        endpoint.ci_addrlen = sizeof(address);
    }

    ~loopback_akvp_server()
    {
        if (accepted != -1) evutil_closesocket(accepted);
        evutil_closesocket(listener);
    }

    void tick()
    {
        event_base_loop(base, EVLOOP_NONBLOCK);
        usleep(1000);
    }

    void connect(shard_connection &conn)
    {
        std::string port = std::to_string(ntohs(address.sin_port));
        conn.set_address_port("127.0.0.1", port.c_str());
        require(conn.connect(&endpoint) == 0, "connect starts");
        for (int i = 0; i < 1000 && accepted == -1; ++i) {
            tick();
            accepted = accept(listener, NULL, NULL);
        }
        require(accepted != -1, "accepted loopback connection");
        evutil_make_socket_nonblocking(accepted);
    }

    // Read one complete AKVP request frame and return its (opcode, req_id).
    void recv_frame(uint8_t *out_op, uint32_t *out_req_id)
    {
        for (int i = 0; i < 1000; ++i) {
            if (rx_buf.size() >= AKVP_HEADER_LEN) {
                uint32_t body_len = get_u32_le(rx_buf.data() + 12);
                size_t total = AKVP_HEADER_LEN + static_cast<size_t>(body_len);
                if (rx_buf.size() >= total) {
                    require(rx_buf[0] == AKVP_MAGIC && rx_buf[1] == AKVP_VERSION, "valid AKVP request header");
                    *out_op = rx_buf[2];
                    *out_req_id = get_u32_le(rx_buf.data() + 8);
                    rx_buf.erase(rx_buf.begin(), rx_buf.begin() + total);
                    return;
                }
            }
            tick();
            uint8_t tmp[4096];
            int n = recv(accepted, reinterpret_cast<char *>(tmp), sizeof(tmp), 0);
            if (n > 0) rx_buf.insert(rx_buf.end(), tmp, tmp + n);
        }
        require(false, "timed out waiting for AKVP request frame");
    }

    void send_bytes(const std::vector<uint8_t> &frame)
    {
        ssize_t n = send(accepted, reinterpret_cast<const char *>(frame.data()), frame.size(), 0);
        require(n == static_cast<ssize_t>(frame.size()), "send full AKVP reply frame");
    }

    void drain(shard_connection &conn)
    {
        for (int i = 0; i < 1000 && conn.get_pending_resp() != 0; ++i)
            tick();
        require(conn.get_pending_resp() == 0, "all pending responses drained");
    }
};

static std::vector<uint8_t> build_hello_body()
{
    std::vector<uint8_t> hbody;
    put_u16_le(hbody, AKVP_VERSION);
    put_u16_le(hbody, 0);
    put_u16_le(hbody, 0);   // shard_id
    put_u16_le(hbody, 4);   // shard_count
    put_u16_le(hbody, 256); // tablet_count
    hbody.push_back(8);     // tablet_bits
    hbody.push_back(0);     // cluster_enabled
    put_u64_le(hbody, 1);
    put_u64_le(hbody, 1);
    put_u64_le(hbody, AKVP_DEFAULT_HASH_SEED);
    put_u32_le(hbody, AKVP_DEFAULT_MAX_FRAME_BYTES);
    put_u32_le(hbody, 0);
    return hbody;
}

int main()
{
    arbitrary_command_list commands;
    benchmark_config cfg = {};
    cfg.arbitrary_commands = &commands;
    cfg.clients = 1;
    cfg.threads = 1;
    cfg.key_pattern = "S:S";
    cfg.key_prefix = "k-";
    cfg.key_minimum = 1;
    cfg.key_maximum = 100;
    cfg.ratio.a = 1;
    cfg.ratio.b = 1;
    cfg.pipeline = 4;
    cfg.requests = 4;
    cfg.protocol = PROTOCOL_AKVP;
    cfg.cluster_mode = false;
    cfg.test_time = 0;

    event_base *base = event_base_new();
    require(base != NULL, "event_base_new");
    abstract_protocol *prototype = protocol_factory(PROTOCOL_AKVP);
    require(prototype != NULL, "protocol_factory(PROTOCOL_AKVP)");

    {
        object_generator generator;
        generator.set_data_size_fixed(8);
        generator.set_key_prefix(cfg.key_prefix);
        generator.set_key_range(cfg.key_minimum, cfg.key_maximum);
        ooo_client client_mgr(base, &cfg, prototype, &generator);
        shard_connection &conn = *client_mgr.get_connections()[0];
        loopback_akvp_server server(base);
        server.connect(conn);

        // 1. Complete HELLO handshake.
        uint8_t op = 0;
        uint32_t hello_id = 0;
        server.recv_frame(&op, &hello_id);
        require(op == AKVP_OP_HELLO, "first frame is HELLO");
        server.send_bytes(build_akvp_resp(AKVP_STATUS_OK, 0, AKVP_OP_HELLO, hello_id, build_hello_body()));

        // 2. fill_pipeline() automatically pipelines 4 requests (1:1 ratio -> SET, GET, SET, GET).
        uint8_t ops[4];
        uint32_t ids[4];
        for (int i = 0; i < 4; ++i) {
            server.recv_frame(&ops[i], &ids[i]);
        }
        require(ops[0] == AKVP_OP_PUT && ops[1] == AKVP_OP_GET && ops[2] == AKVP_OP_PUT && ops[3] == AKVP_OP_GET,
                "received expected pipelined ops (PUT, GET, PUT, GET)");
        require(conn.get_pending_resp() == 4, "4 pipelined requests in flight");

        // 3. Reply completely OUT OF ORDER: [GET miss (ids[3]), GET hit (ids[1]), PUT (ids[2]), PUT (ids[0])].
        std::vector<uint8_t> empty_body;
        std::vector<uint8_t> hit_body(8, 'x');
        server.send_bytes(build_akvp_resp(AKVP_STATUS_NOT_FOUND, 0, AKVP_OP_GET, ids[3], empty_body));
        server.send_bytes(build_akvp_resp(AKVP_STATUS_OK, 1, AKVP_OP_GET, ids[1], hit_body));
        server.send_bytes(build_akvp_resp(AKVP_STATUS_OK, 0, AKVP_OP_PUT, ids[2], empty_body));
        server.send_bytes(build_akvp_resp(AKVP_STATUS_OK, 0, AKVP_OP_PUT, ids[0], empty_body));
        server.drain(conn);

        // 4. Verify each reply matched its exact originating request by request_id.
        require(client_mgr.replies.size() == 4, "all 4 replies processed");

        require(client_mgr.replies[0].req_type == rt_get && client_mgr.replies[0].req_id == ids[3] &&
                    client_mgr.replies[0].resp_id == ids[3] && client_mgr.replies[0].hits == 0 &&
                    !client_mgr.replies[0].error,
                "reply 0 matched GET miss by request_id");

        require(client_mgr.replies[1].req_type == rt_get && client_mgr.replies[1].req_id == ids[1] &&
                    client_mgr.replies[1].resp_id == ids[1] && client_mgr.replies[1].hits == 1 &&
                    !client_mgr.replies[1].error,
                "reply 1 matched GET hit by request_id");

        require(client_mgr.replies[2].req_type == rt_set && client_mgr.replies[2].req_id == ids[2] &&
                    client_mgr.replies[2].resp_id == ids[2] && client_mgr.replies[2].hits == 0 &&
                    !client_mgr.replies[2].error,
                "reply 2 matched second PUT by request_id");

        require(client_mgr.replies[3].req_type == rt_set && client_mgr.replies[3].req_id == ids[0] &&
                    client_mgr.replies[3].resp_id == ids[0] && client_mgr.replies[3].hits == 0 &&
                    !client_mgr.replies[3].error,
                "reply 3 matched first PUT by request_id");

        conn.disconnect();
    }

    delete prototype;
    event_base_free(base);
    printf("akvp_ooo_pipeline_test: PASS\n");
    return 0;
}
