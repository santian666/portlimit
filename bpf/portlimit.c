// Reference C implementation equivalent to internal/engine/bpf_asm.go.
// Provided for auditing and optional clang compilation on Linux:
//   clang -O2 -g -target bpf -c bpf/portlimit.c -o bpf/portlimit.o
//
// Note: portlimit ships a self-contained pure-Go eBPF assembler in
// internal/engine/bpf_asm.go so zero runtime/build dependency on clang/llvm
// or kernel-headers is required.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <stdint.h>

#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif
#ifndef TC_ACT_SHOT
#define TC_ACT_SHOT 2
#endif
#ifndef TC_ACT_STOLEN
#define TC_ACT_STOLEN 4
#endif

struct global_cfg {
    uint32_t enabled;
    uint32_t flags; // bit 0: egress, bit 1: ingress
    uint64_t reserved;
};

struct port_cfg {
    uint64_t rate_bps;
    uint64_t horizon_ns;
};

struct port_state {
    uint64_t t_last;
    uint64_t passed_bytes;
    uint64_t dropped_pkts;
    uint64_t ecn_marked;
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static uint64_t (*bpf_ktime_get_ns)(void) = (void *)5;
static uint32_t (*bpf_get_prandom_u32)(void) = (void *)7;
static int (*bpf_skb_load_bytes)(const void *skb, uint32_t off, void *to, uint32_t len) = (void *)26;
static int (*bpf_skb_ecn_set_ce)(struct __sk_buff *skb) = (void *)97;

static __always_inline uint16_t bswap16(uint16_t v) {
    return (uint16_t)((v << 8) | (v >> 8));
}

static __always_inline int parse_local_port(struct __sk_buff *skb, int is_egress, uint8_t *out_proto, uint16_t *out_port) {
    uint16_t eth_proto = 0;
    uint32_t l3_off = 14;
    if (bpf_skb_load_bytes(skb, 12, &eth_proto, 2) < 0)
        return -1;
    eth_proto = bswap16(eth_proto);

    if (eth_proto == 0x8100 || eth_proto == 0x88A8) {
        if (bpf_skb_load_bytes(skb, 16, &eth_proto, 2) < 0)
            return -1;
        eth_proto = bswap16(eth_proto);
        l3_off = 18;
        if (eth_proto == 0x8100) {
            if (bpf_skb_load_bytes(skb, 20, &eth_proto, 2) < 0)
                return -1;
            eth_proto = bswap16(eth_proto);
            l3_off = 22;
        }
    }

    uint32_t l4_off = 0;
    uint8_t ip_proto = 0;
    if (eth_proto == 0x0800) {
        uint8_t ip4[20];
        if (bpf_skb_load_bytes(skb, l3_off, ip4, 20) < 0)
            return -1;
        ip_proto = ip4[9];
        if (ip_proto != IPPROTO_TCP && ip_proto != IPPROTO_UDP)
            return -1;
        uint16_t frag_off = ((uint16_t)ip4[6] << 8) | ip4[7];
        if ((frag_off & 0x1FFF) != 0)
            return -1;
        uint32_t ihl = (uint32_t)(ip4[0] & 0x0F) * 4;
        if (ihl < 20)
            return -1;
        l4_off = l3_off + ihl;
    } else if (eth_proto == 0x86DD) {
        uint8_t ip6[8];
        if (bpf_skb_load_bytes(skb, l3_off, ip6, 8) < 0)
            return -1;
        ip_proto = ip6[6];
        if (ip_proto != IPPROTO_TCP && ip_proto != IPPROTO_UDP)
            return -1;
        l4_off = l3_off + 40;
    } else {
        return -1;
    }

    uint16_t ports[2];
    if (bpf_skb_load_bytes(skb, l4_off, ports, 4) < 0)
        return -1;

    *out_proto = ip_proto;
    *out_port = bswap16(is_egress ? ports[0] : ports[1]);
    return 0;
}

static __always_inline int rate_limit_core(
    struct __sk_buff *skb,
    void *global_map,
    void *cfg_map,
    void *state_map,
    int is_egress,
    int enable_edt,
    int enable_ecn
) {
    uint32_t zero = 0;
    struct global_cfg *g = bpf_map_lookup_elem(global_map, &zero);
    if (!g || g->enabled == 0)
        return TC_ACT_OK;
    if ((g->flags & (is_egress ? 1u : 2u)) == 0)
        return TC_ACT_OK;

    uint8_t ip_proto = 0;
    uint16_t port = 0;
    if (parse_local_port(skb, is_egress, &ip_proto, &port) < 0)
        return TC_ACT_OK;

    uint32_t key = port;
    struct port_cfg *cfg = bpf_map_lookup_elem(cfg_map, &key);
    if (!cfg || cfg->horizon_ns == 0)
        return TC_ACT_OK;

    struct port_state *st = bpf_map_lookup_elem(state_map, &key);
    if (!st)
        return TC_ACT_OK;

    uint64_t len = skb->len;
    if (len == 0)
        return TC_ACT_OK;

    // Monitor-only unlimited port or TCP small control/ACK packet (<= 120B):
    // count passed_bytes with zero drop and zero pacing delay.
    if (cfg->rate_bps < 1024 || (ip_proto == IPPROTO_TCP && len <= 120)) {
        __sync_fetch_and_add(&st->passed_bytes, len);
        return TC_ACT_OK;
    }

    uint64_t now = bpf_ktime_get_ns();
    uint64_t delay = (len * 1000000000ULL) / cfg->rate_bps;
    uint64_t t_base = now;
    if (is_egress && enable_edt && skb->tstamp > t_base)
        t_base = skb->tstamp;

    uint64_t t_old = st->t_last;
    if (t_old <= t_base) {
        st->t_last = t_base + delay;
        __sync_fetch_and_add(&st->passed_bytes, len);
        return TC_ACT_OK;
    }

    // Check-Before-Add: inspect backlog BEFORE adding this packet's delay so 64KB GRO/GSO
    // super-packets are never starved by smaller packets.
    uint64_t backlog_ns = t_old - t_base;
    if (is_egress && enable_edt) {
        if (backlog_ns > (cfg->horizon_ns << 1)) {
            __sync_fetch_and_add(&st->dropped_pkts, 1);
            if (ip_proto == IPPROTO_UDP)
                return TC_ACT_STOLEN;
            return TC_ACT_SHOT;
        }
        st->t_last = t_old + delay;
        skb->tstamp = t_old;
        if (enable_ecn && backlog_ns >= (cfg->horizon_ns >> 1)) {
            if (bpf_skb_ecn_set_ce(skb) != 0)
                __sync_fetch_and_add(&st->ecn_marked, 1);
        }
        __sync_fetch_and_add(&st->passed_bytes, len);
        return TC_ACT_OK;
    }

    if (backlog_ns > cfg->horizon_ns) {
        __sync_fetch_and_add(&st->dropped_pkts, 1);
        if (is_egress && ip_proto == IPPROTO_UDP)
            return TC_ACT_STOLEN;
        return TC_ACT_SHOT;
    }

    if (backlog_ns >= (cfg->horizon_ns >> 1)) {
        int ecn_marked = 0;
        if (enable_ecn && bpf_skb_ecn_set_ce(skb) != 0) {
            __sync_fetch_and_add(&st->ecn_marked, 1);
            ecn_marked = 1;
        }
        // Gentle early TCP RED (6.25% at >= 75% horizon) for non-ECN packets to trigger
        // clean Fast Retransmit (SACK) before hitting the hard tail-drop ceiling.
        if (!ecn_marked && ip_proto == IPPROTO_TCP &&
            backlog_ns >= (cfg->horizon_ns - (cfg->horizon_ns >> 2))) {
            if ((bpf_get_prandom_u32() & 15) == 0) {
                __sync_fetch_and_add(&st->dropped_pkts, 1);
                return TC_ACT_SHOT;
            }
        }
    }

    st->t_last = t_old + delay;
    __sync_fetch_and_add(&st->passed_bytes, len);
    return TC_ACT_OK;
}
