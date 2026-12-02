/*
 * DNS 采集 eBPF 程序（BCC 语法）。
 *
 * 挂载方式：BPF(text=本文件).attach_raw_socket("lo")，即
 * BPF_PROG_TYPE_SOCKET_FILTER。程序只做最轻量的报文解析，把
 * “五元组 + DNS ID + QR + RCODE + 时间戳”通过 perf ring 送到用户态；
 * 请求/响应配对、每根成功率、RCODE 比例和 P95 都在 Python 侧完成，
 * 便于在 eBPF 不可用时用 AF_PACKET 回退到完全相同的统计口径。
 *
 * 注意：lo 上每个报文会出现两次（OUTGOING 与 HOST），这里带上
 * skb->pkt_type，由用户态丢弃 OUTGOING 副本。
 */
#include <uapi/linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>

#define DNS_PORT 53
#define PACKET_OUTGOING 4

struct dns_event_t {
    u64 ts_ns;
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
    u16 dns_id;
    u8 qr;
    u8 rcode;
    u8 is_outgoing;
    u8 pad;
};

BPF_PERF_OUTPUT(events);

static inline int read_u8(struct __sk_buff *skb, int off, u8 *out) {
    return bpf_skb_load_bytes(skb, off, out, sizeof(*out));
}

int dns_capture(struct __sk_buff *skb) {
    u32 len = skb->len;
    if (len < 14 + 20 + 8 + 12) {
        return 0;
    }

    u8 proto = 0;
    if (read_u8(skb, 12, &proto) < 0 || proto != 0x08) {
        return 0;
    }
    if (read_u8(skb, 13, &proto) < 0 || proto != 0x00) {
        return 0;
    }

    u8 version_ihl = 0;
    if (read_u8(skb, 14, &version_ihl) < 0) {
        return 0;
    }
    if ((version_ihl >> 4) != 4) {
        return 0;
    }
    u32 ihl = (version_ihl & 0x0f) * 4;
    if (ihl < 20) {
        return 0;
    }

    u8 ip_proto = 0;
    if (read_u8(skb, 14 + 9, &ip_proto) < 0 || ip_proto != IPPROTO_UDP) {
        return 0;
    }

    u32 saddr = 0, daddr = 0;
    if (bpf_skb_load_bytes(skb, 14 + 12, &saddr, 4) < 0) {
        return 0;
    }
    if (bpf_skb_load_bytes(skb, 14 + 16, &daddr, 4) < 0) {
        return 0;
    }

    u32 udp_off = 14 + ihl;
    u16 sport = 0, dport = 0;
    if (bpf_skb_load_bytes(skb, udp_off, &sport, 2) < 0) {
        return 0;
    }
    if (bpf_skb_load_bytes(skb, udp_off + 2, &dport, 2) < 0) {
        return 0;
    }
    sport = ntohs(sport);
    dport = ntohs(dport);
    if (sport != DNS_PORT && dport != DNS_PORT) {
        return 0;
    }

    u32 dns_off = udp_off + 8;
    if (dns_off + 12 > len) {
        return 0;
    }
    u16 dns_id = 0;
    u8 flags1 = 0, flags2 = 0;
    if (bpf_skb_load_bytes(skb, dns_off, &dns_id, 2) < 0) {
        return 0;
    }
    if (read_u8(skb, dns_off + 2, &flags1) < 0) {
        return 0;
    }
    if (read_u8(skb, dns_off + 3, &flags2) < 0) {
        return 0;
    }

    struct dns_event_t ev = {};
    ev.ts_ns = bpf_ktime_get_ns();
    ev.saddr = saddr;
    ev.daddr = daddr;
    ev.sport = sport;
    ev.dport = dport;
    ev.dns_id = ntohs(dns_id);
    ev.qr = flags1 >> 7;
    ev.rcode = flags2 & 0x0f;
    ev.is_outgoing = skb->pkt_type == PACKET_OUTGOING;

    events.perf_submit(skb, &ev, sizeof(ev));
    return 0;
}
