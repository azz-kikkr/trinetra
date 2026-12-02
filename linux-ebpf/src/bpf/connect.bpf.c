// SPDX-License-Identifier: MIT OR GPL-2.0
// Which process opened each outgoing TCP connection (technique of BCC/libbpf-tools tcplife):
// remember the process when a socket enters SYN_SENT (connect() runs in that process), report
// the full address/port tuple when it becomes ESTABLISHED (the source port is assigned only
// after SYN_SENT), and report again when it closes, with the port remembered at ESTABLISHED
// (the kernel releases it before CLOSE). Nothing else is read: no payloads.
// Kernel structures are relocated with CO-RE against the running kernel's BTF.

typedef signed char __s8;
typedef unsigned char __u8;
typedef short __s16;
typedef unsigned short __u16;
typedef int __s32;
typedef unsigned int __u32;
typedef long long __s64;
typedef unsigned long long __u64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u32 __wsum;

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_ANY 0
#define AF_INET 2
#define AF_INET6 10
#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_CLOSE 7

struct in6_addr {
	__u8 bytes[16];
};

/* only the fields used; CO-RE finds them by name in the kernel's struct sock_common */
struct sock_common {
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct owner {
	__u32 pid;
	/* source port seen at ESTABLISHED; the kernel has released it by the time of CLOSE */
	__u16 sport;
	char comm[16];
};

/* 60 bytes, little-endian fields except dport_be */
struct event {
	__u32 pid;
	__u16 family;
	__u16 sport;
	__u16 dport_be;
	__u8 closed;
	__u8 pad;
	__u8 saddr[16];
	__u8 daddr[16];
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct owner);
} owners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* events the ring buffer had no room for (read by the helper) */
__u64 lost = 0;

static __always_inline void report(struct sock *sk, struct owner *o, __u8 closed)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__sync_fetch_and_add(&lost, 1);
		return;
	}
	__builtin_memset(e, 0, sizeof(*e));
	e->pid = o->pid;
	__builtin_memcpy(e->comm, o->comm, sizeof(e->comm));
	e->family = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (closed)
		e->sport = o->sport;
	else
		o->sport = e->sport;
	e->dport_be = BPF_CORE_READ(sk, __sk_common.skc_dport);
	e->closed = closed;
	if (e->family == AF_INET) {
		__be32 s = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__be32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memcpy(e->saddr, &s, 4);
		__builtin_memcpy(e->daddr, &d, 4);
	} else {
		bpf_core_read(e->saddr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
		bpf_core_read(e->daddr, 16, &sk->__sk_common.skc_v6_daddr);
	}
	bpf_ringbuf_submit(e, 0);
}

SEC("tp_btf/inet_sock_set_state")
int handle_set_state(unsigned long long *ctx)
{
	struct sock *sk = (struct sock *)ctx[0];
	int oldstate = (int)ctx[1];
	int newstate = (int)ctx[2];
	__u64 key = (__u64)sk;

	if (newstate == TCP_SYN_SENT) {
		struct owner o = {};
		o.pid = bpf_get_current_pid_tgid() >> 32;
		bpf_get_current_comm(&o.comm, sizeof(o.comm));
		bpf_map_update_elem(&owners, &key, &o, BPF_ANY);
		return 0;
	}
	struct owner *o = bpf_map_lookup_elem(&owners, &key);
	if (!o)
		return 0;
	if (oldstate == TCP_SYN_SENT && newstate == TCP_ESTABLISHED) {
		report(sk, o, 0);
	} else if (newstate == TCP_CLOSE) {
		/* connections that never got established have no port left to report */
		if (o->sport)
			report(sk, o, 1);
		bpf_map_delete_elem(&owners, &key);
	}
	return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
