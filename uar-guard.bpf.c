// SPDX-License-Identifier: GPL-2.0
// uar-guard: BPF LSM stopgap for Use-After-Rebirth (CVE-2026-143204,
// CVE-2026-143466) until the distribution ships a fixed kernel.
//
// It refuses, with EPERM, the socket transitions the upstream fixes forbid:
//
//   CVE-2026-143204  a TCP socket reused across listener and connected roles
//     connect() + connect(AF_UNSPEC) + listen()  -> listen() refused
//     listen() + shutdown() + connect()          -> connect() refused
//   CVE-2026-143466
//     setsockopt(SOL_IPV6, IPV6_ADDRFORM)        -> refused
//
// The call never runs, so the dangerous socket state is never created, even
// if the socket is shared with another process.
//
// Root in the initial PID namespace is never refused, only reported: it has
// nothing to gain, and package scripts or root services must not break on a
// false hit. Root inside a container (own PID namespace) is refused.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "uar-guard.h"

#define EPERM		1
#define SOL_IPV6	41
#define IPV6_ADDRFORM	1
#define PROC_PID_INIT_INO 0xEFFFFFFCU	/* 4026531836 */

/* per-socket history; freed with the socket, never inherited by accept() */
#define F_DISCONNECTED	1	/* went through tcp_disconnect() */
#define F_LISTENER	2	/* has been a listener */
#define F_LISTENER_DISC	4	/* disconnected after being a listener */

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} events SEC(".maps");

const volatile int enforce = 0;	/* set by the loader before load */

static __always_inline int host_root(void)
{
	struct task_struct *t;

	if ((__u32)bpf_get_current_uid_gid() != 0)
		return 0;
	t = bpf_get_current_task_btf();
	return BPF_CORE_READ(t, nsproxy, pid_ns_for_children, ns.inum)
		== PROC_PID_INIT_INO;
}

/* report, and decide: 0 = allow, -EPERM = refuse */
static __always_inline int hit(int cve)
{
	struct uar_event *e;
	int refuse = enforce && !host_root();

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->uid = (__u32)bpf_get_current_uid_gid();
		e->cve = cve;
		e->refused = refuse;
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		bpf_ringbuf_submit(e, 0);
	}
	return refuse ? -EPERM : 0;
}

static __always_inline __u32 *history(struct sock *sk, int create)
{
	if (!sk)
		return 0;
	return bpf_sk_storage_get(&hist, sk, 0,
				  create ? BPF_SK_STORAGE_GET_F_CREATE : 0);
}

/* connect(AF_UNSPEC), and shutdown() of a listener, both end up here */
SEC("fentry/tcp_disconnect")
int BPF_PROG(on_disconnect, struct sock *sk, int flags)
{
	__u32 *h = history(sk, 1);

	if (h) {
		if (*h & F_LISTENER)
			*h |= F_LISTENER_DISC;
		*h |= F_DISCONNECTED;
	}
	return 0;
}

SEC("lsm/socket_listen")
int BPF_PROG(on_listen, struct socket *sock, int backlog, int ret)
{
	__u32 *h;

	if (ret)
		return ret;
	h = history(sock->sk, 1);
	if (!h)
		return 0;
	if (*h & F_DISCONNECTED) {
		ret = hit(UAR_CVE_143204);
		if (ret)
			return ret;
	}
	*h |= F_LISTENER;
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(on_connect, struct socket *sock, struct sockaddr *addr,
	     int addrlen, int ret)
{
	__u32 *h;

	if (ret)
		return ret;
	h = history(sock->sk, 0);
	if (h && (*h & F_LISTENER_DISC))
		return hit(UAR_CVE_143204);
	return 0;
}

SEC("lsm/socket_setsockopt")
int BPF_PROG(on_setsockopt, struct socket *sock, int level, int optname,
	     int ret)
{
	if (ret)
		return ret;
	if (level == SOL_IPV6 && optname == IPV6_ADDRFORM)
		return hit(UAR_CVE_143466);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
