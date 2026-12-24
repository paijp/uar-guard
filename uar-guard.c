// SPDX-License-Identifier: GPL-2.0
// uar-guard loader: load the BPF LSM program, then log each hit to stdout
// (the journal, under systemd) and run the notify helper.
//
//   uar-guard 0   watch: report only
//   uar-guard 1   block: refuse the call with EPERM (root on the host is
//                 still only reported)
//
// The probes stay attached only while this process runs.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <bpf/libbpf.h>
#include "uar-guard.h"
#include "uar-guard.skel.h"

#define READY  "/run/uar-guard.ready"
#define NOTIFY "/usr/local/lib/uar-guard/notify"

static volatile sig_atomic_t stop;
static int enforce;

static void on_signal(int sig) { (void)sig; stop = 1; }

/* notify gets numbers only; comm is chosen by the caller */
static void notify(unsigned pid, unsigned uid)
{
	char p[16], u[16];

	if (access(NOTIFY, X_OK))
		return;
	snprintf(p, sizeof(p), "%u", pid);
	snprintf(u, sizeof(u), "%u", uid);
	if (fork() == 0) {
		int fd = open("/dev/null", O_RDWR);

		if (fd >= 0) {
			dup2(fd, 0); dup2(fd, 1); dup2(fd, 2);
		}
		signal(SIGCHLD, SIG_DFL);	/* or sendmail cannot wait for its children */
		execl(NOTIFY, NOTIFY, "hit", p, u, (char *)NULL);
		_exit(127);
	}
}

static int on_event(void *ctx, void *data, size_t len)
{
	const struct uar_event *e = data;
	char comm[sizeof(e->comm) + 1];
	size_t i;

	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	for (i = 0; i < sizeof(e->comm) && e->comm[i]; i++)
		comm[i] = (e->comm[i] > ' ' && e->comm[i] < 127) ? e->comm[i] : '?';
	comm[i] = 0;
	printf("UAR-GUARD %s CVE-2026-%u pid=%u uid=%u comm=%s\n",
	       e->refused ? "blocked" : "seen", e->cve, e->pid, e->uid, comm);
	notify(e->pid, e->uid);
	return 0;
}

int main(int argc, char **argv)
{
	struct uar_guard_bpf *skel;
	struct ring_buffer *rb = NULL;
	int err;

	if (argc != 2 || (strcmp(argv[1], "0") && strcmp(argv[1], "1"))) {
		fprintf(stderr, "usage: %s 0|1   (0 = watch, 1 = block)\n", argv[0]);
		return 2;
	}
	enforce = argv[1][0] == '1';
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGCHLD, SIG_IGN);	/* reap notify children */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	unlink(READY);

	skel = uar_guard_bpf__open();
	if (!skel) {
		fprintf(stderr, "open failed: %s\n", strerror(errno));
		return 1;
	}
	skel->rodata->enforce = enforce;
	err = uar_guard_bpf__load(skel);
	if (!err)
		err = uar_guard_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "load/attach failed: %d (is 'bpf' in /sys/kernel/security/lsm?)\n", err);
		goto out;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "ring buffer failed: %s\n", strerror(errno));
		goto out;
	}

	printf("UAR-GUARD started mode=%s\n", enforce ? "block" : "watch");
	close(open(READY, O_WRONLY | O_CREAT | O_TRUNC, 0644));

	while (!stop) {
		err = ring_buffer__poll(rb, 1000);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "poll failed: %d\n", err);
			break;
		}
		err = 0;
	}
out:
	unlink(READY);
	ring_buffer__free(rb);
	uar_guard_bpf__destroy(skel);
	return err ? 1 : 0;
}
