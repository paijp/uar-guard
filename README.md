# uar-guard

A stopgap against **Use-After-Rebirth** (CVE-2026-143204, CVE-2026-143466),
the Linux kernel TCP/IP use-after-free bugs that let a local process, or root
inside a container, become root on the host without user namespaces.

It is a small BPF LSM program that refuses, with `EPERM`, the socket
transitions the upstream fixes forbid. Use it only until your distribution
ships a fixed kernel, then run `make disable`.

| CVE | Transition | Refused call |
|---|---|---|
| CVE-2026-143204 | `connect()` + `connect(AF_UNSPEC)` + `listen()` | `listen()` |
| CVE-2026-143204 | `listen()` + `shutdown()` + `connect()` | `connect()` |
| CVE-2026-143466 | `setsockopt(SOL_IPV6, IPV6_ADDRFORM)` | `setsockopt()` |

The call is refused before it runs, so the dangerous socket state is never
created, even when the socket is shared with another process.

**Root on the host is never refused, only reported.** It has nothing to
gain, and package scripts or root services must not break on a false hit.
Root inside a container (a process in its own PID namespace) is refused,
since container escape is what these bugs give.

## Requirements

- `bpf` in the active LSM list: `cat /sys/kernel/security/lsm`.
  Rocky Linux / RHEL 10 have it by default. Elsewhere it may need
  `lsm=...,bpf` on the kernel command line.
- BTF: `/sys/kernel/btf/vmlinux`.
- Build tools: clang, bpftool, gcc, libbpf-devel (on Rocky/RHEL in the
  CRB repository). `make watch` / `make enable` install missing ones
  with dnf (or apt-get).
- systemd. Mail needs a working `/usr/sbin/sendmail`.

## Use (as root)

```
git clone https://github.com/paijp/uar-guard && cd uar-guard
make watch MAILTO=you@example.com   # report only; MAILTO is optional and kept
make test                           # run each transition harmlessly, check verdicts
make log                            # watch for hits other than your tests for a while
make enable                         # refuse the transitions
make test
make disable                        # once the fixed kernel is running
```

`make status` shows the mode and whether the program is attached;
`make uninstall` removes everything. `make watch` and `make enable` build
the program on the host from source and restart the service; the service
reports started only once the program is attached.

Hits are logged to the journal (`journalctl -u uar-guard`) as

```
UAR-GUARD blocked CVE-2026-143204 pid=1234 uid=48 comm=php-fpm
```

and, with `MAILTO`, mailed at most every 10 minutes. If the program cannot
load (for example after a kernel change), systemd gives up after 3 tries
and a "NOT running" mail is sent (at most hourly).

`make test` runs the three transitions on 127.0.0.1 as `nobody`, as root on
the host and as root in a new PID namespace (standing in for a container),
and compares each result with what the mode should do:

```
OK   nobody   CVE-2026-143204  blocked exit=10  (want blocked, exit=10)
OK   nobody   CVE-2026-143204b blocked exit=10  (want blocked, exit=10)
OK   nobody   CVE-2026-143466  blocked exit=10  (want blocked, exit=10)
OK   hostroot CVE-2026-143204  seen    exit=0   (want seen, exit=0)
...
mode=block: 0 failure(s)
```

## How it works

- `fentry/tcp_disconnect` records in per-socket storage that a socket was
  disconnected (`connect(AF_UNSPEC)` and `shutdown()` of a listener both
  end there), and whether it had been a listener before.
- `lsm/socket_listen` refuses `listen()` on a disconnected socket.
- `lsm/socket_connect` refuses `connect()` on a listener that was
  disconnected.
- `lsm/socket_setsockopt` refuses `IPV6_ADDRFORM`.

Per-socket storage (`BPF_MAP_TYPE_SK_STORAGE`) is freed with the socket and
is not inherited by accepted sockets, so a new socket never sees an old
one's history.

## Why refuse instead of kill

An earlier version (bpftrace, in paijp/vps-mcp) let the call run and then
sent SIGKILL to the caller. That can be bypassed: if the socket is shared
with another process (fork, or passed over a UNIX socket), the killed
process's partner keeps the socket in the dangerous state and carries on;
other threads may also run until the signal lands. Refusing the call in
the LSM hook means the state is never created.

## Limits

- It protects only while the service runs. Root on the host can stop it,
  and there is a window at boot before it is attached.
- Software that really uses these transitions or `IPV6_ADDRFORM` gets
  `EPERM`; the upstream fixes break it the same way. Start in watch mode.
- Tested on Rocky Linux 10.3, kernel 6.12.0-264.24.1.el10_3, libbpf 1.7,
  clang 22. It has not been tested against the public exploit itself,
  only with the transitions.
- This is not a fix. Install the fixed kernel as soon as it ships:
  6.1.194, 6.6.164, 6.12.121, 6.18.67, 7.3.8 or later upstream, or your
  distribution's kernel with commits 8cc3aef0cb19 and 31c5ea8a3296.

This was developed with the help of an AI assistant (Claude). Use it at
your own risk.

## License

GPL-2.0 (the BPF program must be GPL-compatible to use these helpers).
