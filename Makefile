# uar-guard — BPF LSM stopgap against Use-After-Rebirth (CVE-2026-143204/143466).
# Run as root on the host:  git pull && make <target>

LIB  := /usr/local/lib/uar-guard
UNIT := /etc/systemd/system/uar-guard.service
DOWN := /etc/systemd/system/uar-guard-down.service
CONF := /etc/uar-guard.conf

CLANG   ?= clang
BPFTOOL ?= bpftool
CFLAGS  ?= -O2 -Wall

.DEFAULT_GOAL := help
.PHONY: help deps build install watch enable disable status log mailtest test uninstall clean

help:
	@printf "uar-guard — stopgap for Use-After-Rebirth until a fixed kernel ships\n\n"
	@printf "  make watch      Report the transitions only (start here, check for false hits)\n"
	@printf "  make enable     Refuse them with EPERM (root on the host is only reported)\n"
	@printf "  make disable    Stop and disable the guard (once the fixed kernel runs)\n"
	@printf "  make status     Show the mode, whether it is running, and hits\n"
	@printf "  make log        Show hits from the journal\n"
	@printf "  make test       Run each transition as nobody, host root and namespaced root\n"
	@printf "  make mailtest   Send a test mail to MAILTO\n"
	@printf "  make uninstall  disable + remove installed files\n\n"
	@printf "Add MAILTO=you@example.com to watch/enable (once; it is kept) to get mail\n"
	@printf "on a hit (at most every 10 min) and when the guard cannot run.\n"

# Build tools. libbpf-devel is in CRB on Rocky/RHEL-like systems.
deps:
	@missing=; \
	command -v $(CLANG) >/dev/null || missing="$$missing clang"; \
	command -v $(BPFTOOL) >/dev/null || missing="$$missing bpftool"; \
	command -v cc >/dev/null || missing="$$missing gcc"; \
	[ -f /usr/include/bpf/libbpf.h ] || missing="$$missing libbpf-devel"; \
	if [ -n "$$missing" ]; then \
	  if command -v dnf >/dev/null; then dnf -y --enablerepo=crb install $$missing || dnf -y install $$missing; \
	  elif command -v apt-get >/dev/null; then apt-get install -y clang bpftool gcc libbpf-dev; \
	  else echo "install:$$missing"; exit 1; fi; \
	fi

build: uar-guard

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

uar-guard.bpf.o: uar-guard.bpf.c uar-guard.h vmlinux.h
	$(CLANG) -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86 -I. -c $< -o $@

uar-guard.skel.h: uar-guard.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

uar-guard: uar-guard.c uar-guard.h uar-guard.skel.h
	$(CC) $(CFLAGS) -I. $< -o $@ -lbpf

install: deps
	$(MAKE) --no-print-directory build
	install -D -m 755 uar-guard $(LIB)/uar-guard
	install -m 755 notify $(LIB)/notify
	install -m 644 uar-guard.service $(UNIT)
	install -m 644 uar-guard-down.service $(DOWN)
	touch $(CONF)
	$(if $(MAILTO),sed -i '/^MAILTO=/d' $(CONF) && echo 'MAILTO=$(MAILTO)' >> $(CONF))
	systemctl daemon-reload

watch enable: install
	sed -i '/^UAR_MODE=/d' $(CONF) && echo UAR_MODE=$(if $(filter enable,$@),1,0) >> $(CONF)
	systemctl reset-failed uar-guard.service 2>/dev/null || true
	systemctl enable uar-guard.service
	systemctl restart uar-guard.service	# returns once the program is attached
	@$(MAKE) --no-print-directory status

disable:
	-systemctl disable --now uar-guard.service
	@$(MAKE) --no-print-directory status

status:
	@printf "mode:   %s\n" "$$(grep -q '^UAR_MODE=1' $(CONF) 2>/dev/null && echo block || echo watch)"
	@printf "active: %s\n" "$$(systemctl is-active uar-guard.service 2>/dev/null)"
	@printf "ready:  %s\n" "$$(test -e /run/uar-guard.ready && echo yes || echo 'NO (not attached)')"
	@printf "mailto: %s\n" "$$(sed -n 's/^MAILTO=//p' $(CONF) 2>/dev/null | grep . || echo '(none)')"
	@printf "hits:   %s\n" "$$(journalctl -u uar-guard -q -o cat 2>/dev/null | grep -c 'UAR-GUARD \(seen\|blocked\)')"

log:
	@journalctl -u uar-guard -o short-iso --no-pager | grep 'UAR-GUARD' || true

mailtest:
	$(LIB)/notify test

test:
	@test -e /run/uar-guard.ready || { echo "uar-guard is not ready (make status)"; exit 1; }
	@sh selftest.sh

uninstall: disable
	rm -f $(UNIT) $(DOWN) $(CONF) /run/uar-guard.lastmail /run/uar-guard.lastmail.down /run/uar-guard.ready
	rm -rf $(LIB)
	systemctl daemon-reload

clean:
	rm -f vmlinux.h uar-guard.bpf.o uar-guard.skel.h uar-guard
