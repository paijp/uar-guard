/* SPDX-License-Identifier: GPL-2.0 */
/* shared by uar-guard.bpf.c and uar-guard.c */
#ifndef UAR_GUARD_H
#define UAR_GUARD_H

#define UAR_CVE_143204	143204
#define UAR_CVE_143466	143466

struct uar_event {
	__u32 pid;
	__u32 uid;
	__u32 cve;
	__u32 refused;
	char comm[16];
};

#endif
