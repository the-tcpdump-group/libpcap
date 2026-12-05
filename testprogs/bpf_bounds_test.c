/*
 * Copyright (c) 2026
 *	The Tcpdump Group and contributors.  All rights reserved.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Regression tests for BPF validator/interpreter bounds, NULL-pointer
 * handling, address-space wraparound checks, backward jumps, and savefile
 * timestamp scaling edge cases.
 */

#include <config.h>

#include <pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
		failures++; \
	} \
} while (0)

static void
test_validate_null_and_bounds(void)
{
	struct bpf_insn ret_ok = BPF_STMT(BPF_RET | BPF_K, 42);
	const struct bpf_insn *near_top =
	    (const struct bpf_insn *)(UINTPTR_MAX - sizeof(struct bpf_insn) + 1);

	/* NULL filter pointer must be rejected without dereferencing */
	CHECK(bpf_validate(NULL, 0) == 0, "bpf_validate(NULL, 0)");
	CHECK(bpf_validate(NULL, 1) == 0, "bpf_validate(NULL, 1)");
	CHECK(bpf_validate(NULL, -1) == 0, "bpf_validate(NULL, -1)");

	/* Negative and zero lengths must be rejected */
	CHECK(bpf_validate(&ret_ok, 0) == 0, "bpf_validate(&ret_ok, 0)");
	CHECK(bpf_validate(&ret_ok, -1) == 0, "bpf_validate(&ret_ok, -1)");

	/* Address-space wraparound must be rejected before dereferencing */
	CHECK(bpf_validate(near_top, 2) == 0, "bpf_validate(near_top, 2)");

	/* Valid 1-instruction program passes */
	CHECK(bpf_validate(&ret_ok, 1) != 0, "bpf_validate(&ret_ok, 1)");
}

static void
test_filter_null_packet_and_wraparound(void)
{
	struct bpf_insn load_b[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
		BPF_STMT(BPF_RET | BPF_A, 0),
	};
	struct bpf_insn load_w[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
		BPF_STMT(BPF_RET | BPF_A, 0),
	};
	struct bpf_insn ret_k[] = {
		BPF_STMT(BPF_RET | BPF_K, 123),
	};
	struct bpf_program prog;
	struct pcap_pkthdr hdr;

	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = 64;
	hdr.len = 64;

	/* NULL packet pointer with caplen > 0 must safely reject, not crash */
	prog.bf_len = 2;
	prog.bf_insns = load_b;
	CHECK(pcap_offline_filter(&prog, &hdr, NULL) == 0,
	    "pcap_offline_filter(load_b, NULL pkt, caplen=64)");

	prog.bf_insns = load_w;
	CHECK(pcap_offline_filter(&prog, &hdr, NULL) == 0,
	    "pcap_offline_filter(load_w, NULL pkt, caplen=64)");

	/* NULL packet pointer with caplen == 0 and no packet load still works */
	hdr.caplen = 0;
	hdr.len = 0;
	prog.bf_len = 1;
	prog.bf_insns = ret_k;
	CHECK(pcap_offline_filter(&prog, &hdr, NULL) == 123,
	    "pcap_offline_filter(ret_k, NULL pkt, caplen=0)");

	/* High-address filter pointer wraparound must be rejected safely */
	prog.bf_len = 1;
	prog.bf_insns =
	    (struct bpf_insn *)(UINTPTR_MAX - sizeof(struct bpf_insn) + 1);
	CHECK(pcap_offline_filter(&prog, &hdr, NULL) == 0,
	    "pcap_offline_filter(near_top)");
}

static void
test_packet_offset_overflow(void)
{
	static const u_char pkt[8] = {
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
	};
	struct pcap_pkthdr hdr;
	struct bpf_program prog;

	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = sizeof(pkt);
	hdr.len = sizeof(pkt);

	/* BPF_W | BPF_ABS with k = UINT32_MAX - 3 (k + 4 wraps to 0) */
	{
		struct bpf_insn insns[] = {
			BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0xfffffffcU),
			BPF_STMT(BPF_RET | BPF_K, 1),
		};
		prog.bf_len = 2;
		prog.bf_insns = insns;
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 0,
		    "BPF_W|BPF_ABS k=0xfffffffc overflow rejected");
	}

	/* BPF_H | BPF_ABS with k = UINT32_MAX - 1 (k + 2 wraps to 0) */
	{
		struct bpf_insn insns[] = {
			BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0xfffffffeU),
			BPF_STMT(BPF_RET | BPF_K, 1),
		};
		prog.bf_len = 2;
		prog.bf_insns = insns;
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 0,
		    "BPF_H|BPF_ABS k=0xfffffffe overflow rejected");
	}

	/* BPF_W | BPF_IND with X + k wrapping to 0 */
	{
		struct bpf_insn insns[] = {
			BPF_STMT(BPF_LDX | BPF_W | BPF_IMM, 0x80000000U),
			BPF_STMT(BPF_LD | BPF_W | BPF_IND, 0x80000000U),
			BPF_STMT(BPF_RET | BPF_K, 1),
		};
		prog.bf_len = 3;
		prog.bf_insns = insns;
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 0,
		    "BPF_W|BPF_IND X+k wraparound to 0 rejected");
	}

	/* BPF_H | BPF_IND with X + k wrapping to 0 */
	{
		struct bpf_insn insns[] = {
			BPF_STMT(BPF_LDX | BPF_W | BPF_IMM, 0x00000004U),
			BPF_STMT(BPF_LD | BPF_H | BPF_IND, 0xfffffffcU),
			BPF_STMT(BPF_RET | BPF_K, 1),
		};
		prog.bf_len = 3;
		prog.bf_insns = insns;
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 0,
		    "BPF_H|BPF_IND X+k wraparound to 0 rejected");
	}

	/* BPF_B | BPF_IND with X + k wrapping to 0 */
	{
		struct bpf_insn insns[] = {
			BPF_STMT(BPF_LDX | BPF_W | BPF_IMM, 0x00000001U),
			BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0xffffffffU),
			BPF_STMT(BPF_RET | BPF_K, 1),
		};
		prog.bf_len = 3;
		prog.bf_insns = insns;
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 0,
		    "BPF_B|BPF_IND X+k wraparound to 0 rejected");
	}

	/* Valid load at end of packet succeeds */
	{
		struct bpf_insn insns[] = {
			BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 4),
			BPF_STMT(BPF_RET | BPF_A, 0),
		};
		prog.bf_len = 2;
		prog.bf_insns = insns;
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 0x55667788U,
		    "BPF_W|BPF_ABS valid load at offset 4");
	}
}

static void
test_backward_jump_to_index_zero(void)
{
	static const u_char pkt[4] = { 0, 0, 0, 0 };
	struct pcap_pkthdr hdr;
	struct bpf_program prog;

	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = sizeof(pkt);
	hdr.len = sizeof(pkt);

	/*
	 * Jump backward from instruction 3 to instruction 0 (k = -4)
	 * until A reaches 3.  Exercises backward BPF_JA landing on pc0
	 * without ever forming pc0 - 1.
	 */
	{
		struct bpf_insn insns[] = {
			/* 0: A += 1 */
			BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 1),
			/* 1: if (A == 3) goto 3; else goto 2 */
			BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 3, 1, 0),
			/* 2: ja 0 (k = -3 -> cur=2, cur+1+(-3) = 0) */
			BPF_STMT(BPF_JMP | BPF_JA, (bpf_u_int32)-3),
			/* 3: ret A */
			BPF_STMT(BPF_RET | BPF_A, 0),
		};
		prog.bf_len = 4;
		prog.bf_insns = insns;
		CHECK(bpf_validate(insns, 4) != 0,
		    "bpf_validate accepts backward jump to index 0");
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 3,
		    "backward jump to index 0 executes cleanly and returns 3");
	}

	/*
	 * Tight backward loop from instruction 1 to instruction 0 (k = -2)
	 * must terminate cleanly when MAX_BACKWARD_JUMPS is exceeded.
	 */
	{
		struct bpf_insn insns[] = {
			BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 1),
			BPF_STMT(BPF_JMP | BPF_JA, (bpf_u_int32)-2),
			BPF_STMT(BPF_RET | BPF_A, 0),
		};
		prog.bf_len = 3;
		prog.bf_insns = insns;
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 0,
		    "infinite backward jump to index 0 terminated by limit");
	}

	/* Self-loop (k = -1) rejected by both validator and interpreter */
	{
		struct bpf_insn insns[] = {
			BPF_STMT(BPF_JMP | BPF_JA, (bpf_u_int32)-1),
			BPF_STMT(BPF_RET | BPF_K, 1),
		};
		prog.bf_len = 2;
		prog.bf_insns = insns;
		CHECK(bpf_validate(insns, 2) == 0,
		    "bpf_validate rejects self-loop JA -1");
		CHECK(pcap_offline_filter(&prog, &hdr, pkt) == 0,
		    "interpreter rejects self-loop JA -1");
	}
}

static void
test_pcap_nano_scale_up_no_ub(void)
{
	/*
	 * Minimal little-endian microsecond pcap file containing 1 packet
	 * with tv_usec = 0xffffffff (out-of-range microsecond value).
	 * Opening with PCAP_TSTAMP_PRECISION_NANO exercises SCALE_UP without
	 * signed integer overflow UB.
	 */
	static const uint8_t pcap_bytes[] = {
		/* Global header (24 bytes): magic=0xa1b2c3d4, v2.4, snap=64, DLT_EN10MB=1 */
		0xd4, 0xc3, 0xb2, 0xa1,
		0x02, 0x00, 0x04, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x40, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
		/* Packet header (16 bytes): tv_sec=1, tv_usec=0xffffffff, caplen=4, len=4 */
		0x01, 0x00, 0x00, 0x00,
		0xff, 0xff, 0xff, 0xff,
		0x04, 0x00, 0x00, 0x00,
		0x04, 0x00, 0x00, 0x00,
		/* Packet payload (4 bytes) */
		0xde, 0xad, 0xbe, 0xef,
	};
	char errbuf[PCAP_ERRBUF_SIZE];
	FILE *fp;
	pcap_t *p;
	struct pcap_pkthdr *hdr = NULL;
	const u_char *pkt = NULL;
	int rc;

	fp = tmpfile();
	CHECK(fp != NULL, "tmpfile() for pcap nano scale-up test");
	if (fp == NULL)
		return;

	CHECK(fwrite(pcap_bytes, 1, sizeof(pcap_bytes), fp) == sizeof(pcap_bytes),
	    "fwrite pcap_bytes");
	rewind(fp);

	p = pcap_fopen_offline_with_tstamp_precision(fp,
	    PCAP_TSTAMP_PRECISION_NANO, errbuf);
	CHECK(p != NULL, "pcap_fopen_offline_with_tstamp_precision(NANO)");
	if (p == NULL) {
		fclose(fp);
		return;
	}

	/* Also verify pcap_setfilter rejects NULL bf_insns with bf_len > 0 */
	{
		struct bpf_program bad_prog = { 1, NULL };
		CHECK(pcap_setfilter(p, &bad_prog) == -1,
		    "pcap_setfilter rejects NULL bf_insns with bf_len=1");
	}

	rc = pcap_next_ex(p, &hdr, &pkt);
	CHECK(rc == 1 && hdr != NULL && hdr->caplen == 4 && pkt != NULL,
	    "pcap_next_ex reads packet with large tv_usec without UB");

	pcap_close(p);
}

int
main(void)
{
	test_validate_null_and_bounds();
	test_filter_null_packet_and_wraparound();
	test_packet_offset_overflow();
	test_backward_jump_to_index_zero();
	test_pcap_nano_scale_up_no_ub();

	if (failures != 0) {
		fprintf(stderr, "bpf_bounds_test: %d failure(s)\n", failures);
		return EXIT_FAILURE;
	}
	printf("bpf_bounds_test: all checks passed\n");
	return EXIT_SUCCESS;
}
