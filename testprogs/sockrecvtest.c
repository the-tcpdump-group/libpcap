/*
 * Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997, 2000
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that: (1) source code distributions
 * retain the above copyright notice and this paragraph in its entirety, (2)
 * distributions including binary code include the above copyright notice and
 * this paragraph in its entirety in the documentation or other materials
 * provided with the distribution, and (3) all advertising materials mentioning
 * features or use of this software display the following acknowledgement:
 * ``This product includes software developed by the University of California,
 * Lawrence Berkeley Laboratory and its contributors.'' Neither the name of
 * the University nor the names of its contributors may be used to endorse
 * or promote products derived from this software without specific prior
 * written permission.
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
 */

/*
 * Regression tests for EINTR and EOF handling in sock_recv(), sock_discard(),
 * and interrupted TCP packet reads in pcap-rpcap.
 */

#include <config.h>

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <pcap/pcap.h>
#include "sockutils.h"
#include "rpcap-protocol.h"

static volatile sig_atomic_t sigusr1_count = 0;

static void
sigusr1_handler(int sig)
{
	(void)sig;
	sigusr1_count++;
}

static void
sleep_ms(int ms)
{
	struct timespec ts;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
		;
}

struct split_sender_args {
	int fd;
	pthread_t target_thread;
	const char *part1;
	size_t len1;
	const char *part2;
	size_t len2;
	int send_signal;
};

static void *
split_sender_thread(void *arg)
{
	struct split_sender_args *a = (struct split_sender_args *)arg;

	if (a->len1 > 0) {
		if (send(a->fd, a->part1, a->len1, 0) != (ssize_t)a->len1)
			return (void *)-1;
	}
	sleep_ms(30);
	if (a->send_signal) {
		pthread_kill(a->target_thread, SIGUSR1);
		sleep_ms(30);
	}
	if (a->len2 > 0) {
		if (send(a->fd, a->part2, a->len2, 0) != (ssize_t)a->len2)
			return (void *)-1;
	}
	return NULL;
}

/*
 * Test 1: sock_recv() with SOCK_RECEIVEALL_YES must retry on EINTR
 * and return the complete buffer rather than returning -3 and losing
 * already-received bytes.
 */
static int
test_sock_recv_all_eintr(void)
{
	int sv[2];
	char buf[16];
	char errbuf[PCAP_ERRBUF_SIZE];
	pthread_t tid;
	struct split_sender_args args;
	int ret;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
		perror("socketpair");
		return 1;
	}

	args.fd = sv[1];
	args.target_thread = pthread_self();
	args.part1 = "ABCD";
	args.len1 = 4;
	args.part2 = "EFGH";
	args.len2 = 4;
	args.send_signal = 1;

	sigusr1_count = 0;
	if (pthread_create(&tid, NULL, split_sender_thread, &args) != 0) {
		fprintf(stderr, "FAIL test_sock_recv_all_eintr: pthread_create failed\n");
		close(sv[0]);
		close(sv[1]);
		return 1;
	}

	memset(buf, 0, sizeof(buf));
	ret = sock_recv(sv[0], NULL, buf, 8,
	    SOCK_RECEIVEALL_YES | SOCK_EOF_IS_ERROR, errbuf, sizeof(errbuf));
	pthread_join(tid, NULL);
	close(sv[0]);
	close(sv[1]);

	if (sigusr1_count == 0) {
		fprintf(stderr, "FAIL test_sock_recv_all_eintr: signal was not delivered\n");
		return 1;
	}
	if (ret != 8 || memcmp(buf, "ABCDEFGH", 8) != 0) {
		fprintf(stderr,
		    "FAIL test_sock_recv_all_eintr: expected ret=8 'ABCDEFGH', got ret=%d '%.*s'\n",
		    ret, 8, buf);
		return 1;
	}
	return 0;
}

/*
 * Test 2: sock_recv() with SOCK_RECEIVEALL_NO must still return -3 on EINTR
 * so interruptible packet reads (e.g. pcap_breakloop) continue to work.
 */
static int
test_sock_recv_noall_eintr(void)
{
	int sv[2];
	char buf[8];
	char errbuf[PCAP_ERRBUF_SIZE];
	pthread_t tid;
	struct split_sender_args args;
	int ret;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
		perror("socketpair");
		return 1;
	}

	args.fd = sv[1];
	args.target_thread = pthread_self();
	args.part1 = NULL;
	args.len1 = 0;
	args.part2 = NULL;
	args.len2 = 0;
	args.send_signal = 1;

	sigusr1_count = 0;
	if (pthread_create(&tid, NULL, split_sender_thread, &args) != 0) {
		fprintf(stderr, "FAIL test_sock_recv_noall_eintr: pthread_create failed\n");
		close(sv[0]);
		close(sv[1]);
		return 1;
	}

	ret = sock_recv(sv[0], NULL, buf, sizeof(buf),
	    SOCK_RECEIVEALL_NO | SOCK_EOF_IS_ERROR, errbuf, sizeof(errbuf));
	pthread_join(tid, NULL);
	close(sv[0]);
	close(sv[1]);

	if (ret != -3) {
		fprintf(stderr,
		    "FAIL test_sock_recv_noall_eintr: expected ret=-3, got %d\n", ret);
		return 1;
	}
	return 0;
}

/*
 * Test 3: sock_discard() must fail on immediate EOF and on negative size.
 */
static int
test_sock_discard_eof_and_neg(void)
{
	int sv[2];
	char errbuf[PCAP_ERRBUF_SIZE];
	int ret;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
		perror("socketpair");
		return 1;
	}

	/* Negative size must be rejected. */
	ret = sock_discard(sv[0], NULL, -1, errbuf, sizeof(errbuf));
	if (ret != -1) {
		fprintf(stderr,
		    "FAIL test_sock_discard_eof_and_neg: negative size returned %d, expected -1\n",
		    ret);
		close(sv[0]);
		close(sv[1]);
		return 1;
	}

	/* Immediate EOF must fail, not silently return 0. */
	close(sv[1]);
	ret = sock_discard(sv[0], NULL, 8, errbuf, sizeof(errbuf));
	close(sv[0]);

	if (ret != -1) {
		fprintf(stderr,
		    "FAIL test_sock_discard_eof_and_neg: immediate EOF returned %d, expected -1\n",
		    ret);
		return 1;
	}
	return 0;
}

/*
 * Test 4: sock_discard() interrupted by EINTR must finish discarding
 * the full byte count and leave the stream aligned for the next read.
 */
static int
test_sock_discard_eintr(void)
{
	int sv[2];
	char sentinel[5];
	char errbuf[PCAP_ERRBUF_SIZE];
	pthread_t tid;
	struct split_sender_args args;
	int ret;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
		perror("socketpair");
		return 1;
	}

	args.fd = sv[1];
	args.target_thread = pthread_self();
	args.part1 = "1234";
	args.len1 = 4;
	args.part2 = "5678OKAY";
	args.len2 = 8;
	args.send_signal = 1;

	if (pthread_create(&tid, NULL, split_sender_thread, &args) != 0) {
		fprintf(stderr, "FAIL test_sock_discard_eintr: pthread_create failed\n");
		close(sv[0]);
		close(sv[1]);
		return 1;
	}

	ret = sock_discard(sv[0], NULL, 8, errbuf, sizeof(errbuf));
	if (ret != 0) {
		fprintf(stderr,
		    "FAIL test_sock_discard_eintr: sock_discard returned %d, expected 0\n",
		    ret);
		pthread_join(tid, NULL);
		close(sv[0]);
		close(sv[1]);
		return 1;
	}

	memset(sentinel, 0, sizeof(sentinel));
	ret = sock_recv(sv[0], NULL, sentinel, 4,
	    SOCK_RECEIVEALL_YES | SOCK_EOF_IS_ERROR, errbuf, sizeof(errbuf));
	pthread_join(tid, NULL);
	close(sv[0]);
	close(sv[1]);

	if (ret != 4 || memcmp(sentinel, "OKAY", 4) != 0) {
		fprintf(stderr,
		    "FAIL test_sock_discard_eintr: expected 'OKAY', got ret=%d '%.*s'\n",
		    ret, 4, sentinel);
		return 1;
	}
	return 0;
}

/*
 * Test 5: Interrupted TCP RPCAP_MSG_PACKET payload read in pcap_read_nocb_remote()
 * must not byte-swap gen_header->plen a second time on retry.
 */
struct mock_rpcap_args {
	int ctrl_listen_fd;
	int data_listen_fd;
	uint16_t data_port;
	pthread_t client_thread;
	int failed;
};

static int
recv_exact(int fd, void *buf, size_t len)
{
	char *p = (char *)buf;
	while (len > 0) {
		ssize_t n = recv(fd, p, len, 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int
send_exact(int fd, const void *buf, size_t len)
{
	const char *p = (const char *)buf;
	while (len > 0) {
		ssize_t n = send(fd, p, len, 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static void *
mock_rpcap_server(void *arg)
{
	struct mock_rpcap_args *a = (struct mock_rpcap_args *)arg;
	int ctrl_fd = -1, data_fd = -1;
	struct rpcap_header hdr;
	char discard[4096];

	ctrl_fd = accept(a->ctrl_listen_fd, NULL, NULL);
	if (ctrl_fd < 0) {
		a->failed = 1;
		goto out;
	}

	/* Handle AUTH_REQ, OPEN_REQ, STARTCAP_REQ. */
	for (int step = 0; step < 3; step++) {
		uint32_t plen;
		if (recv_exact(ctrl_fd, &hdr, sizeof(hdr)) < 0) {
			a->failed = 1;
			goto out;
		}
		plen = ntohl(hdr.plen);
		while (plen > 0) {
			size_t chunk = plen > sizeof(discard) ? sizeof(discard) : plen;
			if (recv_exact(ctrl_fd, discard, chunk) < 0) {
				a->failed = 1;
				goto out;
			}
			plen -= (uint32_t)chunk;
		}

		if (hdr.type == RPCAP_MSG_AUTH_REQ) {
			struct rpcap_header rep;
			struct rpcap_authreply authrep;
			memset(&authrep, 0, sizeof(authrep));
			authrep.minvers = 0;
			authrep.maxvers = 0;
			authrep.byte_order_magic = 0xa1b2c3d4;
			rpcap_createhdr(&rep, 0, RPCAP_MSG_AUTH_REPLY, 0,
			    sizeof(authrep));
			if (send_exact(ctrl_fd, &rep, sizeof(rep)) < 0 ||
			    send_exact(ctrl_fd, &authrep, sizeof(authrep)) < 0) {
				a->failed = 1;
				goto out;
			}
		} else if (hdr.type == RPCAP_MSG_OPEN_REQ) {
			struct rpcap_header rep;
			struct rpcap_openreply openrep;
			memset(&openrep, 0, sizeof(openrep));
			openrep.linktype = htonl(DLT_EN10MB);
			rpcap_createhdr(&rep, 0, RPCAP_MSG_OPEN_REPLY, 0,
			    sizeof(openrep));
			if (send_exact(ctrl_fd, &rep, sizeof(rep)) < 0 ||
			    send_exact(ctrl_fd, &openrep, sizeof(openrep)) < 0) {
				a->failed = 1;
				goto out;
			}
		} else if (hdr.type == RPCAP_MSG_STARTCAP_REQ) {
			struct rpcap_header rep;
			struct rpcap_startcapreply screp;
			memset(&screp, 0, sizeof(screp));
			screp.bufsize = htonl(65536);
			screp.portdata = htons(a->data_port);
			rpcap_createhdr(&rep, 0, RPCAP_MSG_STARTCAP_REPLY, 0,
			    sizeof(screp));
			if (send_exact(ctrl_fd, &rep, sizeof(rep)) < 0 ||
			    send_exact(ctrl_fd, &screp, sizeof(screp)) < 0) {
				a->failed = 1;
				goto out;
			}
		} else {
			a->failed = 1;
			goto out;
		}
	}

	data_fd = accept(a->data_listen_fd, NULL, NULL);
	if (data_fd < 0) {
		a->failed = 1;
		goto out;
	}

	/*
	 * Send an RPCAP_MSG_PACKET with plen = sizeof(rpcap_pkthdr) + 16 = 36
	 * (whose byte-swapped value 0x24000000 exceeds bufsize if swapped twice).
	 * Send the rpcap_header + first half of the payload, interrupt the client
	 * with SIGUSR1, then send the rest of the payload.
	 */
	{
		unsigned char msg[sizeof(struct rpcap_header) + sizeof(struct rpcap_pkthdr) + 16];
		struct rpcap_header *mh = (struct rpcap_header *)msg;
		struct rpcap_pkthdr *ph = (struct rpcap_pkthdr *)(msg + sizeof(*mh));
		unsigned char *payload = msg + sizeof(*mh) + sizeof(*ph);

		rpcap_createhdr(mh, 0, RPCAP_MSG_PACKET, 0,
		    sizeof(struct rpcap_pkthdr) + 16);
		ph->timestamp_sec = htonl(1700000000);
		ph->timestamp_usec = htonl(123456);
		ph->caplen = htonl(16);
		ph->len = htonl(16);
		ph->npkt = htonl(1);
		for (int i = 0; i < 16; i++)
			payload[i] = (unsigned char)(0xA0 + i);

		/* Send header + first 8 bytes of payload. */
		size_t first_part = sizeof(*mh) + 8;
		if (send_exact(data_fd, msg, first_part) < 0) {
			a->failed = 1;
			goto out;
		}
		sleep_ms(40);
		pthread_kill(a->client_thread, SIGUSR1);
		sleep_ms(40);
		if (send_exact(data_fd, msg + first_part, sizeof(msg) - first_part) < 0) {
			a->failed = 1;
			goto out;
		}
	}

	/* Keep sockets open briefly until client finishes reading. */
	sleep_ms(100);

out:
	if (data_fd >= 0)
		close(data_fd);
	if (ctrl_fd >= 0)
		close(ctrl_fd);
	return NULL;
}

static int
bind_loopback(uint16_t *port_out)
{
	int fd;
	struct sockaddr_in sin;
	socklen_t slen = sizeof(sin);

	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = 0;
	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 ||
	    listen(fd, 1) < 0 ||
	    getsockname(fd, (struct sockaddr *)&sin, &slen) < 0) {
		close(fd);
		return -1;
	}
	*port_out = ntohs(sin.sin_port);
	return fd;
}

static int
test_rpcap_read_eintr_no_double_swap(void)
{
	uint16_t ctrl_port = 0, data_port = 0;
	int ctrl_fd = -1, data_fd = -1;
	pthread_t tid;
	struct mock_rpcap_args args;
	char src[128];
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *p = NULL;
	struct pcap_pkthdr *hdr = NULL;
	const u_char *pkt = NULL;
	int ret = 0;
	int status = 1;

	ctrl_fd = bind_loopback(&ctrl_port);
	data_fd = bind_loopback(&data_port);
	if (ctrl_fd < 0 || data_fd < 0) {
		perror("bind_loopback");
		goto out;
	}

	args.ctrl_listen_fd = ctrl_fd;
	args.data_listen_fd = data_fd;
	args.data_port = data_port;
	args.client_thread = pthread_self();
	args.failed = 0;

	if (pthread_create(&tid, NULL, mock_rpcap_server, &args) != 0) {
		fprintf(stderr, "FAIL test_rpcap_read_eintr_no_double_swap: pthread_create failed\n");
		goto out;
	}

	snprintf(src, sizeof(src), "rpcap://127.0.0.1:%u/testif", (unsigned)ctrl_port);
	p = pcap_open(src, 65535, 0, 1000, NULL, errbuf);
	if (p == NULL) {
		fprintf(stderr, "FAIL test_rpcap_read_eintr_no_double_swap: pcap_open failed: %s\n", errbuf);
		pthread_join(tid, NULL);
		goto out;
	}

	{
		struct bpf_program fp;
		if (pcap_compile(p, &fp, "", 0, PCAP_NETMASK_UNKNOWN) == 0) {
			if (pcap_setfilter(p, &fp) < 0) {
				fprintf(stderr, "FAIL test_rpcap_read_eintr_no_double_swap: pcap_setfilter failed: %s\n",
				    pcap_geterr(p));
				pcap_freecode(&fp);
				pcap_close(p);
				pthread_join(tid, NULL);
				goto out;
			}
			pcap_freecode(&fp);
		}
	}

	/*
	 * Call pcap_next_ex() in a loop: the first call should be interrupted
	 * (returning 0) mid-payload, and the retry must succeed (returning 1)
	 * with the exact 16-byte payload instead of failing with a double-swapped plen.
	 */
	sigusr1_count = 0;
	for (int tries = 0; tries < 5; tries++) {
		ret = pcap_next_ex(p, &hdr, &pkt);
		if (ret != 0)
			break;
	}

	int pkt_ok = 0;
	if (ret == 1 && hdr != NULL && pkt != NULL && hdr->caplen == 16) {
		pkt_ok = 1;
		for (int i = 0; i < 16; i++) {
			if (pkt[i] != (unsigned char)(0xA0 + i)) {
				pkt_ok = 0;
				break;
			}
		}
	}

	pcap_close(p);
	pthread_join(tid, NULL);

	if (args.failed) {
		fprintf(stderr, "FAIL test_rpcap_read_eintr_no_double_swap: mock server failed\n");
		goto out;
	}
	if (sigusr1_count == 0) {
		fprintf(stderr, "FAIL test_rpcap_read_eintr_no_double_swap: signal was not delivered\n");
		goto out;
	}
	if (!pkt_ok) {
		fprintf(stderr,
		    "FAIL test_rpcap_read_eintr_no_double_swap: expected ret=1 caplen=16 with matching payload, got ret=%d\n",
		    ret);
		goto out;
	}
	status = 0;

out:
	if (ctrl_fd >= 0)
		close(ctrl_fd);
	if (data_fd >= 0)
		close(data_fd);
	return status;
}

int
main(void)
{
	struct sigaction sa;
	int failures = 0;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigusr1_handler;
	sa.sa_flags = 0; /* Do NOT set SA_RESTART, matching rpcapd. */
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) < 0) {
		perror("sigaction");
		return 1;
	}

	failures += test_sock_recv_all_eintr();
	failures += test_sock_recv_noall_eintr();
	failures += test_sock_discard_eof_and_neg();
	failures += test_sock_discard_eintr();
	failures += test_rpcap_read_eintr_no_double_swap();

	if (failures == 0)
		printf("sockrecvtest: all 5 tests passed\n");
	return failures ? 1 : 0;
}
