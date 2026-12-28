/*
 * Copyright (c) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/* A stub/fake backend to test pcap-ext.c, see doc/README.ext.md. */

#include <config.h>

#include "ftmacros.h"

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <pcap.h>
#include <pcap/ext.h>

#include "ext-packet.h"
#include "portability-exec.h"
#include "test-util.h"

#if defined(HAVE___ATOMIC_LOAD_N) && defined(HAVE___ATOMIC_STORE_N)
  #define HAVE_RINGS		true
  #define LOAD_ACQUIRE(ptr)	__atomic_load_n((ptr), __ATOMIC_ACQUIRE)
  #define STORE_RELEASE(ptr, val) \
	__atomic_store_n((ptr), (val), __ATOMIC_RELEASE)
#else
  #define HAVE_RINGS		false
  #define LOAD_ACQUIRE(ptr)	(*(ptr))
  #define STORE_RELEASE(ptr, val) (*(ptr) = (val))
#endif

#define BOTH_DIRECTIONS	(PCAP_EXT_PKT_IN | PCAP_EXT_PKT_OUT)
#define LINKTYPE_ETHERNET 1
#define MAX_INSNS	512
#define NFILTERS	2		/* the current one, and the next one */
#define PATH_SIZE	1024
#define RING_OFFSET	4096
#define RING_SIZE	(1U << 20)
#define TX_SIZE		(1U << 20)
#define TX_RESERVED	4096		/* for the responses */
#define TX_PACKETS	4		/* between two calls of poll() */

#define POLL_MS		10
#define LAST_TX_MS	10000
#define WAIT_CHILD_MS	1000
#define WORKER_PAUSE_NS	10000
#define WORKERS_NICE	10

enum fault {
	FAULT_NONE,
	FAULT_HANG,
	FAULT_DIE,

	/* In the response to HELLO: */
	FAULT_MAGIC,
	FAULT_VERSION,

	/* In the response to LIST: */
	FAULT_COUNT,
	FAULT_MORE,
	FAULT_NAME,

	/* In the response to START: */
	FAULT_BUSY,
	FAULT_DENIED,
	FAULT_TYPE,
	FAULT_LENGTH,
	FAULT_TRUNCATED,
	FAULT_MODE,
	FAULT_NO_SEGMENT,
	FAULT_NO_SEAL,
	FAULT_SNAPLEN,
	FAULT_NRINGS,
	FAULT_RING_SIZE,
	FAULT_RING_OFFSET,
	FAULT_OVERLAP,
	FAULT_PAST_END,
	FAULT_DATA_LEN,
	FAULT_INDEX_LEN,

	/* In the response to FILTER: */
	FAULT_NO_RESPONSE,

	/* In a packet: */
	FAULT_HEAD,
	FAULT_PAD,
	FAULT_REC_LEN_0,
	FAULT_REC_LEN,
	FAULT_CAPLEN,
};

static const char *const fault_names[] = {
	"none",
	"hang", "die",
	"magic", "version",
	"count", "more", "name",
	"busy", "denied", "type", "length", "truncated", "mode", "no-segment",
	"no-seal", "snaplen", "nrings", "ring-size", "ring-offset", "overlap",
	"past-end", "data-len", "index-len",
	"no-response",
	"head", "pad", "rec-len-0", "rec-len", "caplen",
};

#define NFAULTS		(sizeof(fault_names) / sizeof(fault_names[0]))
#define FAULTS_PER_LINE	6	/* in the help */
#define FAULTY_SEQ	10	/* the invalid packet */

static uint32_t mode = PCAP_EXT_CAP_RING;
static uint32_t npackets;	/* 0: no limit */
static uint32_t first_position;
static uint32_t duration_ms;	/* 0: no limit */
static bool can_filter = true;
static bool refuses_filters = false;
static enum fault fault = FAULT_NONE;

struct packet {
	uint64_t seq;
	int64_t ts_ns;
	uint32_t flags;
	uint32_t caplen;
	uint32_t len;
	uint32_t dev_index;
	uint8_t data[TEST_BUF_SIZE];
};

struct filter {
	uint32_t direction;
	struct bpf_program program;	/* empty: accept everything */
	struct bpf_insn insns[MAX_INSNS];
};

struct ring {
	volatile struct pcap_ext_ring *hdr;
	const struct pcap_ext_index *index;
	uint8_t *records;
	uint32_t size;
	uint32_t head;
	uint32_t tail;		/* when last loaded */
	uint64_t accepted;
	uint64_t dropped;
};

struct capture;

struct worker {
	struct capture *cap;
	uint32_t id;
	uint32_t filter;	/* the last one that it used */
	uint32_t running;
	struct ring ring;
	uint8_t pad[PCAP_EXT_CACHE_LINE];	/* no false sharing */
};

struct capture {
	int sock;
	bool closed;
	bool failed;		/* libpcap did something wrong */
	bool greeted;
	bool started;

	uint32_t snaplen;
	uint32_t dev_index;
	int64_t epoch_ns;
	uint64_t end_ns;	/* 0: no limit */

	/* The current one is filters[filter % NFILTERS]. */
	struct filter filters[NFILTERS];
	uint32_t filter;

	struct worker workers[TEST_WORKERS];
	uint32_t stop;
	void *segments[PCAP_EXT_NSEGS];
	size_t segment_lens[PCAP_EXT_NSEGS];
	int fds[PCAP_EXT_NSEGS];

	uint64_t count;
	struct pcap_ext_stats stats;

	uint32_t tx_len;
	uint32_t tx_off;
	uint8_t tx[TX_SIZE];
};

static const struct pcap_ext_dev devices[TEST_DEVICES] = {
	{ "p0", "first test port", PCAP_IF_UP | PCAP_IF_RUNNING,
	    LINKTYPE_ETHERNET },
	{ "p1", "", PCAP_IF_UP | PCAP_IF_RUNNING, LINKTYPE_ETHERNET },
};

static void
violation(struct capture *cap, const char *what)
{
	warning("libpcap: %s", what);
	cap->failed = true;
	cap->closed = true;
}

static void
receive_packet(const struct capture *cap, struct packet *pkt, uint32_t worker)
{
	pkt->len = test_packet_write(pkt->data, worker, pkt->seq);
	pkt->caplen = pkt->len < cap->snaplen ? pkt->len : cap->snaplen;
	pkt->flags =
	    test_packet_is_out(pkt->seq) ? PCAP_EXT_PKT_OUT : PCAP_EXT_PKT_IN;
	pkt->dev_index = cap->dev_index;
	pkt->ts_ns = cap->epoch_ns + (int64_t)test_now_ns();
}

static bool
filter_packet(const struct filter *filter, struct packet *pkt)
{
	if ((pkt->flags & filter->direction) == 0)
		return (false);
	if (filter->program.bf_len != 0) {
		struct pcap_pkthdr h = {
			.caplen = pkt->caplen,
			.len = pkt->len,
		};
		uint32_t snaplen;

		snaplen = (uint32_t)pcap_offline_filter(&filter->program, &h,
		    pkt->data);
		if (pkt->caplen > snaplen)
			pkt->caplen = snaplen;
	}
	return (pkt->caplen != 0);
}

static uint32_t
record_len(uint32_t caplen)
{
	const uint32_t len = (uint32_t)sizeof(struct pcap_ext_pkt) + caplen +
	    PCAP_EXT_ALIGN - 1;

	return (len - len % PCAP_EXT_ALIGN);
}

static void
corrupt_record(struct pcap_ext_pkt *rec)
{
	if (fault == FAULT_PAD) {
		rec->flags = PCAP_EXT_PKT_PAD;
		if (mode == PCAP_EXT_CAP_RING)
			rec->rec_len = 0;
	} else if (fault == FAULT_REC_LEN_0)
		rec->rec_len = 0;
	else if (fault == FAULT_REC_LEN)
		rec->rec_len = PCAP_EXT_MAX_RING_SIZE;
	else if (fault == FAULT_CAPLEN)
		rec->caplen = rec->rec_len;
}

static void
write_record(uint8_t *addr, const struct packet *pkt)
{
	struct pcap_ext_pkt rec = {
		.rec_len = record_len(pkt->caplen),
		.flags = pkt->flags,
		.caplen = pkt->caplen,
		.len = pkt->len,
		.ts_ns = pkt->ts_ns,
		.dev_index = pkt->dev_index,
	};

	if (pkt->seq == FAULTY_SEQ)
		corrupt_record(&rec);
	/* "addr" may not be aligned. */
	memcpy(addr, &rec, sizeof(rec));
	memcpy(addr + sizeof(rec), pkt->data, pkt->caplen);
}

static uint32_t
ring_free_space(const struct ring *ring)
{
	uint32_t used = ring->head - ring->tail;

	/* Another process writes "tail", so it can be wrong. */
	return (used <= ring->size ? ring->size - used : 0);
}

/* No system call, no lock, no wait, pure performance to be enjoyed */
static void
ring_write(struct ring *ring, const struct packet *pkt)
{
	const uint32_t pos = ring->head & (ring->size - 1);
	const uint32_t left = ring->size - pos;
	const uint32_t need = record_len(pkt->caplen);
	const uint32_t total = need <= left ? need : left + need;
	uint8_t *rec = ring->records + pos;

	ring->hdr->accepted = ++ring->accepted;
	if (ring_free_space(ring) < total) {
		/* takes the cache line away from libpcap, so do it rarely */
		ring->tail = LOAD_ACQUIRE(&ring->index->tail);
		if (ring_free_space(ring) < total) {
			ring->hdr->dropped = ++ring->dropped;
			return;
		}
	}
	if (need > left) {
		((struct pcap_ext_pkt *)rec)->rec_len = left;
		((struct pcap_ext_pkt *)rec)->flags = PCAP_EXT_PKT_PAD;
		rec = ring->records;
	}
	write_record(rec, pkt);
	ring->head += total;
	if (fault == FAULT_HEAD && pkt->seq == FAULTY_SEQ)
		ring->head += 2 * ring->size;
	STORE_RELEASE(&ring->hdr->head, ring->head);
}

static void
worker_capture(struct worker *worker, struct packet *pkt)
{
	if (filter_packet(&worker->cap->filters[worker->filter % NFILTERS],
	    pkt))
		ring_write(&worker->ring, pkt);
}

static void *
worker_main(void *arg)
{
	struct worker *worker = arg;
	struct capture *cap = worker->cap;
	struct packet pkt;

	for (pkt.seq = 1; !LOAD_ACQUIRE(&cap->stop); pkt.seq++) {
		const uint32_t filter = LOAD_ACQUIRE(&cap->filter);

		receive_packet(cap, &pkt, worker->id);
		if (worker->filter != filter)
			STORE_RELEASE(&worker->filter, filter);
		worker_capture(worker, &pkt);
	}
	STORE_RELEASE(&worker->running, 0);

	return (NULL);
}

#if defined(__linux__) && defined(SYS_memfd_create)
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC		0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING	0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS		1033
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK		0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW		0x0004
#endif
#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE	0x0010
#endif

static void *
create_segment(size_t len, bool read_only, int *fd)
{
	int seals = F_SEAL_SHRINK | F_SEAL_GROW;
	void *addr;

	*fd = (int)syscall(SYS_memfd_create, "ext-backend",
	    MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (*fd == -1 || ftruncate(*fd, (off_t)len) == -1)
		return (NULL);
	addr = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, *fd, 0);
	if (addr == MAP_FAILED)
		return (NULL);
	if (fault == FAULT_NO_SEAL)
		return (addr);
	if (!read_only ||
	    fcntl(*fd, F_ADD_SEALS, seals | F_SEAL_FUTURE_WRITE) == -1)
		(void)fcntl(*fd, F_ADD_SEALS, seals);
	return (addr);
}
#else
static void *
create_segment(size_t len, bool read_only, int *fd)
{
	const char *dir = getenv("TMPDIR");
	char path[PATH_SIZE];
	void *addr;
	int rw_fd;

	if (dir == NULL || dir[0] == '\0')
		dir = "/tmp";
	(void)snprintf(path, sizeof(path), "%s/ext-backend.XXXXXX", dir);
	rw_fd = mkstemp(path);
	if (rw_fd == -1)
		return (NULL);
	*fd = open(path, read_only ? O_RDONLY : O_RDWR);
	(void)unlink(path);
	if (*fd != -1 && ftruncate(rw_fd, (off_t)len) == 0)
		addr = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED,
		    rw_fd, 0);
	else
		addr = MAP_FAILED;
	(void)close(rw_fd);
	return (addr == MAP_FAILED ? NULL : addr);
}
#endif

static bool
create_rings(struct capture *cap, uint32_t buffer_size,
    struct pcap_ext_started *conf)
{
	uint32_t size = RING_SIZE;

	if (buffer_size != 0) {
		size = PCAP_EXT_MAX_RING_SIZE;
		while (size > buffer_size / TEST_WORKERS &&
		    size / 2 / PCAP_EXT_MIN_RECORDS >= record_len(cap->snaplen))
			size /= 2;
	}
	conf->nrings = TEST_WORKERS;
	conf->ring_size = size;
	conf->ring_offset = RING_OFFSET;
	conf->ring_stride = (uint64_t)RING_OFFSET + size;
	conf->data_len = TEST_WORKERS * conf->ring_stride;
	conf->index_len = TEST_WORKERS * sizeof(struct pcap_ext_index);

	cap->segment_lens[PCAP_EXT_SEG_PACKETS] = (size_t)conf->data_len;
	cap->segment_lens[PCAP_EXT_SEG_INDEX] = (size_t)conf->index_len;
	for (int i = 0; i < PCAP_EXT_NSEGS; i++) {
		cap->segments[i] = create_segment(cap->segment_lens[i],
		    i == PCAP_EXT_SEG_PACKETS, &cap->fds[i]);
		if (cap->segments[i] == NULL)
			return (false);
	}

	for (uint32_t i = 0; i < TEST_WORKERS; i++) {
		struct pcap_ext_index *index =
		    cap->segments[PCAP_EXT_SEG_INDEX];
		struct worker *worker = &cap->workers[i];
		struct ring *ring = &worker->ring;
		uint8_t *start = cap->segments[PCAP_EXT_SEG_PACKETS];

		start += i * conf->ring_stride;
		ring->hdr = (struct pcap_ext_ring *)start;
		ring->index = &index[i];
		ring->records = start + RING_OFFSET;
		ring->size = size;
		ring->head = first_position;
		ring->tail = first_position;
		ring->hdr->head = first_position;
		index[i].tail = first_position;

		worker->cap = cap;
		worker->id = i;
		worker->filter = cap->filter;
	}
	return (true);
}

static void
start_workers(struct capture *cap)
{
	for (uint32_t i = 0; i < TEST_WORKERS; i++) {
		struct worker *worker = &cap->workers[i];
		pthread_t thread;

		worker->running = 1;
		if (pthread_create(&thread, NULL, worker_main, worker) != 0)
			error(EX_OSERR, "pthread_create failed");
	}
}

static void
stop_workers(struct capture *cap)
{
	const struct timespec ts = { .tv_nsec = WORKER_PAUSE_NS };

	STORE_RELEASE(&cap->stop, 1);
	/* After fork(), pthread_join() can hang on OpenBSD 7.8 */
	for (uint32_t i = 0; i < TEST_WORKERS; i++) {
		while (LOAD_ACQUIRE(&cap->workers[i].running))
			(void)nanosleep(&ts, NULL);
	}
}

static void
synchronize_workers(struct capture *cap)
{
	for (uint32_t i = 0; i < TEST_WORKERS; i++) {
		struct worker *worker = &cap->workers[i];
		const struct timespec ts = { .tv_nsec = WORKER_PAUSE_NS };

		if (!worker->running)
			worker->filter = cap->filter;
		while (LOAD_ACQUIRE(&worker->filter) != cap->filter)
			(void)nanosleep(&ts, NULL);
	}
}

static void
flush_tx(struct capture *cap)
{
	ssize_t n;

	if (cap->tx_off == cap->tx_len)
		return;
	n = send(cap->sock, cap->tx + cap->tx_off, cap->tx_len - cap->tx_off,
	    0);
	if (n > 0)
		cap->tx_off += (uint32_t)n;
	else if (n == -1 && errno != EAGAIN && errno != EWOULDBLOCK &&
	    errno != EINTR && errno != ENOBUFS)
		cap->closed = true;
	if (cap->tx_off == cap->tx_len) {
		cap->tx_off = 0;
		cap->tx_len = 0;
	}
}

static void
reply(struct capture *cap, uint16_t type, uint16_t status, const void *data,
    size_t len)
{
	struct pcap_ext_hdr hdr = {
		.len = (uint32_t)len,
		.type = type,
		.status = status,
	};

	if (cap->tx_len + sizeof(hdr) + len > TX_SIZE) {
		violation(cap, "it does not wait for the responses");
		return;
	}
	memcpy(cap->tx + cap->tx_len, &hdr, sizeof(hdr));
	cap->tx_len += (uint32_t)sizeof(hdr);
	if (len != 0)
		memcpy(cap->tx + cap->tx_len, data, len);
	cap->tx_len += (uint32_t)len;
}

static void
reply_error(struct capture *cap, uint16_t type, uint16_t status,
    const char *text)
{
	reply(cap, type, status, text, strlen(text));
}

static void
send_started(struct capture *cap, const void *data, size_t len,
    bool with_segments)
{
	union {
		struct cmsghdr hdr;	/* for alignment */
		char buf[CMSG_SPACE(sizeof(cap->fds))];
	} control;
	struct iovec iov = {
		.iov_base = (void *)(uintptr_t)data,
		.iov_len = len,
	};
	struct msghdr msg;

	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	if (with_segments) {
		struct cmsghdr *cmsg;

		memset(&control, 0, sizeof(control));
		msg.msg_control = control.buf;
		msg.msg_controllen = sizeof(control.buf);
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(cap->fds));
		memcpy(CMSG_DATA(cmsg), cap->fds, sizeof(cap->fds));
	}
	if (sendmsg(cap->sock, &msg, 0) != (ssize_t)len)
		cap->closed = true;
}

static void
receive(struct capture *cap, void *buf, size_t len)
{
	uint8_t *p = buf;

	while (len > 0 && !cap->closed) {
		ssize_t n = recv(cap->sock, p, len, 0);

		if (n > 0) {
			p += n;
			len -= (size_t)n;
		} else if (n == -1 && (errno == EAGAIN ||
		    errno == EWOULDBLOCK || errno == EINTR)) {
			struct pollfd pfd = {
				.fd = cap->sock,
				.events = POLLIN,
			};

			(void)poll(&pfd, 1, -1);
		} else
			cap->closed = true;
	}
}

static void
stream_capture(struct capture *cap, unsigned n)
{
	struct pcap_ext_hdr hdr = { .type = PCAP_EXT_PACKETS };
	uint8_t *msg = cap->tx + cap->tx_len;
	struct packet pkt;

	while (n-- > 0) {
		uint8_t *rec = msg + sizeof(hdr) + hdr.len;
		uint32_t rec_len;

		pkt.seq = cap->count / TEST_WORKERS + 1;
		receive_packet(cap, &pkt, cap->count % TEST_WORKERS);
		if (npackets != 0)
			pkt.ts_ns = TEST_FIRST_TS_NS + (int64_t)cap->count *
			    TEST_PERIOD_NS;
		cap->count++;
		if (!filter_packet(&cap->filters[cap->filter % NFILTERS], &pkt))
			continue;
		cap->stats.accepted++;
		rec_len = record_len(pkt.caplen);
		if ((size_t)(rec - cap->tx) + rec_len > TX_SIZE - TX_RESERVED) {
			cap->stats.dropped++;
			continue;
		}
		write_record(rec, &pkt);
		hdr.len += rec_len;
	}
	if (hdr.len != 0) {
		memcpy(msg, &hdr, sizeof(hdr));
		cap->tx_len += (uint32_t)sizeof(hdr) + hdr.len;
	}
}

static void
copy_payload(void *dst, size_t size, const uint8_t *data, uint32_t len)
{
	memset(dst, 0, size);
	memcpy(dst, data, size < len ? size : len);
}

static void
on_hello(struct capture *cap, const uint8_t *data, uint32_t len)
{
	const uint32_t caps = mode | (can_filter ? PCAP_EXT_CAP_FILTER : 0);
	struct pcap_ext_hello hello;

	copy_payload(&hello, sizeof(hello), data, len);
	if (hello.magic != PCAP_EXT_MAGIC || hello.reserved != 0) {
		violation(cap, "invalid HELLO");
		return;
	}
	if (hello.version_min > PCAP_EXT_VERSION ||
	    hello.version_max < PCAP_EXT_VERSION) {
		reply_error(cap, PCAP_EXT_HELLO, PCAP_EXT_BAD_VERSION,
		    "this backend does not have this version");
		return;
	}
	if ((hello.caps & mode) == 0) {
		reply_error(cap, PCAP_EXT_HELLO, PCAP_EXT_NOT_SUPPORTED,
		    "no common mode");
		return;
	}
	cap->greeted = true;
	hello.version_min = PCAP_EXT_VERSION;
	hello.version_max = PCAP_EXT_VERSION;
	hello.caps = caps;
	if (fault == FAULT_MAGIC)
		hello.magic++;
	if (fault == FAULT_VERSION)
		hello.version_max++;
	reply(cap, PCAP_EXT_HELLO, PCAP_EXT_OK, &hello, sizeof(hello));
}

static void
on_list(struct capture *cap)
{
	struct {
		struct pcap_ext_list list;
		struct pcap_ext_dev devices[TEST_DEVICES];
	} resp;

	memset(&resp, 0, sizeof(resp));
	resp.list.count = TEST_DEVICES;
	memcpy(resp.devices, devices, sizeof(devices));
	if (fault == FAULT_COUNT)
		resp.list.count = UINT32_MAX;
	if (fault == FAULT_MORE)
		resp.list.more = 1;
	if (fault == FAULT_NAME) {
		memset(resp.devices[0].description, 'd',
		    sizeof(resp.devices[0].description));
		memset(resp.devices[1].name, 'n', sizeof(resp.devices[1].name));
	}
	reply(cap, PCAP_EXT_LIST, PCAP_EXT_OK, &resp, sizeof(resp));
	while (fault == FAULT_MORE && !cap->closed) {
		struct pollfd pfd = { .fd = cap->sock, .events = POLLOUT };

		flush_tx(cap);
		if (cap->tx_len == 0)
			reply(cap, PCAP_EXT_LIST, PCAP_EXT_OK, &resp,
			    sizeof(resp));
		else
			(void)poll(&pfd, 1, -1);
	}
}

static void
capture_known_packets(struct capture *cap)
{
	struct packet pkt;

	for (uint32_t i = 0; i < npackets; i++) {
		if (mode == PCAP_EXT_CAP_STREAM) {
			stream_capture(cap, 1);
			continue;
		}
		pkt.seq = i / TEST_WORKERS + 1;
		receive_packet(cap, &pkt, i % TEST_WORKERS);
		pkt.ts_ns = TEST_FIRST_TS_NS + (int64_t)i * TEST_PERIOD_NS;
		worker_capture(&cap->workers[i % TEST_WORKERS], &pkt);
	}
}

static void
corrupt_parameters(struct pcap_ext_started *conf)
{
	switch (fault) {

	case FAULT_MODE:
		conf->mode = PCAP_EXT_CAP_RING | PCAP_EXT_CAP_STREAM;
		break;

	case FAULT_SNAPLEN:
		conf->snaplen = conf->ring_size;
		break;

	case FAULT_NRINGS:
		conf->nrings++;
		conf->data_len += conf->ring_stride;
		break;

	case FAULT_RING_SIZE:
		conf->ring_size -= PCAP_EXT_ALIGN;
		break;

	case FAULT_RING_OFFSET:
		conf->ring_offset -= PCAP_EXT_ALIGN / 2;
		break;

	case FAULT_OVERLAP:
		conf->ring_stride /= 2;
		break;

	case FAULT_PAST_END:
		conf->ring_stride *= 2;
		break;

	case FAULT_DATA_LEN:
		conf->data_len *= 2;
		break;

	case FAULT_INDEX_LEN:
		conf->index_len *= 2;
		break;

	default:
		break;
	}
}

static void
on_start(struct capture *cap, const uint8_t *data, uint32_t len)
{
	struct {
		struct pcap_ext_hdr hdr;
		struct pcap_ext_started conf;
	} resp;
	struct pcap_ext_start start;
	size_t resp_len = sizeof(resp);

	copy_payload(&start, sizeof(start), data, len);
	if (cap->started) {
		violation(cap, "more than one capture for a connection");
		return;
	}
	if (memchr(start.name, '\0', sizeof(start.name)) == NULL ||
	    start.snaplen == 0 || start.reserved != 0) {
		violation(cap, "invalid START");
		return;
	}
	if (fault == FAULT_BUSY) {
		reply_error(cap, PCAP_EXT_START, PCAP_EXT_BUSY,
		    "too many captures");
		return;
	}
	if (fault == FAULT_DENIED) {
		reply(cap, PCAP_EXT_START, PCAP_EXT_PERM_DENIED, NULL, 0);
		return;
	}
	while (cap->dev_index < TEST_DEVICES &&
	    strcmp(start.name, devices[cap->dev_index].name) != 0)
		cap->dev_index++;
	if (cap->dev_index == TEST_DEVICES) {
		cap->dev_index = 0;
		reply_error(cap, PCAP_EXT_START, PCAP_EXT_NO_SUCH_DEVICE,
		    "no such port");
		return;
	}

	cap->snaplen = start.snaplen < TEST_SNAPLEN ? start.snaplen :
	    TEST_SNAPLEN;
	memset(&resp, 0, sizeof(resp));
	resp.hdr.len = sizeof(resp.conf);
	resp.hdr.type = PCAP_EXT_START;
	resp.conf.mode = mode;
	resp.conf.linktype = LINKTYPE_ETHERNET;
	resp.conf.snaplen = cap->snaplen;
	if (mode == PCAP_EXT_CAP_RING &&
	    !create_rings(cap, start.buffer_size, &resp.conf)) {
		reply_error(cap, PCAP_EXT_START, PCAP_EXT_ERROR,
		    "cannot create the shared memory");
		return;
	}
	cap->started = true;
	if (duration_ms != 0)
		cap->end_ns = test_now_ns() +
		    (uint64_t)duration_ms * TEST_NSEC_PER_MSEC;

	corrupt_parameters(&resp.conf);
	if (fault == FAULT_TYPE)
		resp.hdr.type = PCAP_EXT_LIST;
	if (fault == FAULT_LENGTH)
		resp.hdr.len = PCAP_EXT_MAX_LEN + 1;
	if (fault == FAULT_TRUNCATED)
		resp_len /= 2;
	if (mode == PCAP_EXT_CAP_RING)
		capture_known_packets(cap);
	send_started(cap, &resp, resp_len, mode == PCAP_EXT_CAP_RING &&
	    fault != FAULT_NO_SEGMENT);
	if (fault == FAULT_TRUNCATED)
		cap->closed = true;
	if (mode == PCAP_EXT_CAP_STREAM)
		capture_known_packets(cap);
	else if (npackets == 0)
		start_workers(cap);
}

static void
on_filter(struct capture *cap, const uint8_t *data, uint32_t len)
{
	struct filter *filter = &cap->filters[(cap->filter + 1) % NFILTERS];
	struct pcap_ext_filter req;
	struct pcap_ext_insn insn;

	copy_payload(&req, sizeof(req), data, len);
	if (!can_filter || len < sizeof(req) ||
	    (len - sizeof(req)) / sizeof(insn) != req.ninsns ||
	    (req.direction & ~(uint32_t)BOTH_DIRECTIONS) != 0) {
		violation(cap, "invalid FILTER");
		return;
	}
	if ((refuses_filters && req.ninsns != 0) || req.ninsns > MAX_INSNS) {
		reply_error(cap, PCAP_EXT_FILTER, PCAP_EXT_NOT_SUPPORTED,
		    "this backend does not want this filter");
		return;
	}
	for (uint32_t i = 0; i < req.ninsns; i++) {
		memcpy(&insn, data + sizeof(req) + i * sizeof(insn),
		    sizeof(insn));
		filter->insns[i].code = insn.code;
		filter->insns[i].jt = insn.jt;
		filter->insns[i].jf = insn.jf;
		filter->insns[i].k = insn.k;
	}
	filter->direction = req.direction;
	filter->program.bf_len = req.ninsns;
	filter->program.bf_insns = filter->insns;
	if (req.ninsns != 0 && !bpf_validate(filter->insns, (int)req.ninsns)) {
		reply_error(cap, PCAP_EXT_FILTER, PCAP_EXT_NOT_SUPPORTED,
		    "invalid program");
		return;
	}
	STORE_RELEASE(&cap->filter, cap->filter + 1);
	synchronize_workers(cap);
	if (fault != FAULT_NO_RESPONSE)
		reply(cap, PCAP_EXT_FILTER, PCAP_EXT_OK, NULL, 0);
}

static void
on_request(struct capture *cap)
{
	struct pcap_ext_hdr hdr;
	uint8_t *data;

	receive(cap, &hdr, sizeof(hdr));
	if (cap->closed)
		return;
	if (hdr.len > PCAP_EXT_MAX_LEN || hdr.status != 0 ||
	    cap->greeted != (hdr.type != PCAP_EXT_HELLO)) {
		violation(cap, "unexpected message");
		return;
	}
	data = malloc((size_t)hdr.len + 1);
	if (data == NULL)
		error(EX_OSERR, "malloc failed");
	receive(cap, data, hdr.len);
	if (cap->closed || fault == FAULT_HANG) {
		free(data);
		return;
	}

	switch (hdr.type) {

	case PCAP_EXT_HELLO:
		on_hello(cap, data, hdr.len);
		break;

	case PCAP_EXT_LIST:
		on_list(cap);
		break;

	case PCAP_EXT_START:
		on_start(cap, data, hdr.len);
		break;

	case PCAP_EXT_FILTER:
		on_filter(cap, data, hdr.len);
		break;

	case PCAP_EXT_STATS:
		if (cap->started && mode == PCAP_EXT_CAP_STREAM)
			reply(cap, PCAP_EXT_STATS, PCAP_EXT_OK, &cap->stats,
			    sizeof(cap->stats));
		else
			violation(cap, "unexpected STATS");
		break;

	default:
		violation(cap, "unknown message");
		break;
	}
	free(data);
}

static bool
serve(int sock)
{
	struct capture *cap = calloc(1, sizeof(*cap));
	const int flags = fcntl(sock, F_GETFL, 0);
	uint64_t end_ns;

	if (cap == NULL)
		error(EX_OSERR, "calloc failed");
	if (flags == -1 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) == -1)
		error(EX_OSERR, "fcntl: %s", pcap_strerror(errno));
	cap->sock = sock;
	cap->filters[0].direction = BOTH_DIRECTIONS;
	cap->epoch_ns = test_epoch_ns();

	while (!cap->closed &&
	    (cap->end_ns == 0 || test_now_ns() < cap->end_ns)) {
		const bool capturing = cap->started && npackets == 0 &&
		    mode == PCAP_EXT_CAP_STREAM;
		struct pollfd pfd = { .fd = sock, .events = POLLIN };

		if (capturing)
			stream_capture(cap, TX_PACKETS);
		flush_tx(cap);
		if (cap->tx_len != 0)
			pfd.events |= POLLOUT;
		if (poll(&pfd, 1, capturing ? 0 : POLL_MS) > 0 &&
		    (pfd.revents & ~POLLOUT) != 0)
			on_request(cap);
	}
	if (fault == FAULT_DIE && cap->started)
		(void)raise(SIGKILL);

	/* Go: publish the last packets before the end of the connection */
	stop_workers(cap);
	end_ns = test_now_ns() + (uint64_t)LAST_TX_MS * TEST_NSEC_PER_MSEC;
	while (cap->tx_len != 0 && !cap->closed && test_now_ns() < end_ns) {
		struct pollfd pfd = { .fd = sock, .events = POLLOUT };

		(void)poll(&pfd, 1, POLL_MS);
		flush_tx(cap);
	}
	(void)close(sock);
	return (!cap->failed);
}

static bool
wait_child(int options, bool *failed)
{
	int status;
	pid_t pid = waitpid(-1, &status, options);

	if (pid <= 0)
		return (false);
	if (fault == FAULT_DIE && WIFSIGNALED(status) &&
	    WTERMSIG(status) == SIGKILL)
		return (true);
	if (WIFSIGNALED(status))
		warning("child process killed by signal %d", WTERMSIG(status));
	if (!WIFEXITED(status) || WEXITSTATUS(status) != EX_OK)
		*failed = true;
	return (true);
}

static int
listen_on(const char *path)
{
	struct sockaddr_un addr;
	int sock;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	if (snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path) >=
	    (int)sizeof(addr.sun_path))
		error(EX_USAGE, "%s: too long", path);
	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sock == -1)
		error(EX_OSERR, "socket: %s", pcap_strerror(errno));
	(void)unlink(path);
	if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) == -1 ||
	    listen(sock, SOMAXCONN) == -1)
		error(EX_OSERR, "%s: %s", path, pcap_strerror(errno));
	return (sock);
}

static uint32_t
parse_number(const char *arg)
{
	char *end;
	unsigned long value;

	errno = 0;
	value = strtoul(arg, &end, 10);
	if (arg[0] < '0' || arg[0] > '9' || *end != '\0' || errno != 0 ||
	    value > UINT32_MAX)
		error(EX_USAGE, "%s: invalid number", arg);
	return ((uint32_t)value);
}

static void PCAP_NORETURN
usage(FILE *f, const char *program_name)
{
	(void)fprintf(f,
	    "Usage: %s [ -m ring|stream ] [ -n packets ] [ -t ms ]\n"
	    "    [ -s position ] [ -f none|refuse ] [ -e error ] socket\n"
	    "Capture test packets for the programs that use libpcap.\n"
	    "This ends when the standard input is closed, if it is a pipe.\n"
	    "  -h            print this help, and exit\n"
	    "  -m <mode>     how to send the packets (default: ring)\n"
	    "  -n <packets>  capture only that many packets\n"
	    "  -t <ms>       end each capture after that time\n"
	    "  -s <position> first position in the rings (default: 0)\n"
	    "  -f <how>      do not support the filters, or refuse them\n"
	    "  -e <error>    do something wrong, which can be:",
	    program_name);
	for (size_t i = 1; i < NFAULTS; i++)
		(void)fprintf(f, "%s%s", i % FAULTS_PER_LINE == 1 ?
		    "\n                " : " ", fault_names[i]);
	(void)fputc('\n', f);
	exit(f == stdout ? EX_OK : EX_USAGE);
}

static void
parse_fault(const char *name)
{
	size_t i = 0;

	while (i < NFAULTS && strcmp(name, fault_names[i]) != 0)
		i++;
	if (i == NFAULTS)
		error(EX_USAGE, "%s: unknown error", name);
	fault = (enum fault)i;
}

int
main(int argc, char **argv)
{
	const char *program_name = set_program_name(argv[0]);
	enum { LISTENER, INPUT, NPFDS };
	struct pollfd pfds[NPFDS] = {
		[LISTENER] = { .events = POLLIN },
		[INPUT] = { .fd = STDIN_FILENO, .events = POLLIN },
	};
	struct stat st;
	bool failed = false;
	int nchildren = 0;
	int op;

	while ((op = getopt(argc, argv, "hm:n:t:s:f:e:")) != -1) {
		switch (op) {

		case 'h':
			usage(stdout, program_name);
			/* NOTREACHED */

		case 'm':
			if (strcmp(optarg, "stream") == 0)
				mode = PCAP_EXT_CAP_STREAM;
			else if (strcmp(optarg, "ring") != 0)
				usage(stderr, program_name);
			break;

		case 'n':
			npackets = parse_number(optarg);
			break;

		case 't':
			duration_ms = parse_number(optarg);
			break;

		case 's':
			first_position = parse_number(optarg);
			break;

		case 'f':
			if (strcmp(optarg, "none") == 0)
				can_filter = false;
			else if (strcmp(optarg, "refuse") == 0)
				refuses_filters = true;
			else
				usage(stderr, program_name);
			break;

		case 'e':
			parse_fault(optarg);
			break;

		default:
			usage(stderr, program_name);
			/* NOTREACHED */
		}
	}
	if (optind != argc - 1)
		usage(stderr, program_name);
	if (mode == PCAP_EXT_CAP_RING && !HAVE_RINGS)
		error(EX_UNAVAILABLE, "no atomic operations for the rings");
	if (first_position % PCAP_EXT_ALIGN != 0)
		error(EX_USAGE, "%u is not a multiple of %d", first_position,
		    PCAP_EXT_ALIGN);

	/* The workers never sleep: let the other processes run first */
	(void)setpriority(PRIO_PROCESS, 0, WORKERS_NICE);
	(void)signal(SIGPIPE, SIG_IGN);
	pfds[LISTENER].fd = listen_on(argv[optind]);
	if (fstat(STDIN_FILENO, &st) == -1 || !S_ISFIFO(st.st_mode))
		pfds[INPUT].fd = -1;
	for (;;) {
		char ignored;
		int sock;

		while (wait_child(WNOHANG, &failed))
			nchildren--;
		if (poll(pfds, NPFDS, nchildren > 0 ? WAIT_CHILD_MS : -1) <= 0)
			continue;
		if (pfds[INPUT].revents != 0 &&
		    read(STDIN_FILENO, &ignored, sizeof(ignored)) <= 0)
			break;
		if (pfds[LISTENER].revents == 0)
			continue;
		sock = accept(pfds[LISTENER].fd, NULL, NULL);
		if (sock == -1)
			continue;
		switch (fork()) {

		case -1:
			error(EX_OSERR, "fork: %s", pcap_strerror(errno));
			/* NOTREACHED */

		case 0:
			(void)close(pfds[LISTENER].fd);
			exit(serve(sock) ? EX_OK : EX_SOFTWARE);
			/* NOTREACHED */

		default:
			(void)close(sock);
			nchildren++;
			break;
		}
	}
	(void)close(pfds[LISTENER].fd);
	(void)unlink(argv[optind]);
	while (wait_child(0, &failed))
		;

	return (failed ? EX_SOFTWARE : EX_OK);
}
