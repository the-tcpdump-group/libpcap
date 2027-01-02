/*
 * Copyright (c) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/* Capture from other processes, see doc/README.ext.md. */

#include <config.h>

#include "ftmacros.h"

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "pcap-int.h"

#include "fmtutils.h"
#include "pcap-common.h"
#include "pcap-ext.h"
#include "pcap/ext.h"

/* Without these, only the stream mode is available. */
#if defined(HAVE___ATOMIC_LOAD_N) && defined(HAVE___ATOMIC_STORE_N)
  #define EXT_MODES		(PCAP_EXT_CAP_RING | PCAP_EXT_CAP_STREAM)
  #define LOAD_ACQUIRE(ptr)	__atomic_load_n((ptr), __ATOMIC_ACQUIRE)
  #define STORE_RELEASE(ptr, val) \
	__atomic_store_n((ptr), (val), __ATOMIC_RELEASE)
#else
  #define EXT_MODES		PCAP_EXT_CAP_STREAM
  #define LOAD_ACQUIRE(ptr)	(*(ptr))
  #define STORE_RELEASE(ptr, val) (*(ptr) = (val))
#endif

#ifdef __linux__
  #ifndef F_GET_SEALS
    #define F_GET_SEALS		1034
  #endif
  #ifndef F_SEAL_SHRINK
    #define F_SEAL_SHRINK	0x0002
  #endif
#endif

#define EXT_BOTH_DIRECTIONS	(PCAP_EXT_PKT_IN | PCAP_EXT_PKT_OUT)
#define EXT_BACKEND_NAME_MAX	32

/* "<backend>:<device>", with the final NUL. */
#define EXT_DEVICE_SIZE		(EXT_BACKEND_NAME_MAX + 1 + PCAP_EXT_NAME_SIZE)

#define EXT_MSEC_PER_SEC	1000
#define EXT_NSEC_PER_USEC	1000
#define EXT_NSEC_PER_MSEC	1000000
#define EXT_NSEC_PER_SEC	1000000000

/* Default timeouts of the requests, in milliseconds. */
#define EXT_LIST_TIMEOUT	500
#define EXT_RESPONSE_TIMEOUT	5000

/* Pause between two attempts to connect, in milliseconds. */
#define EXT_CONNECT_PERIOD	10

/* Pauses when the rings are empty, in microseconds. */
#define EXT_PAUSE_MIN		50
#define EXT_PAUSE_MAX		1000

/* Longest wait for the socket, in milliseconds. */
#define EXT_BREAK_LOOP_PERIOD	100

/* Release the records when they fill 1/EXT_RELEASE_FRACTION of a ring. */
#define EXT_RELEASE_FRACTION	8

/* Limits on what a backend can make us allocate. */
#define EXT_MAX_DEVICES		16384
#define EXT_MAX_RINGS		4096
#define EXT_MAX_QUEUE_LEN	(64U << 20)

static const struct timeval ext_select_timeout = { 0, EXT_PAUSE_MAX };

struct pcapint_ext_settings pcapint_ext_settings = {
	.directory = PCAP_EXT_DIR,
	.directory_owner = 0,
	.list_timeout = EXT_LIST_TIMEOUT,
	.response_timeout = EXT_RESPONSE_TIMEOUT,
};

struct ext_msg {
	struct ext_msg *next;
	struct pcap_ext_hdr hdr;
	uint32_t off;		/* bytes received, then bytes read */
	uint32_t old_filter;	/* captured before the current filter */
	u_char data[];
};

struct ext_ring {
	const struct pcap_ext_ring *hdr;
	struct pcap_ext_index *index;
	const u_char *records;
	uint32_t head;		/* when last loaded */
	uint32_t tail;		/* next record to read */
	uint32_t released;	/* last value given to the worker */

	/* The next packet, if "ready". */
	bool ready;
	struct pcap_ext_pkt pkt;
	const u_char *data;

	/* The records before "old_filter_end" are older than the filter. */
	bool old_filter;
	uint32_t old_filter_end;
};

struct pcap_ext {
	const char *name;
	char *errbuf;

	int sock;
	uint32_t caps;
	bool closed;
	const char *failed;	/* why libpcap ended this capture */
	uint64_t deadline;	/* of the current request */

	/* The message being received. */
	struct pcap_ext_hdr hdr;
	uint32_t hdr_len;
	struct ext_msg *msg;

	bool want_segments;	/* they come with the next byte */
	int segment_fds[PCAP_EXT_NSEGS];
	void *segments[PCAP_EXT_NSEGS];
	size_t segment_lens[PCAP_EXT_NSEGS];

	struct pcap_ext_started conf;
	uint32_t max_queue_len;
	int nonblock;

	uint32_t direction;
	bool filter_here;	/* the backend does not do it */

	struct ext_ring *rings;

	/* Stream mode.  The first one has the last packet that was read. */
	struct ext_msg *queue;
	struct ext_msg **queue_end;
	uint32_t queue_len;
};

static int ext_error(const struct pcap_ext *, int, int,
    PCAP_FORMAT_STRING(const char *), ...) PCAP_PRINTFLIKE(4, 5);

static int
ext_error(const struct pcap_ext *pe, int status, int errnum, const char *fmt,
    ...)
{
	va_list ap;
	int len;

	len = snprintf(pe->errbuf, PCAP_ERRBUF_SIZE, "%.*s: ",
	    EXT_DEVICE_SIZE, pe->name);
	if (len < 0)
		len = 0;
	va_start(ap, fmt);
	if (errnum != 0)
		pcapint_vfmt_errmsg_for_errno(pe->errbuf + len,
		    PCAP_ERRBUF_SIZE - (size_t)len, errnum, fmt, ap);
	else
		vsnprintf(pe->errbuf + len, PCAP_ERRBUF_SIZE - (size_t)len, fmt,
		    ap);
	va_end(ap);
	return (status);
}

static int
ext_fail(struct pcap_ext *pe, const char *why)
{
	pe->failed = why;
	pe->closed = true;
	/* Do not close it: the application may use the descriptor. */
	(void)shutdown(pe->sock, SHUT_RDWR);
	(void)ext_error(pe, PCAP_ERROR, 0, "%s", why);
	return (PCAP_ERROR);
}

static uint64_t
ext_now(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((uint64_t)ts.tv_sec * EXT_MSEC_PER_SEC +
	    (uint64_t)ts.tv_nsec / EXT_NSEC_PER_MSEC);
}

static size_t
ext_backend_name_len(const char *name)
{
	size_t len;

	len = strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "abcdefghijklmnopqrstuvwxyz0123456789_-");
	return (len <= EXT_BACKEND_NAME_MAX ? len : 0);
}

static bool
ext_directory_is_safe(void)
{
	struct stat st;

	return (stat(pcapint_ext_settings.directory, &st) == 0 &&
	    S_ISDIR(st.st_mode) &&
	    st.st_uid == pcapint_ext_settings.directory_owner &&
	    (st.st_mode & (S_IWGRP | S_IWOTH)) == 0);
}

static bool
ext_find_socket(const char *backend, size_t backend_len,
    struct sockaddr_un *addr)
{
	struct stat st;
	int len;

	memset(addr, 0, sizeof(*addr));
	addr->sun_family = AF_UNIX;
	len = snprintf(addr->sun_path, sizeof(addr->sun_path), "%s/%.*s",
	    pcapint_ext_settings.directory, (int)backend_len, backend);
	return (len > 0 && (size_t)len < sizeof(addr->sun_path) &&
	    stat(addr->sun_path, &st) == 0 && S_ISSOCK(st.st_mode));
}

static bool
ext_find_socket_of_device(const char *device, struct sockaddr_un *addr)
{
	size_t len = ext_backend_name_len(device);

	return (len != 0 && device[len] == ':' && ext_directory_is_safe() &&
	    ext_find_socket(device, len, addr));
}

static bool
ext_wait(const struct pcap_ext *pe, short events)
{
	struct pollfd pfd = { .fd = pe->sock, .events = events };
	uint64_t now = ext_now();

	if (now >= pe->deadline)
		return (false);
	(void)poll(&pfd, 1, (int)(pe->deadline - now));
	return (true);
}

static int
ext_connect(struct pcap_ext *pe, const struct sockaddr_un *addr)
{
	int flags;

	pe->sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (pe->sock == -1)
		return (ext_error(pe, PCAP_ERROR, errno, "socket"));

	/* Before connect(), which could block. */
	flags = fcntl(pe->sock, F_GETFL, 0);
	if (flags == -1 ||
	    fcntl(pe->sock, F_SETFL, flags | O_NONBLOCK) == -1 ||
	    fcntl(pe->sock, F_SETFD, FD_CLOEXEC) == -1)
		return (ext_error(pe, PCAP_ERROR, errno, "fcntl"));
#ifdef SO_NOSIGPIPE
	int on = 1;

	(void)setsockopt(pe->sock, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif

	while (connect(pe->sock, (const struct sockaddr *)addr,
	    sizeof(*addr)) == -1) {
		switch (errno) {

		case EINTR:
			break;

		case EINPROGRESS:
			/* ext_send() waits for the end of it. */
			return (0);

		case EAGAIN:
			/* Linux: the backlog is full. */
			if (ext_now() >= pe->deadline)
				return (ext_error(pe, PCAP_ERROR, 0,
				    "the backend does not answer"));
			(void)poll(NULL, 0, EXT_CONNECT_PERIOD);
			break;

		case ENOENT:
		case ECONNREFUSED:
			return (ext_error(pe, PCAP_ERROR_NO_SUCH_DEVICE, errno,
			    "%s", addr->sun_path));

		case EACCES:
		case EPERM:
			return (ext_error(pe, PCAP_ERROR_PERM_DENIED, errno,
			    "%s", addr->sun_path));

		default:
			return (ext_error(pe, PCAP_ERROR, errno, "%s",
			    addr->sun_path));
		}
	}
	return (0);
}

static int
ext_closed_error(const struct pcap_ext *pe)
{
	return (ext_error(pe, PCAP_ERROR, 0, "%s", pe->failed != NULL ?
	    pe->failed : "the backend closed the connection"));
}

static int
ext_send(struct pcap_ext *pe, const void *buf, size_t len)
{
	const u_char *p = buf;
	int flags = 0;

#ifdef MSG_NOSIGNAL
	flags |= MSG_NOSIGNAL;
#endif
	while (len > 0) {
		ssize_t n = send(pe->sock, p, len, flags);

		if (n >= 0) {
			p += n;
			len -= (size_t)n;
		} else if (errno == EAGAIN || errno == EWOULDBLOCK ||
		    errno == ENOBUFS || errno == ENOTCONN) {
			if (!ext_wait(pe, POLLOUT))
				return (ext_fail(pe,
				    "the backend does not read the requests"));
		} else if (errno != EINTR) {
			/* The backend may have sent the reason. */
			return (0);
		}
	}
	return (0);
}

static ssize_t
ext_recv_segments(struct pcap_ext *pe, void *buf, size_t len)
{
	union {
		struct cmsghdr hdr;	/* for alignment */
		char buf[CMSG_SPACE(PCAP_EXT_NSEGS * sizeof(int))];
	} control;
	struct iovec iov = { .iov_base = buf, .iov_len = len };
	struct msghdr msg;
	struct cmsghdr *cmsg;
	ssize_t n;

	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.buf;
	msg.msg_controllen = sizeof(control.buf);
	n = recvmsg(pe->sock, &msg, 0);
	if (n <= 0)
		return (n);
	cmsg = CMSG_FIRSTHDR(&msg);
	if (cmsg != NULL && cmsg->cmsg_level == SOL_SOCKET &&
	    cmsg->cmsg_type == SCM_RIGHTS) {
		size_t fds_len = cmsg->cmsg_len - CMSG_LEN(0);

		if (fds_len > sizeof(pe->segment_fds))
			fds_len = sizeof(pe->segment_fds);
		memcpy(pe->segment_fds, CMSG_DATA(cmsg), fds_len);
		for (size_t i = 0; i < fds_len / sizeof(int); i++)
			(void)fcntl(pe->segment_fds[i], F_SETFD, FD_CLOEXEC);
	}
	return (n);
}

static uint32_t
ext_recv(struct pcap_ext *pe, void *buf, size_t len)
{
	ssize_t n;

	if (pe->want_segments)
		n = ext_recv_segments(pe, buf, len);
	else
		n = recv(pe->sock, buf, len, 0);
	if (n > 0) {
		pe->want_segments = false;
		return ((uint32_t)n);
	}
	if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK &&
	    errno != EINTR))
		pe->closed = true;
	return (0);
}

static struct ext_msg *
ext_receive(struct pcap_ext *pe)
{
	struct ext_msg *msg;

	if (pe->closed)
		return (NULL);
	if (pe->msg == NULL) {
		pe->hdr_len += ext_recv(pe, (u_char *)&pe->hdr + pe->hdr_len,
		    sizeof(pe->hdr) - pe->hdr_len);
		if (pe->hdr_len < sizeof(pe->hdr))
			return (NULL);
		if (pe->hdr.len > PCAP_EXT_MAX_LEN) {
			(void)ext_fail(pe,
			    "the backend sent a message that is too long");
			return (NULL);
		}
		pe->msg = malloc(sizeof(*pe->msg) + pe->hdr.len);
		if (pe->msg == NULL) {
			(void)ext_fail(pe, "out of memory");
			return (NULL);
		}
		memset(pe->msg, 0, sizeof(*pe->msg));
		pe->msg->hdr = pe->hdr;
	}
	msg = pe->msg;
	if (msg->off < msg->hdr.len) {
		msg->off += ext_recv(pe, msg->data + msg->off,
		    msg->hdr.len - msg->off);
		if (msg->off < msg->hdr.len)
			return (NULL);
	}
	msg->off = 0;
	pe->msg = NULL;
	pe->hdr_len = 0;
	return (msg);
}

static void
ext_copy_payload(void *dst, size_t size, const struct ext_msg *msg)
{
	memset(dst, 0, size);
	memcpy(dst, msg->data, min(size, msg->hdr.len));
}

static bool
ext_packet_is_valid(const struct pcap_ext *pe, const struct pcap_ext_pkt *pkt,
    uint32_t avail)
{
	return (pkt->rec_len >= sizeof(*pkt) &&
	    pkt->rec_len % PCAP_EXT_ALIGN == 0 &&
	    pkt->rec_len <= avail &&
	    pkt->caplen <= pkt->rec_len - sizeof(*pkt) &&
	    pkt->caplen <= pe->conf.snaplen);
}

static int
ext_queue_packets(struct pcap_ext *pe, struct ext_msg *msg)
{
	struct pcap_ext_pkt pkt;
	uint32_t off = 0;

	do {
		uint32_t avail = msg->hdr.len - off;

		if (avail < sizeof(pkt))
			goto invalid;
		memcpy(&pkt, msg->data + off, sizeof(pkt));
		if (!ext_packet_is_valid(pe, &pkt, avail) ||
		    (pkt.flags & PCAP_EXT_PKT_PAD) != 0)
			goto invalid;
		off += pkt.rec_len;
	} while (off < msg->hdr.len);

	pe->queue_len += msg->hdr.len;
	*pe->queue_end = msg;
	pe->queue_end = &msg->next;
	return (0);

invalid:
	free(msg);
	return (ext_fail(pe, "the backend sent an invalid packet"));
}

static struct ext_msg *
ext_get_response(struct pcap_ext *pe, uint16_t type)
{
	for (;;) {
		bool late = ext_now() >= pe->deadline ||
		    pe->queue_len > pe->max_queue_len;
		struct ext_msg *msg = ext_receive(pe);

		if (msg != NULL && msg->hdr.type == type)
			return (msg);
		if (msg != NULL) {
			/* Packets can come before the response. */
			if (msg->hdr.type != PCAP_EXT_PACKETS ||
			    pe->conf.mode != PCAP_EXT_CAP_STREAM) {
				free(msg);
				(void)ext_fail(pe,
				    "the backend sent an unexpected message");
				return (NULL);
			}
			if (ext_queue_packets(pe, msg) != 0)
				return (NULL);
		}
		if (pe->closed) {
			(void)ext_closed_error(pe);
			return (NULL);
		}
		if (late) {
			/* A late response would be taken for the next one. */
			(void)ext_fail(pe, "the backend does not answer");
			return (NULL);
		}
		if (msg == NULL)
			(void)ext_wait(pe, POLLIN);
	}
}

static struct ext_msg *
ext_request(struct pcap_ext *pe, uint16_t type, const void *data, size_t len)
{
	struct pcap_ext_hdr hdr = {
		.len = (uint32_t)len,
		.type = type,
	};

	if (pe->closed) {
		(void)ext_closed_error(pe);
		return (NULL);
	}
	if (ext_send(pe, &hdr, sizeof(hdr)) != 0 ||
	    ext_send(pe, data, len) != 0)
		return (NULL);
	return (ext_get_response(pe, type));
}

static int
ext_request_ok(struct pcap_ext *pe, uint16_t type, const void *data, size_t len,
    struct ext_msg **response)
{
	struct ext_msg *msg = ext_request(pe, type, data, len);
	uint16_t status;
	int ret;

	*response = NULL;
	if (msg == NULL)
		return (PCAP_ERROR);
	status = msg->hdr.status;
	if (status == PCAP_EXT_OK) {
		*response = msg;
		return (0);
	}

	ret = status == PCAP_EXT_NO_SUCH_DEVICE ? PCAP_ERROR_NO_SUCH_DEVICE :
	    status == PCAP_EXT_PERM_DENIED ? PCAP_ERROR_PERM_DENIED :
	    PCAP_ERROR;
	if (msg->hdr.len != 0)
		(void)ext_error(pe, ret, 0, "%.*s",
		    (int)min(msg->hdr.len, PCAP_ERRBUF_SIZE),
		    (const char *)msg->data);
	else
		(void)ext_error(pe, ret, 0,
		    "the backend refused the request (status %u)", status);
	free(msg);
	return (ret);
}

static void
ext_init(struct pcap_ext *pe, const char *name, char *errbuf)
{
	memset(pe, 0, sizeof(*pe));
	pe->name = name;
	pe->errbuf = errbuf;
	pe->sock = -1;
	for (int i = 0; i < PCAP_EXT_NSEGS; i++)
		pe->segment_fds[i] = -1;
	pe->direction = EXT_BOTH_DIRECTIONS;
	pe->queue_end = &pe->queue;
}

static void
ext_close_segment_fds(struct pcap_ext *pe)
{
	for (int i = 0; i < PCAP_EXT_NSEGS; i++) {
		if (pe->segment_fds[i] != -1)
			(void)close(pe->segment_fds[i]);
		pe->segment_fds[i] = -1;
	}
}

static void
ext_free_first_message(struct pcap_ext *pe)
{
	struct ext_msg *msg = pe->queue;

	pe->queue = msg->next;
	if (pe->queue == NULL)
		pe->queue_end = &pe->queue;
	pe->queue_len -= msg->hdr.len;
	free(msg);
}

static void
ext_close(struct pcap_ext *pe)
{
	if (pe->sock != -1)
		(void)close(pe->sock);
	pe->sock = -1;
	pe->closed = true;
	free(pe->msg);
	pe->msg = NULL;
	while (pe->queue != NULL)
		ext_free_first_message(pe);
	free(pe->rings);
	pe->rings = NULL;
	ext_close_segment_fds(pe);
	for (int i = 0; i < PCAP_EXT_NSEGS; i++) {
		if (pe->segments[i] != NULL)
			(void)munmap(pe->segments[i], pe->segment_lens[i]);
		pe->segments[i] = NULL;
	}
}

static int
ext_open(struct pcap_ext *pe, const struct sockaddr_un *addr)
{
	struct pcap_ext_hello hello = {
		.magic = PCAP_EXT_MAGIC,
		.version_min = PCAP_EXT_VERSION,
		.version_max = PCAP_EXT_VERSION,
		.caps = EXT_MODES,
	};
	struct ext_msg *msg;
	int ret;

	ret = ext_connect(pe, addr);
	if (ret != 0)
		return (ret);
	ret = ext_request_ok(pe, PCAP_EXT_HELLO, &hello, sizeof(hello), &msg);
	if (ret != 0)
		return (ret);
	ext_copy_payload(&hello, sizeof(hello), msg);
	free(msg);
	if (hello.magic != PCAP_EXT_MAGIC)
		return (ext_fail(pe, "the backend sent a wrong magic number"));
	if (hello.version_max != PCAP_EXT_VERSION)
		return (ext_fail(pe,
		    "the backend chose a version that libpcap does not have"));
	pe->caps = hello.caps;
	return (0);
}

static int
ext_receive_list(struct pcap_ext *pe)
{
	struct pcap_ext_list list;
	uint32_t count = 0;
	struct ext_msg *msg;
	int ret;

	ret = ext_request_ok(pe, PCAP_EXT_LIST, NULL, 0, &msg);
	if (ret != 0)
		return (ret);
	for (;;) {
		*pe->queue_end = msg;
		pe->queue_end = &msg->next;
		pe->queue_len += msg->hdr.len;
		ext_copy_payload(&list, sizeof(list), msg);
		if (msg->hdr.status != PCAP_EXT_OK ||
		    msg->hdr.len < sizeof(list) ||
		    list.count > (msg->hdr.len - sizeof(list)) /
		    sizeof(struct pcap_ext_dev))
			return (ext_fail(pe,
			    "the backend sent an invalid list of devices"));
		count += list.count;
		if (count > EXT_MAX_DEVICES)
			return (ext_fail(pe,
			    "the backend has too many devices"));
		if (!list.more)
			return (0);
		if (ext_now() >= pe->deadline)
			return (ext_fail(pe,
			    "the backend sends a list that is too long"));
		msg = ext_get_response(pe, PCAP_EXT_LIST);
		if (msg == NULL)
			return (PCAP_ERROR);
	}
}

static int
ext_add_device(pcap_if_list_t *devlistp, const char *backend,
    struct pcap_ext_dev *dev, char *errbuf)
{
	char name[EXT_DEVICE_SIZE];

	if (dev->name[0] == '\0' ||
	    memchr(dev->name, '\0', sizeof(dev->name)) == NULL)
		return (0);
	dev->description[sizeof(dev->description) - 1] = '\0';
	(void)snprintf(name, sizeof(name), "%s:%s", backend, dev->name);
	dev->flags &= PCAP_IF_LOOPBACK | PCAP_IF_UP | PCAP_IF_RUNNING |
	    PCAP_IF_WIRELESS | PCAP_IF_CONNECTION_STATUS |
	    PCAP_IF_NO_CAPTURE;

	return (pcapint_add_dev(devlistp, name, dev->flags | PCAP_IF_NO_INJECT,
	    dev->description[0] != '\0' ? dev->description : NULL, errbuf) ==
	    NULL ? -1 : 0);
}

static int
ext_add_backend(pcap_if_list_t *devlistp, const char *backend, char *errbuf)
{
	char ignored[PCAP_ERRBUF_SIZE];
	struct sockaddr_un addr;
	struct pcap_ext pe;
	int ret = 0;

	if (!ext_find_socket(backend, strlen(backend), &addr))
		return (0);
	ext_init(&pe, backend, ignored);
	pe.deadline = ext_now() + pcapint_ext_settings.list_timeout;

	/* Skip a bad backend */
	if (ext_open(&pe, &addr) == 0 && ext_receive_list(&pe) == 0) {
		while (pe.queue != NULL && ret == 0) {
			const u_char *p = pe.queue->data;
			struct pcap_ext_list list;
			struct pcap_ext_dev dev;

			memcpy(&list, p, sizeof(list));
			p += sizeof(list);
			for (uint32_t i = 0; i < list.count && ret == 0; i++) {
				memcpy(&dev, p, sizeof(dev));
				p += sizeof(dev);
				ret = ext_add_device(devlistp, backend, &dev,
				    errbuf);
			}
			ext_free_first_message(&pe);
		}
	}
	ext_close(&pe);

	return (ret);
}

int
pcapint_ext_findalldevs(pcap_if_list_t *devlistp, char *errbuf)
{
	struct dirent *entry;
	DIR *dir;
	int ret = 0;

	if (!ext_directory_is_safe())
		return (0);
	dir = opendir(pcapint_ext_settings.directory);
	if (dir == NULL)
		return (0);
	while (ret == 0 && (entry = readdir(dir)) != NULL) {
		size_t len = ext_backend_name_len(entry->d_name);

		if (len != 0 && entry->d_name[len] == '\0')
			ret = ext_add_backend(devlistp, entry->d_name, errbuf);
	}
	(void)closedir(dir);

	return (ret);
}

static bool
ext_geometry_is_valid(const struct pcap_ext_started *conf)
{
	const uint64_t ring_len = (uint64_t)conf->ring_offset + conf->ring_size;
	uint64_t max_rec_len;

	max_rec_len = sizeof(struct pcap_ext_pkt) + (uint64_t)conf->snaplen +
	    PCAP_EXT_ALIGN - 1;
	max_rec_len -= max_rec_len % PCAP_EXT_ALIGN;

	return (conf->ring_size <= PCAP_EXT_MAX_RING_SIZE &&
	    conf->ring_size / PCAP_EXT_MIN_RECORDS >= max_rec_len &&
	    (conf->ring_size & (conf->ring_size - 1)) == 0 &&
	    conf->ring_offset >= sizeof(struct pcap_ext_ring) &&
	    conf->ring_offset % PCAP_EXT_ALIGN == 0 &&
	    conf->ring_stride >= ring_len &&
	    conf->ring_stride % PCAP_EXT_ALIGN == 0 &&
	    conf->nrings != 0 && conf->nrings <= EXT_MAX_RINGS &&
	    conf->data_len >= ring_len &&
	    conf->nrings - 1 <= (conf->data_len - ring_len) /
	    conf->ring_stride &&
	    conf->nrings <= conf->index_len / sizeof(struct pcap_ext_index) &&
	    conf->data_len <= SIZE_MAX && conf->index_len <= SIZE_MAX);
}

static int
ext_map_segment(struct pcap_ext *pe, int i, uint64_t len, int prot)
{
	int fd = pe->segment_fds[i];
	int flags = MAP_SHARED;
	struct stat st;
	void *addr;

	if (fd == -1)
		return (ext_fail(pe, "the backend sent no shared memory"));
	if (fstat(fd, &st) == -1)
		return (ext_error(pe, PCAP_ERROR, errno, "fstat"));
	if (st.st_size < 0 || (uint64_t)st.st_size < len)
		return (ext_fail(pe,
		    "the shared memory of the backend is too small"));
#ifdef __linux__
	int seals = fcntl(fd, F_GET_SEALS);

	if (seals == -1 || (seals & F_SEAL_SHRINK) == 0)
		return (ext_fail(pe,
		    "the shared memory of the backend has no F_SEAL_SHRINK"));
#endif
#ifdef MAP_32BIT
	if (pcapint_mmap_32bit)
		flags |= MAP_32BIT;
#endif
	addr = mmap(NULL, (size_t)len, prot, flags, fd, 0);
	if (addr == MAP_FAILED)
		return (ext_error(pe, PCAP_ERROR, errno, "mmap"));
	pe->segments[i] = addr;
	pe->segment_lens[i] = (size_t)len;

	return (0);
}

static int
ext_map_rings(struct pcap_ext *pe)
{
	const struct pcap_ext_started *conf = &pe->conf;

	if (!ext_geometry_is_valid(conf))
		return (ext_fail(pe, "the backend sent invalid parameters"));
	if (ext_map_segment(pe, PCAP_EXT_SEG_PACKETS, conf->data_len,
	    PROT_READ) != 0 ||
	    ext_map_segment(pe, PCAP_EXT_SEG_INDEX, conf->index_len,
	    PROT_READ | PROT_WRITE) != 0)
		return (PCAP_ERROR);
	pe->rings = calloc(conf->nrings, sizeof(*pe->rings));
	if (pe->rings == NULL)
		return (ext_error(pe, PCAP_ERROR, errno, "calloc"));
	for (uint32_t i = 0; i < conf->nrings; i++) {
		struct ext_ring *ring = &pe->rings[i];
		const u_char *start = pe->segments[PCAP_EXT_SEG_PACKETS];

		start += i * conf->ring_stride;
		ring->hdr = (const struct pcap_ext_ring *)start;
		ring->index = pe->segments[PCAP_EXT_SEG_INDEX];
		ring->index += i;
		ring->records = start + conf->ring_offset;
		/* 0, except to test what happens at 2^32. */
		ring->tail = LOAD_ACQUIRE(&ring->index->tail);
		ring->head = ring->tail;
		ring->released = ring->tail;
	}

	return (0);
}

static int
ext_ring_peek(struct pcap_ext *pe, struct ext_ring *ring)
{
	const uint32_t pad_len = offsetof(struct pcap_ext_pkt, caplen);

	while (!ring->ready && ring->tail != ring->head) {
		uint32_t pos = ring->tail & (pe->conf.ring_size - 1);
		uint32_t avail = ring->head - ring->tail;
		const u_char *rec = ring->records + pos;

		if (avail > pe->conf.ring_size)
			goto invalid;
		avail = min(avail, pe->conf.ring_size - pos);
		if (avail < pad_len)
			goto invalid;
		memcpy(&ring->pkt, rec, pad_len);
		if ((ring->pkt.flags & PCAP_EXT_PKT_PAD) != 0) {
			if (ring->pkt.rec_len < pad_len ||
			    ring->pkt.rec_len % PCAP_EXT_ALIGN != 0 ||
			    ring->pkt.rec_len > avail)
				goto invalid;
			ring->tail += ring->pkt.rec_len;
			continue;
		}
		if (avail < sizeof(ring->pkt))
			goto invalid;
		memcpy((u_char *)&ring->pkt + pad_len, rec + pad_len,
		    sizeof(ring->pkt) - pad_len);
		if (!ext_packet_is_valid(pe, &ring->pkt, avail))
			goto invalid;
		ring->data = rec + sizeof(ring->pkt);
		ring->ready = true;
	}

	return (0);

invalid:
	return (ext_fail(pe, "the backend sent an invalid packet"));
}

static void
ext_ring_release(struct ext_ring *ring)
{
	if (ring->released != ring->tail) {
		STORE_RELEASE(&ring->index->tail, ring->tail);
		ring->released = ring->tail;
	}
}

static int
ext_deliver(pcap_t *p, const struct pcap_ext_pkt *pkt, const u_char *data,
    bool filter, pcap_handler callback, u_char *user)
{
	const struct pcap_ext *pe = p->priv;
	int64_t sec = pkt->ts_ns / EXT_NSEC_PER_SEC;
	int32_t nsec = (int32_t)(pkt->ts_ns % EXT_NSEC_PER_SEC);
	struct pcap_pkthdr h;

	h.len = pkt->len;
	h.caplen = min(pkt->caplen, (bpf_u_int32)p->snapshot);
	if (filter) {
		if (pe->direction != EXT_BOTH_DIRECTIONS &&
		    (pkt->flags & pe->direction) == 0)
			return (0);
		if (p->fcode.bf_insns != NULL) {
			u_int snaplen = pcapint_filter(p->fcode.bf_insns,
			    p->fcode.bf_len, data, h.len, h.caplen);

			if (snaplen == 0)
				return (0);
			h.caplen = min(h.caplen, snaplen);
		}
	}

	if (nsec < 0) {
		nsec += EXT_NSEC_PER_SEC;
		sec--;
	}
	h.ts.tv_sec = (time_t)sec;
	if (p->opt.tstamp_precision == PCAP_TSTAMP_PRECISION_NANO)
		h.ts.tv_usec = nsec;
	else
		h.ts.tv_usec = nsec / EXT_NSEC_PER_USEC;
	callback(user, &h, data);

	return (1);
}

/* "*found" is true if there was any packet, even if none passed the filter. */
static int
ext_read_rings(pcap_t *p, int cnt, pcap_handler callback, u_char *user,
    bool *found)
{
	struct pcap_ext *pe = p->priv;
	const uint32_t nrings = pe->conf.nrings;
	int n = 0;

	/* it takes the cache line away from the worker, so do it rarely */
	for (uint32_t i = 0; i < nrings; i++) {
		struct ext_ring *ring = &pe->rings[i];

		if (ring->tail == ring->head)
			ring->head = LOAD_ACQUIRE(&ring->hdr->head);
	}

	while (n < cnt && !p->break_loop) {
		struct ext_ring *oldest = NULL;
		bool filter;

		for (uint32_t i = 0; i < nrings; i++) {
			struct ext_ring *ring = &pe->rings[i];

			if (ext_ring_peek(pe, ring) != 0)
				return (PCAP_ERROR);
			if (ring->ready && (oldest == NULL ||
			    ring->pkt.ts_ns < oldest->pkt.ts_ns))
				oldest = ring;
		}
		if (oldest == NULL) {
			for (uint32_t i = 0; i < nrings; i++)
				ext_ring_release(&pe->rings[i]);
			break;
		}
		*found = true;

		/* pcap_next() needs the packet below, so do not release it */
		if (oldest->tail - oldest->released >=
		    pe->conf.ring_size / EXT_RELEASE_FRACTION)
			ext_ring_release(oldest);

		if (oldest->old_filter &&
		    (int32_t)(oldest->tail - oldest->old_filter_end) >= 0)
			oldest->old_filter = false;
		filter = pe->filter_here || oldest->old_filter;
		oldest->tail += oldest->pkt.rec_len;
		oldest->ready = false;
		n += ext_deliver(p, &oldest->pkt, oldest->data, filter,
		    callback, user);
	}

	return (n);
}

static int
ext_read_stream(pcap_t *p, int cnt, pcap_handler callback, u_char *user,
    bool *found)
{
	struct pcap_ext *pe = p->priv;
	int n = 0;

	while (n < cnt && !p->break_loop) {
		struct ext_msg *msg = pe->queue;
		struct pcap_ext_pkt pkt;
		const u_char *data;

		if (msg != NULL && msg->off == msg->hdr.len) {
			ext_free_first_message(pe);
			msg = pe->queue;
		}
		if (msg == NULL) {
			if (*found)
				break;
			msg = ext_receive(pe);
			if (pe->failed != NULL)
				return (PCAP_ERROR);
			if (msg == NULL)
				break;
			if (msg->hdr.type != PCAP_EXT_PACKETS) {
				free(msg);
				return (ext_fail(pe,
				    "the backend sent an unexpected message"));
			}
			if (ext_queue_packets(pe, msg) != 0)
				return (PCAP_ERROR);
		}
		*found = true;
		memcpy(&pkt, msg->data + msg->off, sizeof(pkt));
		data = msg->data + msg->off + sizeof(pkt);
		msg->off += pkt.rec_len;
		n += ext_deliver(p, &pkt, data,
		    pe->filter_here || msg->old_filter != 0, callback, user);
	}

	return (n);
}

static void
ext_update_select_timeout(pcap_t *p)
{
	const struct pcap_ext *pe = p->priv;

	if (pe->conf.mode == PCAP_EXT_CAP_STREAM) {
		bool empty = pe->queue == NULL ||
		    (pe->queue->off == pe->queue->hdr.len &&
		    pe->queue->next == NULL);

		/* select() does not know about the packets in the queue. */
		p->required_select_timeout = empty ? NULL : &ext_select_timeout;
	}
}

static int
ext_check_end(struct pcap_ext *pe)
{
	struct ext_msg *msg = ext_receive(pe);

	if (pe->failed != NULL)
		return (PCAP_ERROR);
	if (msg != NULL) {
		free(msg);
		return (ext_fail(pe, "the backend sent an unexpected message"));
	}

	return (0);
}

static int
ext_read_packets(pcap_t *p, int cnt, pcap_handler callback, u_char *user)
{
	struct pcap_ext *pe = p->priv;
	const bool ring = pe->conf.mode == PCAP_EXT_CAP_RING;
	uint32_t pause_us = EXT_PAUSE_MIN;
	uint64_t now, end = 0;

	for (;;) {
		bool closed = pe->closed;
		bool found = false;
		int n;

		if (p->break_loop) {
			p->break_loop = 0;
			return (PCAP_ERROR_BREAK);
		}
		if (pe->failed != NULL)
			return (ext_closed_error(pe));
		n = ring ? ext_read_rings(p, cnt, callback, user, &found) :
		    ext_read_stream(p, cnt, callback, user, &found);
		if (n != 0)
			return (n);

		if (!found) {
			/* Nothing was left when the connection closed. */
			if (closed)
				return (ext_closed_error(pe));
			if (ring && ext_check_end(pe) != 0)
				return (PCAP_ERROR);
			if (pe->closed)
				continue;
		}
		if (pe->nonblock)
			return (0);
		now = ext_now();
		if (p->opt.timeout > 0) {
			if (end == 0)
				end = now + (uint64_t)p->opt.timeout;
			if (now >= end)
				return (0);
		}
		if (found) {
			pause_us = EXT_PAUSE_MIN;
		} else if (ring) {
			struct timespec ts = {
				.tv_nsec = (long)pause_us * EXT_NSEC_PER_USEC,
			};

			(void)nanosleep(&ts, NULL);
			pause_us = min(2 * pause_us, EXT_PAUSE_MAX);
		} else {
			pe->deadline = now + EXT_BREAK_LOOP_PERIOD;
			if (end != 0)
				pe->deadline = min(pe->deadline, end);
			(void)ext_wait(pe, POLLIN);
		}
	}
}

static int
ext_read(pcap_t *p, int cnt, pcap_handler callback, u_char *user)
{
	int ret;

	/* The number of packets is returned in an int. */
	if (PACKET_COUNT_IS_UNLIMITED(cnt))
		cnt = INT_MAX;
	ret = ext_read_packets(p, cnt, callback, user);
	ext_update_select_timeout(p);

	return (ret);
}

static int
ext_send_filter(struct pcap_ext *pe, uint32_t direction,
    const struct bpf_program *program, bool *accepted)
{
	struct pcap_ext_filter filter = { .direction = direction };
	size_t len = sizeof(filter);
	struct ext_msg *msg;
	u_char *buf;

	if (program != NULL && program->bf_insns != NULL)
		filter.ninsns = program->bf_len;
	if (filter.ninsns > (PCAP_EXT_MAX_LEN - sizeof(filter)) /
	    sizeof(struct pcap_ext_insn)) {
		*accepted = false;
		return (0);
	}
	len += filter.ninsns * sizeof(struct pcap_ext_insn);
	buf = malloc(len);
	if (buf == NULL)
		return (ext_error(pe, PCAP_ERROR, errno, "malloc"));
	memcpy(buf, &filter, sizeof(filter));
	for (uint32_t i = 0; i < filter.ninsns; i++) {
		const struct bpf_insn *from = &program->bf_insns[i];
		struct pcap_ext_insn to = {
			.code = from->code,
			.jt = from->jt,
			.jf = from->jf,
			.k = from->k,
		};

		memcpy(buf + sizeof(filter) + i * sizeof(to), &to, sizeof(to));
	}
	pe->deadline = ext_now() + pcapint_ext_settings.response_timeout;
	msg = ext_request(pe, PCAP_EXT_FILTER, buf, len);
	free(buf);
	if (msg == NULL)
		return (PCAP_ERROR);
	*accepted = msg->hdr.status == PCAP_EXT_OK;
	free(msg);

	return (0);
}

static int
ext_update_filter(pcap_t *p)
{
	struct pcap_ext *pe = p->priv;
	bool accepted = false;
	int ret = 0;

	/* Unless the backend accepts to do it. */
	pe->filter_here = true;
	if (pe->caps & PCAP_EXT_CAP_FILTER) {
		ret = ext_send_filter(pe, pe->direction, &p->fcode, &accepted);
		if (ret == 0 && accepted) {
			/* These were captured with the previous filter. */
			for (uint32_t i = 0; pe->rings != NULL &&
			    i < pe->conf.nrings; i++) {
				struct ext_ring *ring = &pe->rings[i];

				ring->head = LOAD_ACQUIRE(&ring->hdr->head);
				ring->old_filter = true;
				ring->old_filter_end = ring->head;
			}
			for (struct ext_msg *msg = pe->queue; msg != NULL;
			    msg = msg->next)
				msg->old_filter = 1;
			pe->filter_here = false;
		} else if (ret == 0) {
			/*
			 * The previous filter can reject what the new one
			 * accepts.
			 */
			ret = ext_send_filter(pe, EXT_BOTH_DIRECTIONS, NULL,
			    &accepted);
			if (ret == 0 && !accepted)
				ret = ext_fail(pe,
				    "the backend refused an empty filter");
		}
	}
	ext_update_select_timeout(p);

	return (ret);
}

static int
ext_setfilter(pcap_t *p, struct bpf_program *program)
{
	if (pcapint_install_bpf_program(p, program) == -1)
		return (PCAP_ERROR);
	return (ext_update_filter(p));
}

static int
ext_setdirection(pcap_t *p, pcap_direction_t d)
{
	struct pcap_ext *pe = p->priv;

	switch (d) {

	case PCAP_D_IN:
		pe->direction = PCAP_EXT_PKT_IN;
		break;

	case PCAP_D_OUT:
		pe->direction = PCAP_EXT_PKT_OUT;
		break;

	default:
		pe->direction = EXT_BOTH_DIRECTIONS;
		break;
	}

	return (ext_update_filter(p));
}

static int
ext_stats(pcap_t *p, struct pcap_stat *ps)
{
	struct pcap_ext *pe = p->priv;
	struct pcap_ext_stats stats = { 0, 0 };
	struct ext_msg *msg;
	int ret;

	if (pe->conf.mode == PCAP_EXT_CAP_RING) {
		/*
		 * Only the low 32 bits are used.  "dropped" is read first, so
		 * that it never exceeds "accepted".
		 */
		for (uint32_t i = 0; i < pe->conf.nrings; i++) {
			const volatile struct pcap_ext_ring *hdr =
			    pe->rings[i].hdr;

			stats.dropped += hdr->dropped;
			stats.accepted += hdr->accepted;
		}
	} else {
		pe->deadline = ext_now() +
		    pcapint_ext_settings.response_timeout;
		ret = ext_request_ok(pe, PCAP_EXT_STATS, NULL, 0, &msg);
		ext_update_select_timeout(p);
		if (ret != 0)
			return (PCAP_ERROR);
		ext_copy_payload(&stats, sizeof(stats), msg);
		free(msg);
	}
	ps->ps_recv = (u_int)stats.accepted;
	ps->ps_drop = (u_int)stats.dropped;
	ps->ps_ifdrop = 0;

	return (0);
}

static int
ext_inject(pcap_t *p, const void *buf _U_, int size _U_)
{
	return (ext_error(p->priv, PCAP_ERROR, 0,
	    "packet injection is not supported on this device"));
}

static int
ext_getnonblock(pcap_t *p)
{
	const struct pcap_ext *pe = p->priv;

	return (pe->nonblock);
}

static int
ext_setnonblock(pcap_t *p, int nonblock)
{
	struct pcap_ext *pe = p->priv;

	pe->nonblock = nonblock != 0;
	return (0);
}

static void
ext_cleanup(pcap_t *p)
{
	ext_close(p->priv);
	pcapint_cleanup_live_common(p);
}

static int
ext_start(pcap_t *p)
{
	struct pcap_ext *pe = p->priv;
	const char *device = strchr(p->opt.device, ':');
	struct pcap_ext_start start = {
		.snaplen = (uint32_t)p->snapshot,
		.buffer_size = p->opt.buffer_size,
		.flags = p->opt.promisc ? PCAP_EXT_START_PROMISC : 0,
	};
	struct sockaddr_un addr;
	struct ext_msg *msg;
	int ret;

	if (!ext_find_socket_of_device(p->opt.device, &addr))
		return (ext_error(pe, PCAP_ERROR_NO_SUCH_DEVICE, 0,
		    "there is no such backend any more"));
	if (pcapint_strlcpy(start.name, device + 1, sizeof(start.name)) >=
	    sizeof(start.name))
		return (ext_error(pe, PCAP_ERROR_NO_SUCH_DEVICE, 0,
		    "the name is too long"));

	pe->deadline = ext_now() + pcapint_ext_settings.response_timeout;
	ret = ext_open(pe, &addr);
	if (ret != 0)
		return (ret);
	pe->want_segments = true;
	pe->deadline = ext_now() + pcapint_ext_settings.response_timeout;
	ret = ext_request_ok(pe, PCAP_EXT_START, &start, sizeof(start), &msg);
	if (ret != 0)
		return (ret);
	ext_copy_payload(&pe->conf, sizeof(pe->conf), msg);
	free(msg);

	if (pe->conf.snaplen == 0 || pe->conf.linktype > UINT16_MAX)
		return (ext_fail(pe, "the backend sent invalid parameters"));
	if ((pe->conf.mode & EXT_MODES) == 0 ||
	    (pe->conf.mode != PCAP_EXT_CAP_RING &&
	    pe->conf.mode != PCAP_EXT_CAP_STREAM))
		return (ext_fail(pe,
		    "the backend chose a mode that libpcap does not have"));
	if (pe->conf.mode == PCAP_EXT_CAP_RING)
		return (ext_map_rings(pe));

	return (0);
}

static int
ext_activate(pcap_t *p)
{
	struct pcap_ext *pe = p->priv;
	int ret;

	if (p->opt.rfmon)
		return (PCAP_ERROR_RFMON_NOTSUP);

	if (p->snapshot <= 0 || p->snapshot > MAXIMUM_SNAPLEN)
		p->snapshot = MAXIMUM_SNAPLEN;

	ext_init(pe, p->opt.device, p->errbuf);
	/* What the backend can have buffered before its response. */
	pe->max_queue_len = max(EXT_MAX_QUEUE_LEN, p->opt.buffer_size);
	ret = ext_start(p);
	if (ret != 0) {
		ext_cleanup(p);
		return (ret);
	}
	ext_close_segment_fds(pe);

	p->snapshot = (int)min((uint32_t)p->snapshot, pe->conf.snaplen);
	p->linktype = linktype_to_dlt((int)pe->conf.linktype);
	if (pe->conf.mode == PCAP_EXT_CAP_STREAM)
		p->selectable_fd = pe->sock;
	else
		p->required_select_timeout = &ext_select_timeout;

	p->read_op = ext_read;
	p->inject_op = ext_inject;
	p->setfilter_op = ext_setfilter;
	p->setdirection_op = ext_setdirection;
	p->set_datalink_op = NULL;	/* can't change data link type */
	p->getnonblock_op = ext_getnonblock;
	p->setnonblock_op = ext_setnonblock;
	p->stats_op = ext_stats;
	p->cleanup_op = ext_cleanup;

	return (0);
}

pcap_t *
pcapint_ext_create(const char *device, char *ebuf, int *is_ours)
{
	static const u_int precisions[] = {
		PCAP_TSTAMP_PRECISION_MICRO, PCAP_TSTAMP_PRECISION_NANO
	};
	pcap_t *p;

	*is_ours = pcapint_ext_is_device(device);
	if (! *is_ours)
		return (NULL);

	p = PCAP_CREATE_COMMON(ebuf, struct pcap_ext);
	if (p == NULL)
		return (NULL);
	p->activate_op = ext_activate;

	p->tstamp_precision_list = malloc(sizeof(precisions));
	if (p->tstamp_precision_list == NULL) {
		pcapint_fmt_errmsg_for_errno(ebuf, PCAP_ERRBUF_SIZE,
		    errno, "malloc");
		pcap_close(p);
		return (NULL);
	}
	memcpy(p->tstamp_precision_list, precisions, sizeof(precisions));
	p->tstamp_precision_count = sizeof(precisions) / sizeof(precisions[0]);

	return (p);
}

int
pcapint_ext_is_device(const char *device)
{
	struct sockaddr_un addr;

	return (ext_find_socket_of_device(device, &addr));
}
