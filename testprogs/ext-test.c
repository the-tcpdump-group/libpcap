/*
 * Copyright (c) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/* Tests of pcap-ext.c with ext-backend.c, see doc/README.ext.md. */

#include <config.h>

#include "ftmacros.h"

#include <sys/types.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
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
#include "pcap-int.h"
#include "pcap-ext.h"
#include "portability-exec.h"
#include "test-util.h"

/* Do not compile if the layout depends on the compiler. */
#define CHECK_SIZE(type, size) \
	typedef char size_of_##type[sizeof(struct type) == (size) ? 1 : -1]

CHECK_SIZE(pcap_ext_hdr, 8);
CHECK_SIZE(pcap_ext_hello, 16);
CHECK_SIZE(pcap_ext_list, 8);
CHECK_SIZE(pcap_ext_dev, 200);
CHECK_SIZE(pcap_ext_start, 80);
CHECK_SIZE(pcap_ext_started, 48);
CHECK_SIZE(pcap_ext_insn, 8);
CHECK_SIZE(pcap_ext_filter, 8);
CHECK_SIZE(pcap_ext_stats, 16);
CHECK_SIZE(pcap_ext_pkt, 32);
CHECK_SIZE(pcap_ext_ring, 128);
CHECK_SIZE(pcap_ext_index, 128);

#define CHECK(cond) \
	do { \
		if (!(cond)) \
			error(EX_SOFTWARE, "%s:%d: failed: %s%s", __FILE__, \
			    __LINE__, #cond, failure_hint); \
	} while (0)

#define NELEMS(array)	(sizeof(array) / sizeof((array)[0]))

#define STRINGIFY(x)	#x
#define STR(x)		STRINGIFY(x)

/* Only for a test that fails, be patient */
#define PATIENCE_MS		20000

#define HANG_MS			1000
#define TIMEOUT_MS		100
#define LONG_TIMEOUT_MS		1000
#define IDLE_MS			50
#define PAUSE_MS		1

/* When the backend ends the capture. */
#define CAPTURE_MS		200
#define SHORT_CAPTURE_MS	30

#define FEW_PACKETS		10
#define KNOWN_PACKETS		300
#define NEXT_PACKETS		10000
#define TOO_MANY_PACKETS	40000	/* for the rings and the socket */
#define MAX_MISSING		100000
#define BATCH			64

/* For each filter of the live tests. */
#define PHASE_MS		50
#define PHASE_PACKETS		100

#define SMALL_BUFFER		100000
#define WRAP_POSITION		4292870144	/* 2 MiB before 2^32 */

#define LARGE_LEN		1000
#define SMALL_LEN		200
#define TRUNCATED_LEN		40

#define DEVICE_FLAGS	(PCAP_IF_UP | PCAP_IF_RUNNING | PCAP_IF_NO_INJECT)

#define MAX_BACKENDS		3
#define COMMAND_SIZE		1024
#define OPTIONS_SIZE		64
#define SOCKET_PATH_SIZE	sizeof(((struct sockaddr_un *)0)->sun_path)
#define SOCKET_NAME_SIZE	32	/* "/ext-test.<pid>/<backend>" */

/* The random choices of the stress test. */
#define DEFAULT_SECONDS		2
#define DEFAULT_CAPTURES	3
#define MAX_CAPTURES		16
#define MAX_STEPS		200
#define DISPATCH_WEIGHT		3	/* 1 for the other steps */
#define MAX_SLEEP_MS		5
#define MAX_TIMEOUT_MS		20
#define LIST_RATIO		50	/* captures for each list of devices */

static const char *backend_command = "./ext-backend";
static bool stream = false;
static bool verbose = false;
static const char *fault = "none";
static unsigned stress_seconds = DEFAULT_SECONDS;
static unsigned stress_captures = DEFAULT_CAPTURES;
static uint64_t seed;

static char failure_hint[PCAP_ERRBUF_SIZE];

struct backend {
	struct sockaddr_un addr;
	pid_t pid;
	int input;		/* the backend exits when this is closed */
};

static char directory[SOCKET_PATH_SIZE];
static struct backend backends[MAX_BACKENDS];
static size_t nbackends;

static uint64_t
now_ms(void)
{
	return (test_now_ns() / TEST_NSEC_PER_MSEC);
}

static void
sleep_ms(unsigned ms)
{
	struct timespec ts = {
		.tv_sec = ms / TEST_MSEC_PER_SEC,
		.tv_nsec = (ms % TEST_MSEC_PER_SEC) * TEST_NSEC_PER_MSEC,
	};

	(void)nanosleep(&ts, NULL);
}

static bool
is_class_2(uint32_t worker _U_, uint64_t seq)
{
	return (seq % TEST_CLASSES == 2);
}

static bool
is_worker_1(uint32_t worker, uint64_t seq _U_)
{
	return (worker == 1);
}

static bool
is_large(uint32_t worker, uint64_t seq)
{
	return (test_packet_len(worker, seq) >= LARGE_LEN);
}

static bool
is_small_and_even(uint32_t worker, uint64_t seq)
{
	return (test_packet_len(worker, seq) <= SMALL_LEN && seq % 2 == 0);
}

static bool
is_any(uint32_t worker _U_, uint64_t seq _U_)
{
	return (true);
}

static bool
is_none(uint32_t worker _U_, uint64_t seq _U_)
{
	return (false);
}

struct filter {
	const char *expr;
	bool (*accepts)(uint32_t worker, uint64_t seq);
	bpf_u_int32 snaplen;
	struct bpf_program program;
};

static struct bpf_insn truncate_insns[] = {
	BPF_STMT(BPF_RET | BPF_K, TRUNCATED_LEN),
};

static struct filter filters[] = {
	{ .expr = "ether[" STR(TEST_CLASS_OFFSET) "] = 2",
	    .accepts = is_class_2 },
	{ .expr = "ether[" STR(TEST_WORKER_OFFSET) "] = 1",
	    .accepts = is_worker_1 },
	{ .expr = "greater " STR(LARGE_LEN), .accepts = is_large },
	{ .expr = "less " STR(SMALL_LEN) " and "
	    "ether[" STR(TEST_SEQ_OFFSET + TEST_SEQ_LEN - 1) "] & 1 = 0",
	    .accepts = is_small_and_even },
	{ .expr = "ether proto " STR(TEST_ETHERTYPE) " and "
	    "ether src 02:00:00:00:01:00", .accepts = is_any },
	{ .accepts = is_any, .snaplen = TRUNCATED_LEN,
	    .program = { .bf_len = NELEMS(truncate_insns),
	    .bf_insns = truncate_insns } },
	{ .expr = "ip or arp", .accepts = is_none },
};

#define FILTER_CLASS_2	(&filters[0])
#define FILTER_NONE	(&filters[NELEMS(filters) - 1])

static void
compile_filters(void)
{
	pcap_t *p = pcap_open_dead(DLT_EN10MB, MAXIMUM_SNAPLEN);

	CHECK(p != NULL);
	for (size_t i = 0; i < NELEMS(filters); i++) {
		struct filter *filter = &filters[i];

		if (filter->expr == NULL)
			continue;
		if (pcap_compile(p, &filter->program, filter->expr, 1,
		    PCAP_NETMASK_UNKNOWN) != 0)
			error(EX_SOFTWARE, "%s: %s", filter->expr,
			    pcap_geterr(p));
		filter->snaplen = MAXIMUM_SNAPLEN;
	}
	pcap_close(p);
}

/* Also called by a signal handler. */
static void
clean_up(void)
{
	for (size_t i = 0; i < nbackends; i++)
		(void)unlink(backends[i].addr.sun_path);
	if (directory[0] != '\0')
		(void)rmdir(directory);
}

static void
on_signal(int sig)
{
	clean_up();
	(void)signal(sig, SIG_DFL);
	(void)raise(sig);
}

static void
create_directory(void)
{
	const char *tmpdir = getenv("TMPDIR");

	if (tmpdir == NULL || tmpdir[0] == '\0' ||
	    strlen(tmpdir) + SOCKET_NAME_SIZE > sizeof(directory))
		tmpdir = "/tmp";
	(void)snprintf(directory, sizeof(directory), "%s/ext-test.%ld", tmpdir,
	    (long)getpid());
	if (mkdir(directory, 0700) == -1) {
		char path[sizeof(directory)];

		(void)strcpy(path, directory);
		directory[0] = '\0';
		error(EX_CANTCREAT, "%s: %s", path, pcap_strerror(errno));
	}
	if (atexit(clean_up) != 0)
		error(EX_OSERR, "atexit failed");
	(void)signal(SIGHUP, on_signal);
	(void)signal(SIGINT, on_signal);
	(void)signal(SIGTERM, on_signal);
	pcapint_ext_settings.directory = directory;
	pcapint_ext_settings.directory_owner = geteuid();
}

static void
wait_backend(const struct backend *b)
{
	const uint64_t end = now_ms() + PATIENCE_MS;

	for (;;) {
		int sock = socket(AF_UNIX, SOCK_STREAM, 0);
		int status;

		CHECK(sock != -1);
		status = connect(sock, (const struct sockaddr *)&b->addr,
		    sizeof(b->addr));
		(void)close(sock);
		if (status == 0)
			return;
		if (waitpid(b->pid, &status, WNOHANG) != 0)
			error(EX_UNAVAILABLE, "the backend does not start");
		CHECK(now_ms() < end);
		sleep_ms(PAUSE_MS);
	}
}

static void
start_backend(const char *name, const char *options)
{
	enum { READ_END, WRITE_END, NENDS };
	struct backend *b = &backends[nbackends];
	char command[COMMAND_SIZE];
	int fds[NENDS];

	CHECK(nbackends < MAX_BACKENDS);
	memset(b, 0, sizeof(*b));
	b->addr.sun_family = AF_UNIX;
	CHECK(snprintf(b->addr.sun_path, sizeof(b->addr.sun_path), "%s/%s",
	    directory, name) < (int)sizeof(b->addr.sun_path));
	CHECK(snprintf(command, sizeof(command), "exec %s -m %s %s \"$1\"",
	    backend_command, stream ? "stream" : "ring", options) <
	    (int)sizeof(command));
	CHECK(pipe(fds) == 0);
	CHECK(fcntl(fds[WRITE_END], F_SETFD, FD_CLOEXEC) == 0);
	b->input = fds[WRITE_END];
	b->pid = fork();
	CHECK(b->pid != -1);
	if (b->pid == 0) {
		if (fds[READ_END] != STDIN_FILENO) {
			(void)dup2(fds[READ_END], STDIN_FILENO);
			(void)close(fds[READ_END]);
		}
		(void)execl("/bin/sh", "sh", "-c", command, "sh",
		    b->addr.sun_path, (char *)NULL);
		_exit(EX_UNAVAILABLE);
	}
	(void)close(fds[READ_END]);
	nbackends++;
	wait_backend(b);
}

static void
stop_backends(void)
{
	while (nbackends > 0) {
		struct backend *b = &backends[nbackends - 1];
		int status;

		(void)close(b->input);
		while (waitpid(b->pid, &status, 0) == -1)
			CHECK(errno == EINTR);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != EX_OK)
			error(EX_SOFTWARE, "the backend failed (0x%x)%s",
			    (unsigned)status, failure_hint);
		nbackends--;
	}
}

struct params {
	int snaplen;		/* 0: default */
	int buffer_size;	/* 0: default */
	int timeout;
	int precision;
	bool nonblock;
};

struct reader {
	pcap_t *p;
	bpf_u_int32 snaplen;
	int precision;

	const struct filter *filter;
	pcap_direction_t direction;
	int64_t filter_ts;
	int64_t epoch_ns;

	uint64_t count;
	uint64_t missing;	/* at least */
	uint64_t last_seq[TEST_WORKERS];
	int64_t last_ts[TEST_WORKERS];

	uint64_t next;
	bool can_drop;
	uint64_t break_at;
};

static bool
accepts(const struct reader *r, uint32_t worker, uint64_t seq)
{
	if (r->direction != PCAP_D_INOUT &&
	    (r->direction == PCAP_D_OUT) != test_packet_is_out(seq))
		return (false);
	return (r->filter == NULL || r->filter->accepts(worker, seq));
}

static void
check_packet(struct reader *r, const struct pcap_pkthdr *h, const u_char *data,
    uint32_t *worker, uint64_t *seq)
{
	bpf_u_int32 caplen = min(h->len, r->snaplen);
	int64_t ts = h->ts.tv_usec;
	uint32_t i;

	if (r->filter != NULL)
		caplen = min(caplen, r->filter->snaplen);
	if (r->precision == PCAP_TSTAMP_PRECISION_MICRO)
		ts *= TEST_NSEC_PER_USEC;
	CHECK(ts >= 0 && ts < TEST_NSEC_PER_SEC);
	ts += (int64_t)h->ts.tv_sec * TEST_NSEC_PER_SEC;

	CHECK(ts < r->filter_ts ? h->caplen <= caplen : h->caplen == caplen);
	CHECK(test_packet_read(data, h->caplen, worker, seq));
	i = *worker;
	CHECK(i < TEST_WORKERS);
	CHECK(h->len == test_packet_len(i, *seq));
	CHECK(accepts(r, i, *seq));

	/* Between workers, the order is only best effort */
	if (ts < r->last_ts[i] || *seq <= r->last_seq[i])
		error(EX_SOFTWARE, "worker %u: packet %llu (%lld ns) comes "
		    "after packet %llu (%lld ns)%s", i,
		    (unsigned long long)*seq, (long long)ts,
		    (unsigned long long)r->last_seq[i],
		    (long long)r->last_ts[i], failure_hint);

	/* Count the missing packets, unless there are too many */
	if (r->last_seq[i] != 0 && r->last_ts[i] >= r->filter_ts &&
	    *seq - r->last_seq[i] < MAX_MISSING) {
		for (uint64_t s = r->last_seq[i] + 1; s < *seq; s++) {
			if (accepts(r, i, s))
				r->missing++;
		}
	}
	r->last_seq[i] = *seq;
	r->last_ts[i] = ts;
	r->count++;
	if (r->count == r->break_at)
		pcap_breakloop(r->p);
}

static void
on_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *data)
{
	uint32_t worker;
	uint64_t seq;

	check_packet((struct reader *)user, h, data, &worker, &seq);
}

static void
on_known_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *data)
{
	struct reader *r = (struct reader *)user;
	uint32_t worker;
	uint64_t seq, n;
	int64_t ts;

	check_packet(r, h, data, &worker, &seq);
	n = (seq - 1) * TEST_WORKERS + worker;
	ts = TEST_FIRST_TS_NS + (int64_t)n * TEST_PERIOD_NS;
	CHECK(h->ts.tv_sec == ts / TEST_NSEC_PER_SEC);
	ts %= TEST_NSEC_PER_SEC;
	if (r->precision == PCAP_TSTAMP_PRECISION_MICRO)
		ts /= TEST_NSEC_PER_USEC;
	CHECK(h->ts.tv_usec == ts);

	while (!accepts(r, (uint32_t)(r->next % TEST_WORKERS),
	    r->next / TEST_WORKERS + 1))
		r->next++;
	CHECK(r->can_drop ? n >= r->next : n == r->next);
	r->next = n + 1;
}

static pcap_t *
create_capture(const char *device, const struct params *params)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *p = pcap_create(device, errbuf);

	if (p == NULL)
		error(EX_SOFTWARE, "%s: %s", device, errbuf);
	if (params->snaplen != 0)
		CHECK(pcap_set_snaplen(p, params->snaplen) == 0);
	if (params->buffer_size != 0)
		CHECK(pcap_set_buffer_size(p, params->buffer_size) == 0);
	CHECK(pcap_set_timeout(p, params->timeout) == 0);
	CHECK(pcap_set_tstamp_precision(p, params->precision) == 0);
	if (params->nonblock)
		CHECK(pcap_setnonblock(p, 1, errbuf) == 0);
	return (p);
}

static void
open_reader(struct reader *r, const char *device, const struct params *params)
{
	char errbuf[PCAP_ERRBUF_SIZE];

	memset(r, 0, sizeof(*r));
	r->direction = PCAP_D_INOUT;
	r->precision = params->precision;
	r->snaplen = TEST_SNAPLEN;
	if (params->snaplen > 0 && params->snaplen < TEST_SNAPLEN)
		r->snaplen = (bpf_u_int32)params->snaplen;
	r->p = create_capture(device, params);
	if (pcap_activate(r->p) != 0)
		error(EX_SOFTWARE, "pcap_activate: %s%s", pcap_geterr(r->p),
		    failure_hint);
	CHECK(pcap_datalink(r->p) == DLT_EN10MB);
	CHECK(pcap_snapshot(r->p) == (int)r->snaplen);
	CHECK(pcap_getnonblock(r->p, errbuf) == params->nonblock);
	r->epoch_ns = test_epoch_ns();
}

static void
new_filter(struct reader *r, const struct filter *filter,
    pcap_direction_t direction)
{
	r->filter = filter;
	r->direction = direction;
	/* Both programs have this error. */
	r->filter_ts = r->epoch_ns + (int64_t)test_now_ns() +
	    2 * TEST_EPOCH_ERROR_NS;
}

static void
set_filter(struct reader *r, struct filter *filter, pcap_direction_t direction)
{
	if (pcap_setfilter(r->p, &filter->program) != 0)
		error(EX_SOFTWARE, "pcap_setfilter: %s", pcap_geterr(r->p));
	if (pcap_setdirection(r->p, direction) != 0)
		error(EX_SOFTWARE, "pcap_setdirection: %s", pcap_geterr(r->p));
	new_filter(r, filter, direction);
}

static int
dispatch(struct reader *r, int cnt, pcap_handler callback)
{
	const uint64_t count = r->count;
	int n = pcap_dispatch(r->p, cnt, callback, (u_char *)r);

	if (n < 0)
		error(EX_SOFTWARE, "pcap_dispatch: %s%s", pcap_geterr(r->p),
		    failure_hint);
	CHECK((uint64_t)n == r->count - count);
	CHECK(cnt <= 0 || n <= cnt);
	return (n);
}

static void
read_until(struct reader *r, uint64_t count, pcap_handler callback)
{
	const uint64_t end = now_ms() + PATIENCE_MS;

	while (r->count < count) {
		(void)dispatch(r, (int)min(count - r->count, BATCH), callback);
		CHECK(now_ms() < end);
	}
}

static void
get_stats(const struct reader *r, struct pcap_stat *ps)
{
	memset(ps, -1, sizeof(*ps));
	if (pcap_stats(r->p, ps) != 0)
		error(EX_SOFTWARE, "pcap_stats: %s", pcap_geterr(r->p));
	CHECK(ps->ps_ifdrop == 0);
}

static void
check_stats(const struct reader *r, const struct pcap_stat *ps)
{
	CHECK(ps->ps_recv >= r->count + ps->ps_drop);
	CHECK(ps->ps_drop >= r->missing);
}

static void
test_known_packets(void)
{
	static const int precisions[] = {
		PCAP_TSTAMP_PRECISION_MICRO, PCAP_TSTAMP_PRECISION_NANO
	};
	const uint64_t unfiltered = KNOWN_PACKETS / 3;

	start_backend("test", "-n " STR(KNOWN_PACKETS));
	for (size_t i = 0; i < NELEMS(precisions); i++) {
		struct params params = {
			.timeout = TIMEOUT_MS,
			.precision = precisions[i],
		};
		struct bpf_program program;
		struct reader r;
		struct pcap_stat ps;
		uint64_t count = unfiltered;

		open_reader(&r, "test:p0", &params);
		read_until(&r, count, on_known_packet);

		/* The backend has already captured them, so libpcap filters. */
		CHECK(pcap_compile(r.p, &program, FILTER_CLASS_2->expr, 1,
		    PCAP_NETMASK_UNKNOWN) == 0);
		CHECK(pcap_setfilter(r.p, &program) == 0);
		pcap_freecode(&program);
		CHECK(pcap_setdirection(r.p, PCAP_D_IN) == 0);
		r.filter = FILTER_CLASS_2;
		r.direction = PCAP_D_IN;
		for (uint64_t n = r.next; n < KNOWN_PACKETS; n++) {
			if (accepts(&r, (uint32_t)(n % TEST_WORKERS),
			    n / TEST_WORKERS + 1))
				count++;
		}
		CHECK(count > unfiltered && count < KNOWN_PACKETS);
		read_until(&r, count, on_known_packet);
		CHECK(dispatch(&r, -1, on_known_packet) == 0);

		get_stats(&r, &ps);
		CHECK(ps.ps_recv == KNOWN_PACKETS && ps.ps_drop == 0);
		pcap_close(r.p);
	}
	stop_backends();
}

static void
test_drops(void)
{
	const struct params params = {
		.snaplen = TEST_MIN_LEN,
		.timeout = TIMEOUT_MS,
	};
	struct pcap_stat ps;
	struct reader r;

	start_backend("test", "-n " STR(TOO_MANY_PACKETS));
	open_reader(&r, "test:p0", &params);
	r.can_drop = true;
	get_stats(&r, &ps);
	CHECK(ps.ps_recv == TOO_MANY_PACKETS);
	CHECK(ps.ps_drop > 0 && ps.ps_drop < TOO_MANY_PACKETS);
	read_until(&r, ps.ps_recv - ps.ps_drop, on_known_packet);
	CHECK(dispatch(&r, -1, on_known_packet) == 0);
	CHECK(r.missing <= ps.ps_drop);
	if (verbose)
		printf("%u packets, %u dropped\n", ps.ps_recv, ps.ps_drop);
	pcap_close(r.p);
	stop_backends();
}

static void
test_end(void)
{
	static const bool nonblock[] = { false, true };

	start_backend("test",
	    "-n " STR(KNOWN_PACKETS) " -t " STR(SHORT_CAPTURE_MS));
	for (size_t i = 0; i < NELEMS(nonblock); i++) {
		const struct params params = {
			.timeout = LONG_TIMEOUT_MS,
			.nonblock = nonblock[i],
		};
		const uint64_t end = now_ms() + PATIENCE_MS;
		struct pcap_stat ps;
		struct reader r;
		int n;

		open_reader(&r, "test:p0", &params);
		sleep_ms(2 * SHORT_CAPTURE_MS);
		do {
			n = pcap_dispatch(r.p, BATCH, on_known_packet,
			    (u_char *)&r);
			CHECK(now_ms() < end);
			if (n == 0)
				sleep_ms(PAUSE_MS);
		} while (n >= 0);
		CHECK(n == PCAP_ERROR);
		CHECK(strstr(pcap_geterr(r.p), "closed the connection") !=
		    NULL);
		CHECK(r.count == KNOWN_PACKETS);

		CHECK(pcap_dispatch(r.p, -1, on_known_packet, (u_char *)&r) ==
		    PCAP_ERROR);
		CHECK(pcap_setfilter(r.p, &FILTER_NONE->program) ==
		    PCAP_ERROR);
		if (!stream) {
			get_stats(&r, &ps);
			CHECK(ps.ps_recv == KNOWN_PACKETS);
		}
		pcap_close(r.p);
	}
	stop_backends();
}

static void
test_select(void)
{
	const struct params params = {
		.snaplen = TEST_MIN_LEN,
		.nonblock = true,
	};
	struct pcap_pkthdr *h;
	const u_char *data;
	struct reader r;
	int fd;

	start_backend("test", "-n " STR(KNOWN_PACKETS));
	open_reader(&r, "test:p0", &params);
	fd = pcap_get_selectable_fd(r.p);
	CHECK((fd != -1) == stream);
	CHECK(pcap_fileno(r.p) == -1);
	for (int i = 0; i < KNOWN_PACKETS; i++) {
		const uint64_t end = now_ms() + PATIENCE_MS;
		int n;

		do {
			const struct timeval *required =
			    pcap_get_required_select_timeout(r.p);
			struct timeval timeout = {
				.tv_sec = PATIENCE_MS / TEST_MSEC_PER_SEC,
			};
			fd_set fds;

			CHECK(fd != -1 || required != NULL);
			if (required != NULL)
				timeout = *required;
			FD_ZERO(&fds);
			if (fd != -1)
				FD_SET(fd, &fds);
			CHECK(select(fd + 1, &fds, NULL, NULL, &timeout) != -1);
			n = pcap_next_ex(r.p, &h, &data);
			CHECK(now_ms() < end);
		} while (n == 0);
		CHECK(n == 1);
		on_known_packet((u_char *)&r, h, data);
	}
	CHECK(pcap_next_ex(r.p, &h, &data) == 0);
	CHECK((pcap_get_required_select_timeout(r.p) == NULL) == stream);
	pcap_close(r.p);
	stop_backends();
}

static void
test_api(void)
{
	const struct params params = { .timeout = TIMEOUT_MS };
	/* One character too many. */
	char too_long[sizeof("test:") + PCAP_EXT_NAME_SIZE] = "test:";
	const struct {
		const char *name;
		const char *error;
	} no_such_devices[] = {
		{ "test:nope", "no such port" },
		{ "test:", "no such port" },
		{ too_long, "too long" },
	};
	const u_char packet[TEST_MIN_LEN] = { 0 };
	char errbuf[PCAP_ERRBUF_SIZE];
	bpf_u_int32 net = 1, mask = 1;
	struct reader r;
	int *dlts;
	pcap_t *p;

	memset(too_long + strlen(too_long), 'x', PCAP_EXT_NAME_SIZE);
	start_backend("test", "-n " STR(FEW_PACKETS));

	CHECK(pcap_lookupnet("test:p0", &net, &mask, errbuf) == 0);
	CHECK(net == 0 && mask == 0);

	for (size_t i = 0; i < NELEMS(no_such_devices); i++) {
		p = create_capture(no_such_devices[i].name, &params);
		CHECK(pcap_activate(p) == PCAP_ERROR_NO_SUCH_DEVICE);
		CHECK(strstr(pcap_geterr(p), no_such_devices[i].error) != NULL);
		pcap_close(p);
	}

	p = pcap_create("nope:p0", errbuf);
	if (p != NULL) {
		CHECK(pcap_activate(p) < 0);
		pcap_close(p);
	}

	p = create_capture("test:p0", &params);
	CHECK(pcap_can_set_rfmon(p) == 0);
	CHECK(pcap_set_rfmon(p, 1) == 0);
	CHECK(pcap_activate(p) == PCAP_ERROR_RFMON_NOTSUP);
	CHECK(pcap_set_rfmon(p, 0) == 0);
	CHECK(pcap_activate(p) == 0);
	CHECK(pcap_activate(p) == PCAP_ERROR_ACTIVATED);
	pcap_close(p);

	p = pcap_open_live("test:p1", 0, 1, TIMEOUT_MS, errbuf);
	CHECK(p != NULL);
	CHECK(pcap_snapshot(p) == TEST_SNAPLEN);
	pcap_close(p);

	open_reader(&r, "test:p0", &params);
	CHECK(pcap_setnonblock(r.p, 1, errbuf) == 0);
	CHECK(pcap_getnonblock(r.p, errbuf) == 1);
	CHECK(pcap_setnonblock(r.p, 0, errbuf) == 0);
	CHECK(pcap_getnonblock(r.p, errbuf) == 0);
	CHECK(pcap_list_datalinks(r.p, &dlts) == 1 && dlts[0] == DLT_EN10MB);
	pcap_free_datalinks(dlts);
	CHECK(pcap_set_datalink(r.p, DLT_EN10MB) == 0);
	CHECK(pcap_set_datalink(r.p, DLT_RAW) == PCAP_ERROR);
	CHECK(pcap_inject(r.p, packet, sizeof(packet)) == PCAP_ERROR);
	CHECK(strstr(pcap_geterr(r.p), "injection is not supported") != NULL);
	CHECK(pcap_sendpacket(r.p, packet, sizeof(packet)) == PCAP_ERROR);
	read_until(&r, FEW_PACKETS, on_known_packet);
	pcap_close(r.p);
	stop_backends();
}

static pcap_if_t *
find_devices(void)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_if_t *devices;

	if (pcap_findalldevs(&devices, errbuf) != 0)
		error(EX_SOFTWARE, "pcap_findalldevs: %s", errbuf);
	return (devices);
}

static unsigned
count_devices(const char *prefix)
{
	pcap_if_t *devices = find_devices();
	unsigned count = 0;

	for (const pcap_if_t *dev = devices; dev != NULL; dev = dev->next) {
		if (strncmp(dev->name, prefix, strlen(prefix)) == 0)
			count++;
	}
	pcap_freealldevs(devices);
	return (count);
}

static void
test_list(void)
{
	static const char *const prefixes[] = { "good:", "test:", "file" };
	pcap_if_t *devices;
	char options[OPTIONS_SIZE];
	char path[sizeof(directory)];
	int fd;

	if (strcmp(fault, "hang") == 0)
		pcapint_ext_settings.list_timeout = 2 * HANG_MS;
	start_backend("good", "");
	CHECK(snprintf(options, sizeof(options), "-e %s", fault) <
	    (int)sizeof(options));
	start_backend("test", options);

	CHECK(snprintf(path, sizeof(path), "%s/file", directory) <
	    (int)sizeof(path));
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	CHECK(fd != -1);
	(void)close(fd);

	devices = find_devices();
	CHECK(unlink(path) == 0);
	for (size_t i = 0; i < NELEMS(prefixes); i++) {
		size_t len = strlen(prefixes[i]);

		for (const pcap_if_t *d = devices; d != NULL; d = d->next) {
			if (strncmp(d->name, prefixes[i], len) != 0)
				continue;
			CHECK(d->flags == DEVICE_FLAGS);
			printf("%s: %s\n", d->name, d->description != NULL ?
			    d->description : "no description");
		}
	}
	pcap_freealldevs(devices);
	stop_backends();
}

static void
test_directory(void)
{
	const struct params params = { .timeout = TIMEOUT_MS };
	const mode_t bad_modes[] = { 0770, 0702 };
	char errbuf[PCAP_ERRBUF_SIZE];
	struct reader r;
	pcap_t *p;

	start_backend("test", "-n " STR(FEW_PACKETS));
	for (size_t i = 0; i <= NELEMS(bad_modes); i++) {
		if (i < NELEMS(bad_modes))
			CHECK(chmod(directory, bad_modes[i]) == 0);
		else
			pcapint_ext_settings.directory_owner = geteuid() + 1;
		CHECK(count_devices("test:") == 0);
		p = pcap_create("test:p0", errbuf);
		if (p != NULL) {
			CHECK(pcap_activate(p) < 0);
			pcap_close(p);
		}
		CHECK(chmod(directory, 0755) == 0);
	}
	pcapint_ext_settings.directory_owner = geteuid();
	CHECK(count_devices("test:") == TEST_DEVICES);
	open_reader(&r, "test:p0", &params);
	read_until(&r, FEW_PACKETS, on_known_packet);
	pcap_close(r.p);
	stop_backends();
}

static pcap_t *idle_capture;

static void
break_from_signal(int sig _U_)
{
	pcap_breakloop(idle_capture);
}

static void *
interrupt_main(void *arg)
{
	const pthread_t *thread = arg;

	sleep_ms(IDLE_MS);
	if (thread != NULL)
		(void)pthread_kill(*thread, SIGALRM);
	else
		pcap_breakloop(idle_capture);
	return (NULL);
}

static void
test_breakloop(void)
{
	const struct params params = { .timeout = 0 };
	pthread_t main_thread = pthread_self();
	/* A signal to this thread, or a call by the other one. */
	pthread_t *const targets[] = { &main_thread, NULL };
	struct reader r;

	start_backend("test", "");
	open_reader(&r, "test:p0", &params);

	r.break_at = FEW_PACKETS;
	CHECK(pcap_loop(r.p, -1, on_packet, (u_char *)&r) ==
	    PCAP_ERROR_BREAK);
	CHECK(r.count == r.break_at);
	r.break_at += FEW_PACKETS;
	while (r.count < r.break_at)
		CHECK(dispatch(&r, -1, on_packet) > 0);
	CHECK(pcap_dispatch(r.p, -1, on_packet, (u_char *)&r) ==
	    PCAP_ERROR_BREAK);
	CHECK(r.count == r.break_at);

	idle_capture = r.p;
	(void)signal(SIGALRM, break_from_signal);
	set_filter(&r, FILTER_NONE, PCAP_D_INOUT);
	for (size_t i = 0; i < NELEMS(targets); i++) {
		pthread_t thread;

		CHECK(pthread_create(&thread, NULL, interrupt_main,
		    targets[i]) == 0);
		CHECK(pcap_loop(r.p, -1, on_packet, (u_char *)&r) ==
		    PCAP_ERROR_BREAK);
		CHECK(pthread_join(thread, NULL) == 0);
	}
	CHECK(r.count == r.break_at);

	set_filter(&r, FILTER_CLASS_2, PCAP_D_OUT);
	read_until(&r, r.count + PHASE_PACKETS, on_packet);
	pcap_close(r.p);
	stop_backends();
}

static void
test_timeout(void)
{
	const struct params params = { .timeout = TIMEOUT_MS };
	struct pcap_pkthdr *h;
	const u_char *data;
	struct pcap_stat ps;
	struct reader r;
	uint64_t start;

	start_backend("test", "");
	open_reader(&r, "test:p0", &params);
	set_filter(&r, FILTER_NONE, PCAP_D_INOUT);
	/* These packets are older than the filter. */
	while (dispatch(&r, -1, on_packet) != 0)
		;
	start = now_ms();
	CHECK(dispatch(&r, -1, on_packet) == 0);
	CHECK(now_ms() - start >= TIMEOUT_MS - 1);
	CHECK(now_ms() - start < PATIENCE_MS);
	start = now_ms();
	CHECK(pcap_next_ex(r.p, &h, &data) == 0);
	CHECK(now_ms() - start >= TIMEOUT_MS - 1);
	CHECK(now_ms() - start < PATIENCE_MS);
	get_stats(&r, &ps);
	check_stats(&r, &ps);
	pcap_close(r.p);
	stop_backends();
}

static void
test_next(void)
{
	const struct params params = { .timeout = LONG_TIMEOUT_MS };
	const uint64_t end = now_ms() + PATIENCE_MS;
	struct reader r;

	start_backend("test", "");
	open_reader(&r, "test:p0", &params);
	while (r.count < NEXT_PACKETS) {
		struct pcap_pkthdr h;
		const u_char *data = pcap_next(r.p, &h);

		CHECK(now_ms() < end);
		if (data == NULL)
			continue;
		/* The workers must not overwrite the packet. */
		if (r.count % BATCH == 0)
			sleep_ms(PAUSE_MS);
		on_packet((u_char *)&r, &h, data);
	}
	pcap_close(r.p);
	stop_backends();
}

static const struct live_test {
	const char *name;
	const char *options;
	int buffer_size;
	bool slow_reader;
	bool backend_ends;
} live_tests[] = {
	{ .name = "live", .options = "" },
	{ .name = "live_no_filter", .options = "-f none" },
	{ .name = "live_refused_filter", .options = "-f refuse" },
	{ .name = "live_small_buffer", .options = "",
	    .buffer_size = SMALL_BUFFER },
	{ .name = "live_slow_reader", .options = "", .slow_reader = true },
	{ .name = "live_wrap", .options = "-s " STR(WRAP_POSITION) },
	{ .name = "live_end", .options = "-t " STR(CAPTURE_MS),
	    .backend_ends = true },
};

static void
wait_for_drops(const struct reader *r)
{
	struct pcap_stat ps;

	/* STATS empties the socket, so wait longer each time. */
	for (unsigned ms = PAUSE_MS; ms < PATIENCE_MS; ms *= 2) {
		sleep_ms(ms);
		get_stats(r, &ps);
		if (ps.ps_drop > 0)
			return;
	}
	error(EX_SOFTWARE, "the backend does not drop packets");
}

static void
live_phase(struct reader *r, const struct live_test *test)
{
	const uint64_t start = now_ms();
	const uint64_t count = r->count + PHASE_PACKETS;

	while (now_ms() - start < PHASE_MS || r->count < count) {
		(void)dispatch(r, BATCH, on_packet);
		if (test->slow_reader)
			sleep_ms(PAUSE_MS);
		CHECK(now_ms() - start < PATIENCE_MS);
	}
}

static void
test_live(const struct live_test *test)
{
	static const pcap_direction_t directions[] = {
		PCAP_D_INOUT, PCAP_D_IN, PCAP_D_OUT
	};
	const struct params params = {
		.timeout = TIMEOUT_MS,
		.buffer_size = test->buffer_size,
	};
	struct pcap_stat ps;
	struct reader r;

	start_backend("test", test->options);
	open_reader(&r, "test:p0", &params);
	if (test->backend_ends) {
		int n;

		do {
			n = pcap_dispatch(r.p, -1, on_packet, (u_char *)&r);
		} while (n >= 0);
		CHECK(strstr(pcap_geterr(r.p), "closed the connection") !=
		    NULL);
		if (stream) {
			memset(&ps, 0, sizeof(ps));
		} else {
			get_stats(&r, &ps);
			CHECK(ps.ps_recv == (u_int)r.count + ps.ps_drop);
			CHECK(ps.ps_drop >= r.missing);
		}
	} else {
		if (test->slow_reader)
			wait_for_drops(&r);
		live_phase(&r, test);
		for (size_t i = 0; i < NELEMS(filters) - 1; i++) {
			set_filter(&r, &filters[i],
			    directions[i % NELEMS(directions)]);
			live_phase(&r, test);
			get_stats(&r, &ps);
			check_stats(&r, &ps);
		}
		set_filter(&r, FILTER_NONE, PCAP_D_INOUT);
		CHECK(dispatch(&r, -1, on_packet) == 0);
		get_stats(&r, &ps);
		check_stats(&r, &ps);
	}
	if (verbose)
		printf("%s: %u packets, %u dropped, %llu read, "
		    "at least %llu missing\n", test->name, ps.ps_recv,
		    ps.ps_drop, (unsigned long long)r.count,
		    (unsigned long long)r.missing);
	pcap_close(r.p);
	stop_backends();
}

static void PCAP_NORETURN
expected_error(pcap_t *p, const char *function, int status)
{
	char errbuf[PCAP_ERRBUF_SIZE];

	(void)snprintf(errbuf, sizeof(errbuf), "%s", pcap_geterr(p));
	pcap_close(p);
	stop_backends();
	error(EX_DATAERR, "%s: %s: %s", function, pcap_statustostr(status),
	    errbuf);
}

static void PCAP_NORETURN
test_error(void)
{
	const struct params params = { .timeout = TIMEOUT_MS };
	const uint64_t end = now_ms() + PATIENCE_MS;
	struct reader r;
	char options[OPTIONS_SIZE];
	int status;

	/* No limit for the others, because the workers can be very late. */
	CHECK(snprintf(options, sizeof(options), "-e %s%s", fault,
	    strcmp(fault, "die") == 0 ? " -t " STR(SHORT_CAPTURE_MS) : "") <
	    (int)sizeof(options));
	start_backend("test", options);

	memset(&r, 0, sizeof(r));
	r.direction = PCAP_D_INOUT;
	r.precision = params.precision;
	r.snaplen = TEST_SNAPLEN;
	r.p = create_capture("test:p0", &params);
	if (strcmp(fault, "hang") == 0)
		pcapint_ext_settings.response_timeout = HANG_MS;
	status = pcap_activate(r.p);
	if (status != 0)
		expected_error(r.p, "pcap_activate", status);
	if (strcmp(fault, "no-response") == 0) {
		pcapint_ext_settings.response_timeout = HANG_MS;
		status = pcap_setfilter(r.p, &FILTER_CLASS_2->program);
		if (status != 0)
			expected_error(r.p, "pcap_setfilter", status);
	}
	for (;;) {
		status = pcap_dispatch(r.p, -1, on_packet, (u_char *)&r);
		if (status < 0)
			expected_error(r.p, "pcap_dispatch", status);
		CHECK(now_ms() < end);
	}
}

struct stress {
	uint64_t random;
	pthread_t thread;
	uint64_t captures;
	uint64_t packets;

	pthread_mutex_t mutex;
	pcap_t *p;
};

static struct stress stress[MAX_CAPTURES];
static uint64_t stress_end;

/* The linear congruential generator of MMIX, by Donald Knuth. */
#define RANDOM_FACTOR		6364136223846793005ULL
#define RANDOM_INCREMENT	1442695040888963407ULL

static unsigned
pick(struct stress *s, size_t n)
{
	s->random = s->random * RANDOM_FACTOR + RANDOM_INCREMENT;
	/* The low bits are not random enough. */
	return ((uint32_t)(s->random >> 32) % (uint32_t)n);
}

enum {
	STEP_FILTER,
	STEP_DIRECTION,
	STEP_STATS,
	STEP_NONBLOCK,
	STEP_BREAKLOOP,
	STEP_SLEEP,
	STEP_NEXT,
	STEP_DISPATCH,
	NSTEPS = STEP_DISPATCH + DISPATCH_WEIGHT
};

static bool
stress_step(struct stress *s, struct reader *r)
{
	static const int counts[] = {
		-1, 0, 1, FEW_PACKETS, BATCH, NEXT_PACKETS
	};
	static const pcap_direction_t directions[] = {
		PCAP_D_INOUT, PCAP_D_IN, PCAP_D_OUT
	};
	const uint64_t count = r->count;
	char errbuf[PCAP_ERRBUF_SIZE];
	struct pcap_pkthdr *h;
	const u_char *data;
	struct pcap_stat ps;
	struct filter *filter;
	pcap_direction_t direction;
	int cnt, status;

	switch (pick(s, NSTEPS)) {

	case STEP_FILTER:
		/* even when fail, libpcap uses the new one */
		filter = &filters[pick(s, NELEMS(filters))];
		status = pcap_setfilter(r->p, &filter->program);
		new_filter(r, filter, r->direction);
		break;

	case STEP_DIRECTION:
		direction = directions[pick(s, NELEMS(directions))];
		status = pcap_setdirection(r->p, direction);
		new_filter(r, r->filter, direction);
		break;

	case STEP_STATS:
		status = pcap_stats(r->p, &ps);
		if (status == 0)
			check_stats(r, &ps);
		break;

	case STEP_NONBLOCK:
		status = pcap_setnonblock(r->p, (int)pick(s, 2), errbuf);
		break;

	case STEP_BREAKLOOP:
		pcap_breakloop(r->p);
		status = pcap_dispatch(r->p, -1, on_packet, (u_char *)r);
		CHECK(status == PCAP_ERROR_BREAK);
		break;

	case STEP_SLEEP:
		sleep_ms(pick(s, MAX_SLEEP_MS));
		status = 0;
		break;

	case STEP_NEXT:
		status = 0;
		for (int i = 0; i < FEW_PACKETS && status >= 0; i++) {
			status = pcap_next_ex(r->p, &h, &data);
			if (status == 1)
				on_packet((u_char *)r, h, data);
		}
		break;

	default:
		cnt = counts[pick(s, NELEMS(counts))];
		status = pcap_dispatch(r->p, cnt, on_packet, (u_char *)r);
		if (status >= 0) {
			CHECK((uint64_t)status == r->count - count);
			CHECK(cnt <= 0 || status <= cnt);
		}
		break;
	}
	if (status == PCAP_ERROR &&
	    strstr(pcap_geterr(r->p), "closed the connection") == NULL)
		error(EX_SOFTWARE, "%s%s", pcap_geterr(r->p), failure_hint);
	return (status != PCAP_ERROR);
}

static void
stress_capture(struct stress *s)
{
	static const struct {
		const char *name;
		bool backend_ends;
	} devices[] = {
		{ "test:p0", false },
		{ "test:p1", false },
		{ "ending:p0", true },
		{ "dying:p0", true },
	};
	static const int snaplens[] = {
		0, TEST_MIN_CAPLEN, TEST_MIN_LEN, TEST_JUMBO_LEN, TEST_SNAPLEN,
		MAXIMUM_SNAPLEN
	};
	static const int buffer_sizes[] = {
		0, SMALL_BUFFER, 10 * SMALL_BUFFER, 40 * SMALL_BUFFER
	};
	const unsigned dev = pick(s, NELEMS(devices));
	const struct params params = {
		.snaplen = snaplens[pick(s, NELEMS(snaplens))],
		.buffer_size = buffer_sizes[pick(s, NELEMS(buffer_sizes))],
		.timeout = 1 + (int)pick(s, MAX_TIMEOUT_MS),
		.precision = pick(s, 2) ? PCAP_TSTAMP_PRECISION_NANO :
		    PCAP_TSTAMP_PRECISION_MICRO,
		.nonblock = pick(s, 2),
	};
	unsigned steps = pick(s, MAX_STEPS);
	struct pcap_stat ps;
	struct reader r;
	bool alive = true;

	open_reader(&r, devices[dev].name, &params);
	(void)pthread_mutex_lock(&s->mutex);
	s->p = r.p;
	(void)pthread_mutex_unlock(&s->mutex);
	while (alive && steps-- > 0 && now_ms() < stress_end)
		alive = stress_step(s, &r);
	CHECK(alive || devices[dev].backend_ends);
	if (alive ? pcap_stats(r.p, &ps) == 0 : !stream) {
		if (!alive)
			get_stats(&r, &ps);
		check_stats(&r, &ps);
	}
	s->captures++;
	s->packets += r.count;
	(void)pthread_mutex_lock(&s->mutex);
	s->p = NULL;
	(void)pthread_mutex_unlock(&s->mutex);
	pcap_close(r.p);
}

static void *
stress_main(void *arg)
{
	struct stress *s = arg;

	do {
		stress_capture(s);
		if (pick(s, LIST_RATIO) == 0)
			CHECK(count_devices("test:") == TEST_DEVICES);
	} while (now_ms() < stress_end);
	return (NULL);
}

static void
test_stress(void)
{
	uint64_t captures = 0, packets = 0;

	if (seed == 0)
		seed = test_now_ns() + (uint64_t)getpid();
	(void)snprintf(failure_hint, sizeof(failure_hint),
	    " (use \"-r %llu\" for the same choices)",
	    (unsigned long long)seed);

	start_backend("test", "-s " STR(WRAP_POSITION));
	start_backend("ending", "-t " STR(SHORT_CAPTURE_MS));
	start_backend("dying", "-e die -t " STR(SHORT_CAPTURE_MS));
	stress_end = now_ms() + (uint64_t)stress_seconds * TEST_MSEC_PER_SEC;
	for (unsigned i = 0; i < stress_captures; i++) {
		struct stress *s = &stress[i];

		s->random = seed + i;
		CHECK(pthread_mutex_init(&s->mutex, NULL) == 0);
		CHECK(pthread_create(&s->thread, NULL, stress_main, s) == 0);
	}
	while (now_ms() < stress_end) {
		for (unsigned i = 0; i < stress_captures; i++) {
			struct stress *s = &stress[i];

			(void)pthread_mutex_lock(&s->mutex);
			if (s->p != NULL)
				pcap_breakloop(s->p);
			(void)pthread_mutex_unlock(&s->mutex);
			sleep_ms(PAUSE_MS);
		}
	}
	for (unsigned i = 0; i < stress_captures; i++) {
		CHECK(pthread_join(stress[i].thread, NULL) == 0);
		captures += stress[i].captures;
		packets += stress[i].packets;
	}
	if (verbose)
		printf("%llu captures, %llu packets\n",
		    (unsigned long long)captures, (unsigned long long)packets);
	stop_backends();
}

static const struct {
	const char *name;
	void (*run)(void);
} tests[] = {
	{ "known_packets", test_known_packets },
	{ "drops", test_drops },
	{ "end", test_end },
	{ "select", test_select },
	{ "next", test_next },
	{ "api", test_api },
	{ "directory", test_directory },
	{ "breakloop", test_breakloop },
	{ "timeout", test_timeout },
	{ "list", test_list },
	{ "error", test_error },
	{ "stress", test_stress },
};

static void PCAP_NORETURN
usage(FILE *f, const char *program_name)
{
	(void)fprintf(f,
	    "Usage: %s [ -v ] [ -b backend ] [ -m ring|stream ] [ -e error ]\n"
	    "    [ -d seconds ] [ -j captures ] [ -r seed ] test\n"
	    "Test the capture from an external process.\n"
	    "  -h            print this help, and exit\n"
	    "  -v            print some statistics\n"
	    "  -b <backend>  command that starts ext-backend\n"
	    "                (default: ./ext-backend)\n"
	    "  -m <mode>     how to get the packets (default: ring)\n"
	    "  -e <error>    list, error: what the backend does wrong\n"
	    "  -d <seconds>  stress: duration (default: "
	    STR(DEFAULT_SECONDS) ")\n"
	    "  -j <captures> stress: captures at the same time (default: "
	    STR(DEFAULT_CAPTURES) ")\n"
	    "  -r <seed>     stress: repeat the same random choices\n"
	    "The tests are:\n", program_name);
	for (size_t i = 0; i < NELEMS(tests); i++)
		(void)fprintf(f, "  %s\n", tests[i].name);
	for (size_t i = 0; i < NELEMS(live_tests); i++)
		(void)fprintf(f, "  %s\n", live_tests[i].name);
	exit(f == stdout ? EX_OK : EX_USAGE);
}

static void
run_test(const char *name)
{
	for (size_t i = 0; i < NELEMS(tests); i++) {
		if (strcmp(name, tests[i].name) == 0) {
			tests[i].run();
			return;
		}
	}
	for (size_t i = 0; i < NELEMS(live_tests); i++) {
		if (strcmp(name, live_tests[i].name) == 0) {
			test_live(&live_tests[i]);
			return;
		}
	}
	error(EX_USAGE, "%s: unknown test", name);
}

int
main(int argc, char **argv)
{
	const char *program_name = set_program_name(argv[0]);
	int op;

	while ((op = getopt(argc, argv, "hvb:m:e:d:j:r:")) != -1) {
		switch (op) {

		case 'h':
			usage(stdout, program_name);
			/* NOTREACHED */

		case 'v':
			verbose = true;
			break;

		case 'b':
			backend_command = optarg;
			break;

		case 'm':
			stream = strcmp(optarg, "stream") == 0;
			if (!stream && strcmp(optarg, "ring") != 0)
				usage(stderr, program_name);
			break;

		case 'e':
			fault = optarg;
			break;

		case 'd':
			stress_seconds = (unsigned)strtoul(optarg, NULL, 10);
			break;

		case 'j':
			stress_captures = (unsigned)strtoul(optarg, NULL, 10);
			break;

		case 'r':
			seed = strtoull(optarg, NULL, 10);
			break;

		default:
			usage(stderr, program_name);
			/* NOTREACHED */
		}
	}
	if (optind != argc - 1 || stress_seconds == 0 ||
	    stress_captures == 0 || stress_captures > MAX_CAPTURES)
		usage(stderr, program_name);

	pcapint_ext_settings.list_timeout = PATIENCE_MS;
	pcapint_ext_settings.response_timeout = PATIENCE_MS;
	compile_filters();
	create_directory();
	run_test(argv[optind]);

	return (EX_OK);
}
