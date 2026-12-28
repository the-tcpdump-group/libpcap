/*
 * Copyright (c) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * Packets and clock of ext-backend.c and ext-test.c.
 *
 * A packet only depends on the number of its worker, and on a sequence number
 * that starts at 1 for each worker.
 *
 *  Offset
 *     0    destination: 02:00:00:00:00:<worker>
 *     6    source: 02:00:00:00:01:00
 *    12    type: 0x88b5, for local experiments
 *    14    sequence number modulo 4
 *    16    sequence number in network byte order, repeated until the end
 */

#ifndef ext_packet_h
#define ext_packet_h

#include <limits.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>

#include <pcap/pcap-inttypes.h>

#define TEST_WORKERS		3
#define TEST_DEVICES		2
#define TEST_SNAPLEN		9000

#define TEST_ETHERTYPE		0x88b5
#define TEST_CLASSES		4
#define TEST_WORKER_OFFSET	5
#define TEST_CLASS_OFFSET	15
#define TEST_SEQ_OFFSET		16
#define TEST_SEQ_LEN		8
#define TEST_MIN_CAPLEN		(TEST_SEQ_OFFSET + TEST_SEQ_LEN)

/* One packet out of TEST_JUMBO_RATIO has at least TEST_JUMBO_LEN bytes. */
#define TEST_MIN_LEN		64
#define TEST_JUMBO_LEN		1519
#define TEST_MAX_LEN		9518
#define TEST_JUMBO_RATIO	8

/* test_packet_write() writes whole sequence numbers. */
#define TEST_BUF_SIZE		(TEST_MAX_LEN + TEST_SEQ_LEN)

/* 2^32 divided by the golden ratio. */
#define TEST_HASH_FACTOR	2654435761U

#define TEST_MSEC_PER_SEC	1000
#define TEST_NSEC_PER_USEC	1000
#define TEST_NSEC_PER_MSEC	1000000
#define TEST_NSEC_PER_SEC	1000000000

/*
 * With "ext-backend -n", the first packet is on 2027-01-01 at
 * 00:00:00.123456789 UTC, and there is 1 us between two packets.
 */
#define TEST_FIRST_TS_NS	1798761600123456789
#define TEST_PERIOD_NS		TEST_NSEC_PER_USEC

/* Largest error of test_epoch_ns(). */
#define TEST_EPOCH_ERROR_NS	TEST_NSEC_PER_MSEC

static inline uint32_t
test_packet_len(uint32_t worker, uint64_t seq)
{
	const uint32_t hash = ((uint32_t)seq * TEST_WORKERS + worker) *
	    TEST_HASH_FACTOR;

	if (hash <= UINT32_MAX / TEST_JUMBO_RATIO)
		return (TEST_JUMBO_LEN +
		    hash % (TEST_MAX_LEN - TEST_JUMBO_LEN + 1));
	return (TEST_MIN_LEN + hash % (TEST_JUMBO_LEN - TEST_MIN_LEN));
}

static inline bool
test_packet_is_out(uint64_t seq)
{
	return (seq / TEST_CLASSES % 2 != 0);
}

static inline uint32_t
test_packet_write(uint8_t *pkt, uint32_t worker, uint64_t seq)
{
	const uint8_t hdr[TEST_SEQ_OFFSET] = {
		2, 0, 0, 0, 0, (uint8_t)worker,
		2, 0, 0, 0, 1, 0,
		TEST_ETHERTYPE >> CHAR_BIT, TEST_ETHERTYPE & UINT8_MAX,
		0, seq % TEST_CLASSES,
	};
	const uint32_t len = test_packet_len(worker, seq);
	uint8_t word[TEST_SEQ_LEN];

	for (int i = TEST_SEQ_LEN - 1; i >= 0; i--) {
		word[i] = (uint8_t)seq;
		seq >>= CHAR_BIT;
	}
	memcpy(pkt, hdr, sizeof(hdr));
	for (uint32_t i = sizeof(hdr); i < len; i += sizeof(word))
		memcpy(pkt + i, word, sizeof(word));
	return (len);
}

/*
 * Return false if any byte is wrong.
 */
static inline bool
test_packet_read(const uint8_t *pkt, uint32_t caplen, uint32_t *worker,
    uint64_t *seq)
{
	uint8_t expected[TEST_BUF_SIZE];

	if (caplen < TEST_MIN_CAPLEN || caplen > TEST_MAX_LEN)
		return (false);
	*worker = pkt[TEST_WORKER_OFFSET];
	*seq = 0;
	for (int i = 0; i < TEST_SEQ_LEN; i++)
		*seq = *seq << CHAR_BIT | pkt[TEST_SEQ_OFFSET + i];
	return (test_packet_write(expected, *worker, *seq) >= caplen &&
	    memcmp(pkt, expected, caplen) == 0);
}

/*
 * On macOS, CLOCK_MONOTONIC sometimes goes back by 1 us, seriously !
 */
#ifdef __APPLE__
  #define TEST_CLOCK	CLOCK_MONOTONIC_RAW
#else
  #define TEST_CLOCK	CLOCK_MONOTONIC
#endif

static inline uint64_t
test_now_ns(void)
{
	struct timespec ts;

	(void)clock_gettime(TEST_CLOCK, &ts);
	return ((uint64_t)ts.tv_sec * TEST_NSEC_PER_SEC +
	    (uint64_t)ts.tv_nsec);
}

static inline int64_t
test_epoch_ns(void)
{
	struct timespec ts;
	uint64_t before, after;

	do {
		before = test_now_ns();
		(void)clock_gettime(CLOCK_REALTIME, &ts);
		after = test_now_ns();
	} while (after - before > TEST_EPOCH_ERROR_NS);
	return ((int64_t)ts.tv_sec * TEST_NSEC_PER_SEC + ts.tv_nsec -
	    (int64_t)after);
}

#endif /* ext_packet_h */
