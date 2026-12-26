/* Test pcapng timestamp conversion through the offline reader. */

#include <pcap/pcap.h>
#include <pcap/pcap-inttypes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct timestamp_case {
	const char *name;
	uint8_t resolution;
	uint64_t ticks;
	int64_t offset;
	int status;
	int64_t seconds;
	long microseconds;
	long nanoseconds;
};

static void
put_le32(uint8_t *dst, uint32_t value)
{
	unsigned int i;

	for (i = 0; i < 4; i++) {
		dst[i] = (uint8_t)value;
		value >>= 8;
	}
}

static int
check_timestamp(const struct timestamp_case *test, unsigned int precision)
{
	static const uint8_t shb[] = {
		0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0,
		0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		28, 0, 0, 0
	};
	uint8_t idb[] = {
		1, 0, 0, 0, 44, 0, 0, 0,
		1, 0, 0, 0, 64, 0, 0, 0,	/* Ethernet, snaplen */
		9, 0, 1, 0, 0, 0, 0, 0,	/* if_tsresol */
		14, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0,	/* if_tsoffset */
		0, 0, 0, 0, 44, 0, 0, 0
	};
	uint8_t epb[] = {
		6, 0, 0, 0, 36, 0, 0, 0,
		0, 0, 0, 0,		/* interface ID */
		0, 0, 0, 0, 0, 0, 0, 0,	/* timestamp high, low */
		1, 0, 0, 0, 1, 0, 0, 0,	/* captured and original lengths */
		0, 0, 0, 0, 36, 0, 0, 0
	};
	uint64_t offset = (uint64_t)test->offset;
	char errbuf[PCAP_ERRBUF_SIZE];
	struct pcap_pkthdr *hdr;
	const u_char *data;
	FILE *fp;
	pcap_t *pcap;
	int status, passed;
	long fraction = precision == PCAP_TSTAMP_PRECISION_MICRO ?
	    test->microseconds : test->nanoseconds;

	idb[20] = test->resolution;
	put_le32(idb + 28, (uint32_t)offset);
	put_le32(idb + 32, (uint32_t)(offset >> 32));
	put_le32(epb + 12, (uint32_t)(test->ticks >> 32));
	put_le32(epb + 16, (uint32_t)test->ticks);

	fp = tmpfile();
	if (fp == NULL) {
		perror("tmpfile");
		return (0);
	}
	if (fwrite(shb, sizeof(shb), 1, fp) != 1 ||
	    fwrite(idb, sizeof(idb), 1, fp) != 1 ||
	    fwrite(epb, sizeof(epb), 1, fp) != 1 || fseek(fp, 0, SEEK_SET) != 0) {
		perror("writing temporary pcapng file");
		fclose(fp);
		return (0);
	}
	pcap = pcap_fopen_offline_with_tstamp_precision(fp, precision, errbuf);
	if (pcap == NULL) {
		fprintf(stderr, "%s: %s\n", test->name, errbuf);
		fclose(fp);
		return (0);
	}
	status = pcap_next_ex(pcap, &hdr, &data);
	passed = status == test->status;
	if (passed && status == 1)
		passed = hdr->ts.tv_sec == test->seconds && hdr->ts.tv_usec == fraction;
	if (passed && status == PCAP_ERROR)
		passed = strstr(pcap_geterr(pcap), "seconds are out of range") != NULL;
	if (!passed) {
		fprintf(stderr, "%s (precision %u): status %d", test->name,
		    precision, status);
		if (status == 1)
			fprintf(stderr, ", timestamp %" PRId64 " / %ld",
			    (int64_t)hdr->ts.tv_sec, (long)hdr->ts.tv_usec);
		if (status == PCAP_ERROR)
			fprintf(stderr, ", %s", pcap_geterr(pcap));
		fputc('\n', stderr);
	}
	pcap_close(pcap);
	return (passed);
}

int
main(void)
{
	static const struct timestamp_case tests[] = {
		{"decimal", 6, 3250001, -2, 1, 1, 250001, 250001000},
		{"before the epoch", 6, 750000, -1, 1, -1, 750000, 750000000},
		{"binary upscale", 0x83, 13, 0, 1, 1, 625000, 625000000},
		{"binary fraction at 2^32", 0xa0, UINT32_MAX, 0,
		    1, 0, 999999, 999999999},
		{"binary fraction at 2^63", 0xbf, UINT64_MAX, 0,
		    1, 1, 999999, 999999999},
		{"large whole seconds reduced by offset", 0,
		    (UINT64_C(1) << 63) + 7, INT64_MIN, 1, 7, 0, 0},
		{"seconds exceed upper bound", 0, UINT64_MAX, 0, PCAP_ERROR, 0, 0, 0},
		{"positive offset exceeds upper bound", 0, INT64_MAX, 1,
		    PCAP_ERROR, 0, 0, 0},
	};
	size_t i;
	int passed = 1;

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		passed &= check_timestamp(&tests[i], PCAP_TSTAMP_PRECISION_MICRO);
		passed &= check_timestamp(&tests[i], PCAP_TSTAMP_PRECISION_NANO);
	}
	return (passed ? EXIT_SUCCESS : EXIT_FAILURE);
}
