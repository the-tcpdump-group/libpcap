/*
 * Copyright (c) 2026
 *	The Tcpdump Group and contributors.  All rights reserved.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <config.h>

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <inttypes.h>
#include <limits.h>

#include <errno.h>

#include "varattrs.h"

#include "pcap/funcattrs.h"
#include "portability-exec.h"
#include "test-util.h"

static const char *program_name;

/* Forwards */
static void PCAP_NORETURN usage(FILE *);

static pcap_t *pd;

/*
 * CRC32C code, from FreeBSD usr.bin/mkidx/vhdx.c:
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2020 Oleksandr Tymoshenko <gonzo@FreeBSD.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#define CRC32C(c, d) (c = (c>>8) ^ crc_c[(c^(d))&0xFF])

static const uint32_t crc_c[256] = {
	0x00000000, 0xF26B8303, 0xE13B70F7, 0x1350F3F4,
	0xC79A971F, 0x35F1141C, 0x26A1E7E8, 0xD4CA64EB,
	0x8AD958CF, 0x78B2DBCC, 0x6BE22838, 0x9989AB3B,
	0x4D43CFD0, 0xBF284CD3, 0xAC78BF27, 0x5E133C24,
	0x105EC76F, 0xE235446C, 0xF165B798, 0x030E349B,
	0xD7C45070, 0x25AFD373, 0x36FF2087, 0xC494A384,
	0x9A879FA0, 0x68EC1CA3, 0x7BBCEF57, 0x89D76C54,
	0x5D1D08BF, 0xAF768BBC, 0xBC267848, 0x4E4DFB4B,
	0x20BD8EDE, 0xD2D60DDD, 0xC186FE29, 0x33ED7D2A,
	0xE72719C1, 0x154C9AC2, 0x061C6936, 0xF477EA35,
	0xAA64D611, 0x580F5512, 0x4B5FA6E6, 0xB93425E5,
	0x6DFE410E, 0x9F95C20D, 0x8CC531F9, 0x7EAEB2FA,
	0x30E349B1, 0xC288CAB2, 0xD1D83946, 0x23B3BA45,
	0xF779DEAE, 0x05125DAD, 0x1642AE59, 0xE4292D5A,
	0xBA3A117E, 0x4851927D, 0x5B016189, 0xA96AE28A,
	0x7DA08661, 0x8FCB0562, 0x9C9BF696, 0x6EF07595,
	0x417B1DBC, 0xB3109EBF, 0xA0406D4B, 0x522BEE48,
	0x86E18AA3, 0x748A09A0, 0x67DAFA54, 0x95B17957,
	0xCBA24573, 0x39C9C670, 0x2A993584, 0xD8F2B687,
	0x0C38D26C, 0xFE53516F, 0xED03A29B, 0x1F682198,
	0x5125DAD3, 0xA34E59D0, 0xB01EAA24, 0x42752927,
	0x96BF4DCC, 0x64D4CECF, 0x77843D3B, 0x85EFBE38,
	0xDBFC821C, 0x2997011F, 0x3AC7F2EB, 0xC8AC71E8,
	0x1C661503, 0xEE0D9600, 0xFD5D65F4, 0x0F36E6F7,
	0x61C69362, 0x93AD1061, 0x80FDE395, 0x72966096,
	0xA65C047D, 0x5437877E, 0x4767748A, 0xB50CF789,
	0xEB1FCBAD, 0x197448AE, 0x0A24BB5A, 0xF84F3859,
	0x2C855CB2, 0xDEEEDFB1, 0xCDBE2C45, 0x3FD5AF46,
	0x7198540D, 0x83F3D70E, 0x90A324FA, 0x62C8A7F9,
	0xB602C312, 0x44694011, 0x5739B3E5, 0xA55230E6,
	0xFB410CC2, 0x092A8FC1, 0x1A7A7C35, 0xE811FF36,
	0x3CDB9BDD, 0xCEB018DE, 0xDDE0EB2A, 0x2F8B6829,
	0x82F63B78, 0x709DB87B, 0x63CD4B8F, 0x91A6C88C,
	0x456CAC67, 0xB7072F64, 0xA457DC90, 0x563C5F93,
	0x082F63B7, 0xFA44E0B4, 0xE9141340, 0x1B7F9043,
	0xCFB5F4A8, 0x3DDE77AB, 0x2E8E845F, 0xDCE5075C,
	0x92A8FC17, 0x60C37F14, 0x73938CE0, 0x81F80FE3,
	0x55326B08, 0xA759E80B, 0xB4091BFF, 0x466298FC,
	0x1871A4D8, 0xEA1A27DB, 0xF94AD42F, 0x0B21572C,
	0xDFEB33C7, 0x2D80B0C4, 0x3ED04330, 0xCCBBC033,
	0xA24BB5A6, 0x502036A5, 0x4370C551, 0xB11B4652,
	0x65D122B9, 0x97BAA1BA, 0x84EA524E, 0x7681D14D,
	0x2892ED69, 0xDAF96E6A, 0xC9A99D9E, 0x3BC21E9D,
	0xEF087A76, 0x1D63F975, 0x0E330A81, 0xFC588982,
	0xB21572C9, 0x407EF1CA, 0x532E023E, 0xA145813D,
	0x758FE5D6, 0x87E466D5, 0x94B49521, 0x66DF1622,
	0x38CC2A06, 0xCAA7A905, 0xD9F75AF1, 0x2B9CD9F2,
	0xFF56BD19, 0x0D3D3E1A, 0x1E6DCDEE, 0xEC064EED,
	0xC38D26C4, 0x31E6A5C7, 0x22B65633, 0xD0DDD530,
	0x0417B1DB, 0xF67C32D8, 0xE52CC12C, 0x1747422F,
	0x49547E0B, 0xBB3FFD08, 0xA86F0EFC, 0x5A048DFF,
	0x8ECEE914, 0x7CA56A17, 0x6FF599E3, 0x9D9E1AE0,
	0xD3D3E1AB, 0x21B862A8, 0x32E8915C, 0xC083125F,
	0x144976B4, 0xE622F5B7, 0xF5720643, 0x07198540,
	0x590AB964, 0xAB613A67, 0xB831C993, 0x4A5A4A90,
	0x9E902E7B, 0x6CFBAD78, 0x7FAB5E8C, 0x8DC0DD8F,
	0xE330A81A, 0x115B2B19, 0x020BD8ED, 0xF0605BEE,
	0x24AA3F05, 0xD6C1BC06, 0xC5914FF2, 0x37FACCF1,
	0x69E9F0D5, 0x9B8273D6, 0x88D28022, 0x7AB90321,
	0xAE7367CA, 0x5C18E4C9, 0x4F48173D, 0xBD23943E,
	0xF36E6F75, 0x0105EC76, 0x12551F82, 0xE03E9C81,
	0x34F4F86A, 0xC69F7B69, 0xD5CF889D, 0x27A40B9E,
	0x79B737BA, 0x8BDCB4B9, 0x988C474D, 0x6AE7C44E,
	0xBE2DA0A5, 0x4C4623A6, 0x5F16D052, 0xAD7D5351
};

static uint32_t
crc32c(const void *data, uint32_t len)
{
	uint32_t i, crc;
	const uint8_t *buf = (const uint8_t *)data;

	crc = ~0U;
	for (i = 0; i < len; i++)
		CRC32C(crc, buf[i]);
	crc = ~crc;
	return crc;
}

static void
cleanup(void)
{
	if (pd)
		pcap_close(pd);
}

/*
 * Choices of what to output.
 */
typedef enum {
	METADATA_NONE,	/* don't show the metadata */
	METADATA_ALL	/* show all the metadata */
} metadata_output;

typedef enum {
	PAYLOAD_NONE,	/* don't show the payload */
	PAYLOAD_COUNT,	/* show a count of the total number of payloads read */
	PAYLOAD_CRC32C,	/* show the CRC-32C of the payload */
	PAYLOAD_FULL	/* show the payload in full */
} payload_output;

struct callback_info {
	metadata_output metadata;
	payload_output payload;
	uint64_t packet_count;
};

/*
 * Print packet metadata and data.
 */
static void
print_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *p)
{
	struct callback_info *cb_infop = (struct callback_info *)user;

	/* Print nothing if we were asked to. */
	switch (cb_infop->metadata) {

	case METADATA_NONE:
		/* Print no metadata. */
		break;

	case METADATA_ALL:
		/* Print the header info. */
		printf("secs %" PRId64 ", frac %ld, caplen %u, len %u:\n",
		    (int64_t)h->ts.tv_sec, (long)h->ts.tv_usec, h->caplen,
		    h->len);
		break;
	}

	switch (cb_infop->payload) {

	case PAYLOAD_NONE:
		/* Don't print the payload. */
		break;

	case PAYLOAD_COUNT:
		/* Don't print anything now, just count the packet. */
		cb_infop->packet_count++;
		break;

	case PAYLOAD_CRC32C: {
		/* Compute the CRC-32C of the payload and print it. */
		uint32_t payload_crc32c = crc32c(p, h->caplen);
		printf(" 0x%08x\n", payload_crc32c);
		break;
	}

	case PAYLOAD_FULL: {
		/* Print the packet data. */
		bpf_u_int32 i = 0;
		while (i < h->caplen) {
			for (bpf_u_int32 j = 0; j < 16 && i < h->caplen; i++, j++)
				printf(" %02x", p[i]);
			printf("\n");
		}
		break;
	}
	}
}

/*
 * Test the code that reads savefiles.
 *
 * Writes out information about the file, followed by the timestamp,
 * captured length, on-the-network length, and raw hex data of each
 * packet.
 *
 * Future possibilities:
 *
 *  print only the packet metadata by default, and print the data
 *  with -v;
 *
 *  have an option to request microsecond or nanosecond time stamps;
 *
 *  if we add APIs to fully support pcapng, an option to request
 *  that it use that API and that it print the details of each
 *  block that it reads, including options.
 */
int
main(int argc, char **argv)
{
	int op;
	int status;
	struct callback_info cb_info = {
		.metadata = METADATA_ALL,
		.payload = PAYLOAD_FULL,
		.packet_count = 0,
	};
	union {
		uint32_t uint;
		uint8_t bytes[4];
	} byte_order_magic = { .bytes = { 0xa1, 0xb2, 0xc3, 0xd4 } };
	const char *our_byte_order, *swapped_byte_order;

	program_name = set_program_name(argv[0]);

	if (atexit(cleanup))
		error(EX_OSERR, "atexit() failed: %s", pcap_strerror(errno));

	opterr = 0;
	while ((op = getopt(argc, argv, "hm:p:")) != -1) {
		switch (op) {

		case 'h':
			usage(stdout);
			/* NOTREACHED */

		case 'm':
			if (strcmp(optarg, "none") == 0)
				cb_info.metadata = METADATA_NONE;
			else if (strcmp(optarg, "all") == 0)
				cb_info.metadata = METADATA_ALL;
			else {
				usage(stderr);
				/* NOTREACHED */
			}
			break;

		case 'p':
			if (strcmp(optarg, "none") == 0)
				cb_info.payload = PAYLOAD_NONE;
			else if (strcmp(optarg, "count") == 0)
				cb_info.payload = PAYLOAD_COUNT;
			else if (strcmp(optarg, "crc32c") == 0)
				cb_info.payload = PAYLOAD_CRC32C;
			else if (strcmp(optarg, "full") == 0)
				cb_info.payload = PAYLOAD_FULL;
			else {
				usage(stderr);
				/* NOTREACHED */
			}
			break;

		default:
			usage(stderr);
			/* NOTREACHED */
		}
	}

	argc -= optind;
	argv += optind;
	if (argc == 0) {
		usage(stderr);
		/* NOTREACHED */
	}

	/*
	 * Determine our byte order, so we can report the byte order of
	 * the file, which is independent of the host reading it,
	 * rather than whether it's byte-swapped, which depends on the
	 * host reading it.
	 *
	 * That way, both big-endian and little-endian hosts will display
	 * the byte order of a given file the same.
	 */
	if (byte_order_magic.uint == 0xa1b2c3d4) {
		our_byte_order = "big-endian";
		swapped_byte_order = "little-endian";
	} else {
		our_byte_order = "little-endian";
		swapped_byte_order = "big-endian";
	}

	char errbuf[PCAP_ERRBUF_SIZE];
	pd = pcap_open_offline(argv[0], errbuf);
	if (pd == NULL)
		error(EX_NOINPUT, "Failed opening: %s", errbuf);

	switch (cb_info.metadata) {

	case METADATA_NONE:
		/* Don't print the file information. */
		break;

	case METADATA_ALL:
		/* Print the file information. */
		printf("pcap version %d.%d, %s, linktype %s, snaplen %d\n",
		    pcap_major_version(pd), pcap_minor_version(pd),
		    pcap_is_swapped(pd) ? swapped_byte_order : our_byte_order,
		    pcap_datalink_val_to_name(pcap_datalink(pd)),
		    pcap_snapshot(pd));
		break;
	}
	status = pcap_loop(pd, -1, print_packet, (u_char *)&cb_info);
	if (status == PCAP_ERROR)
		error(EX_DATAERR, "failed reading: %s", pcap_geterr(pd));

	/* No errors. Print the packet count if we were asked for it. */
	if (cb_info.payload == PAYLOAD_COUNT)
		printf("packets: %" PRIu64 "\n", cb_info.packet_count);
	exit(EX_OK);
}

static void
usage(FILE *f)
{
	(void)fprintf(f, "%s, with %s\n", program_name,
	    pcap_lib_version());
	(void)fprintf(f, "Usage: %s [ -m <metadata format> ] [ -p <payload format> ] <capture file>\n",
	    program_name);
	(void)fprintf(f, "  or:  %s -h\n", program_name);
	(void)fprintf(f, "       (print the detailed help screen)\n");
	(void)fprintf(f, "\nOptions specific to %s:\n", program_name);
	(void)fprintf(f, "  <metadata format>  what metadata to print for the capture file:\n");
	(void)fprintf(f, "                     'none' or 'all' (the default)\n");
	(void)fprintf(f, "  <payload format>   what payload to print for each packet:\n");
	(void)fprintf(f, "                     'none', 'count', 'crc32c' or 'full' (the default)\n");
	exit(f == stdout ? EX_OK : EX_USAGE);
}
