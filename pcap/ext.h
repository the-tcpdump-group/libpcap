/*
 * Copyright (c) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * Interface between libpcap and the backends, which are other processes that
 * capture packets for it. Applications that use libpcap do not need this
 * file. See doc/README.ext.md.
 */

#ifndef lib_pcap_ext_h
#define lib_pcap_ext_h

#include <pcap/pcap-inttypes.h>

#define PCAP_EXT_MAGIC		0x50455854U
#define PCAP_EXT_VERSION	1
#define PCAP_EXT_MAX_LEN	(1U << 20)

struct pcap_ext_hdr {
	uint32_t len;		/* payload bytes after this header */
	uint16_t type;		/* PCAP_EXT_HELLO, ... */
	uint16_t status;	/* 0 in requests */
};

/* Message types. */
#define PCAP_EXT_HELLO		1
#define PCAP_EXT_LIST		2
#define PCAP_EXT_START		3
#define PCAP_EXT_FILTER		4
#define PCAP_EXT_STATS		5	/* stream mode only */
#define PCAP_EXT_PACKETS	6	/* stream mode only */

/* Status codes. */
#define PCAP_EXT_OK		0
#define PCAP_EXT_ERROR		1
#define PCAP_EXT_NO_SUCH_DEVICE	2
#define PCAP_EXT_PERM_DENIED	3
#define PCAP_EXT_BUSY		4
#define PCAP_EXT_NOT_SUPPORTED	5
#define PCAP_EXT_BAD_VERSION	6

/* HELLO, request and response. This message never changes. */
struct pcap_ext_hello {
	uint32_t magic;
	uint16_t version_min;	/* response: both are the version */
	uint16_t version_max;	/* chosen by the backend */
	uint32_t caps;
	uint32_t reserved;
};
#define PCAP_EXT_CAP_RING	0x1	/* ring mode */
#define PCAP_EXT_CAP_STREAM	0x2	/* stream mode */
#define PCAP_EXT_CAP_FILTER	0x4	/* backend can run BPF */

#define PCAP_EXT_NAME_SIZE	64
#define PCAP_EXT_DESCR_SIZE	128

/* LIST: empty request; response is this, then "count" devices. */
struct pcap_ext_list {
	uint32_t count;
	uint32_t more;		/* 1: another LIST response follows */
};
struct pcap_ext_dev {
	/* Both are NUL-terminated, and the description can be empty. */
	char name[PCAP_EXT_NAME_SIZE];
	char description[PCAP_EXT_DESCR_SIZE];
	uint32_t flags;		/* PCAP_IF_* */
	uint32_t linktype;	/* LINKTYPE_* */
};

/* START request. */
struct pcap_ext_start {
	char name[PCAP_EXT_NAME_SIZE];	/* as in LIST, NUL-terminated */
	uint32_t snaplen;
	uint32_t buffer_size;	/* total bytes, 0: backend default */
	uint32_t flags;
	uint32_t reserved;
};
#define PCAP_EXT_START_PROMISC	0x1

/* START response. In stream mode, fields from nrings on are 0. */
struct pcap_ext_started {
	uint32_t mode;		/* PCAP_EXT_CAP_RING or _STREAM */
	uint32_t linktype;	/* LINKTYPE_* */
	uint32_t snaplen;	/* value in effect */
	uint32_t nrings;
	uint32_t ring_size;	/* bytes of records, power of 2 */
	uint32_t ring_offset;	/* from ring start to its records */
	uint64_t ring_stride;	/* from one ring to the next */
	uint64_t data_len;	/* size of the packet segment */
	uint64_t index_len;	/* size of the index segment */
};

/* The descriptors that come with this response in ring mode. */
#define PCAP_EXT_SEG_PACKETS	0
#define PCAP_EXT_SEG_INDEX	1
#define PCAP_EXT_NSEGS		2

/* Limits of "ring_size". */
#define PCAP_EXT_MAX_RING_SIZE	(1U << 30)
#define PCAP_EXT_MIN_RECORDS	2	/* of the longest packets */

/* FILTER request; the response has no payload. */
struct pcap_ext_insn {
	uint16_t code;
	uint8_t jt;
	uint8_t jf;
	uint32_t k;
};
struct pcap_ext_filter {
	uint32_t direction;	/* PCAP_EXT_PKT_IN | PCAP_EXT_PKT_OUT */
	uint32_t ninsns;	/* 0: accept everything */
	/* struct pcap_ext_insn insns[ninsns]; */
};

/* STATS: empty request; this response. */
struct pcap_ext_stats {
	uint64_t accepted;	/* passed the filter, drops included */
	uint64_t dropped;	/* lost because the reader was slow */
};

/* The records and the rings start at a multiple of this. */
#define PCAP_EXT_ALIGN		8

/* A captured packet, in both modes. "caplen" bytes follow. */
struct pcap_ext_pkt {
	uint32_t rec_len;	/* whole record, see PCAP_EXT_ALIGN */
	uint32_t flags;
	uint32_t caplen;
	uint32_t len;		/* original length */
	int64_t ts_ns;		/* since the Unix epoch, UTC */
	uint32_t dev_index;	/* backend's number for the device */
	uint32_t reserved;
};
#define PCAP_EXT_PKT_PAD	0x1	/* skip this record */
#define PCAP_EXT_PKT_IN		0x2
#define PCAP_EXT_PKT_OUT	0x4

/* Size of the next two structures, to avoid false sharing. */
#define PCAP_EXT_CACHE_LINE	128

/* Start of each ring in the packet segment; written by the worker. */
struct pcap_ext_ring {
	uint32_t head;		/* bytes ever written, modulo 2^32 */
	uint32_t reserved;
	uint64_t accepted;	/* as in struct pcap_ext_stats */
	uint64_t dropped;
	uint8_t pad[PCAP_EXT_CACHE_LINE - 2 * sizeof(uint32_t) -
	    2 * sizeof(uint64_t)];
};

/* One per ring in the index segment; written by the reader. */
struct pcap_ext_index {
	uint32_t tail;		/* bytes ever released, modulo 2^32 */
	uint8_t pad[PCAP_EXT_CACHE_LINE - sizeof(uint32_t)];
};

#endif /* lib_pcap_ext_h */
