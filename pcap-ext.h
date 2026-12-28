/*
 * Copyright (c) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * Prototypes for the capture from other processes.
 */

#include <sys/types.h>

int pcapint_ext_findalldevs(pcap_if_list_t *devlistp, char *errbuf);
pcap_t *pcapint_ext_create(const char *device, char *ebuf, int *is_ours);
int pcapint_ext_is_device(const char *device);

struct pcapint_ext_settings {
	const char *directory;		/* of the sockets */
	uid_t directory_owner;
	unsigned list_timeout;		/* in milliseconds */
	unsigned response_timeout;	/* in milliseconds */
};

extern struct pcapint_ext_settings pcapint_ext_settings;
