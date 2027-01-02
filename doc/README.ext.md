# Capturing from other processes

The packets that a dataplane such as [grout](https://github.com/DPDK/grout)
forwards with DPDK never go through the operating system. libpcap can get them
from the dataplane itself, which is called a 'backend' below. They remain two
separate processes that only exchange data: libpcap does not load any code from
the backend, and does not need DPDK.

## How to capture

```
tcpdump -D             (this lists grout:p0, grout:p1, ...)
tcpdump -i grout:p0
```

The part before the colon is the name of a Unix domain socket, here
`/var/run/libpcap/grout`.

* The directory must belong to root, and nobody else can have the right to write
  to it, because anybody who can add a socket can choose what libpcap reads.
  Otherwise, libpcap ignores it.
* The permissions of the socket decide who can capture. No other privilege is
  necessary.

Filters, directions, statistics and nanosecond time stamps work as usual. In
`struct pcap_stat`, `ps_recv` counts the packets that passed the filter,
including the ones in `ps_drop`. Monitor mode and
[**pcap_inject**](https://www.tcpdump.org/manpages/pcap_inject.3pcap.html)(3PCAP)
are not supported. With most backends,
[**pcap_get_selectable_fd**](https://www.tcpdump.org/manpages/pcap_get_selectable_fd.3pcap.html)(3PCAP)
returns -1, so an event loop needs
[**pcap_get_required_select_timeout**](https://www.tcpdump.org/manpages/pcap_get_required_select_timeout.3pcap.html)(3PCAP).

## How to build it

It is enabled on all the systems that have what it needs, except Windows.

| Autoconf             | CMake                | Effect                            |
|----------------------|----------------------|-----------------------------------|
| `--disable-ext`      | `-DDISABLE_EXT=ON`   | do not support it                 |
| `--with-ext-dir=DIR` | `-DPCAP_EXT_DIR=DIR` | another directory for the sockets |

## How to test it

`testprogs/ext-backend` is a backend that makes its own packets, in the same way
as a dataplane: each of its threads has its own ring. It needs neither a
network interface nor any privilege. `make check` uses it to test the packets,
the filters, the counters, and what happens when a backend hangs, dies or sends
invalid data. It also does random things for one second in each mode. To do it
for one minute:

```
TESTRUN_STRESS=60 make check
```

To try it by hand, after `make testprogs`:

```
sudo mkdir -m 755 /var/run/libpcap
sudo testprogs/ext-backend /var/run/libpcap/test &
sudo testprogs/capturetest -i test:p0
```

`tcpdump -i test:p0` does the same if it uses this version of libpcap.

## How to write a backend

All the messages and structures are in [`<pcap/ext.h>`](../pcap/ext.h), which a
backend can copy. `testprogs/ext-backend.c` is an example.

### Messages

* A connection to the socket is one capture, and closing it ends the capture.
* libpcap sends a request and waits for its response, which has the same type.
  First HELLO, then either LIST, or START and any number of FILTER requests.
* The integers are in the byte order of the host. The reserved fields are 0.
* Both sides ignore what is after the fields that they know, and read the fields
  that they do not receive as 0. So new fields do not need a new version.
* If `status` is not 0, the request failed, and the payload is a text for the
  user.
* libpcap waits at most 0.5 second for the whole list of devices, and 5 seconds
  for any other response.
* A message has at most 1 MiB of payload, a list at most 16384 devices, and a
  capture at most 4096 rings.
* The backend chooses how to send the packets, among the modes that libpcap
  supports: in rings or in the socket.

### Ring mode

This is for a dataplane, whose threads (the *workers*) must not make system
calls. The response to START comes with two descriptors (`SCM_RIGHTS`): the
packets, that libpcap can only read, and the index, that it can write. On
Linux, libpcap requires `F_SEAL_SHRINK` on both, because it would crash if the
backend truncated them.

* There is one ring for each worker. Ring `i` starts with a
  `struct pcap_ext_ring` at `i * ring_stride`, its records start `ring_offset`
  bytes later, and its `tail` is the element `i` of the index.
* `head` and `tail` count bytes, start at 0 and wrap at 2^32. `ring_size` is a
  power of 2, at most 2^30, and at least two times the longest record.
* A record is never split: the worker fills the end of the ring with a record
  that has the flag `PCAP_EXT_PKT_PAD` instead.
* The worker writes a record, then stores `head` with release semantics. When
  there is not enough space, it loads `tail` with acquire semantics, and if
  there is still not enough, it drops the packet and counts it.
* The worker never waits, and never signals that there is a packet.
* A process that captures can write anything in `tail`. A worker must only use
  it to compute the free space, never to compute an address.

### Stream mode

This is for a simple backend. After the response to START, it sends PACKETS
messages with one or more records. It must not wait for libpcap when the socket
is full: it drops the packets and counts them. libpcap sends STATS to get the
counters.

### Filters

A backend that sets `PCAP_EXT_CAP_FILTER` gets the direction and the program of
the filter. It must validate the program, and it can refuse it: then libpcap
sends an empty program and filters the packets itself. The response means that
all the workers use the new filter.

### End of the capture

A backend that ends a capture must publish its last packets before it closes the
connection, because libpcap reads all of them before it returns an error.
