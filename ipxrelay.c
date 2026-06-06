/* ----------------------------------------------------------------------- *
 *   
 *   Copyright 2010-2011 H. Peter Anvin - All Rights Reserved
 *
 *   Permission is hereby granted, free of charge, to any person
 *   obtaining a copy of this software and associated documentation
 *   files (the "Software"), to deal in the Software without
 *   restriction, including without limitation the rights to use,
 *   copy, modify, merge, publish, distribute, sublicense, and/or
 *   sell copies of the Software, and to permit persons to whom
 *   the Software is furnished to do so, subject to the following
 *   conditions:
 *   
 *   The above copyright notice and this permission notice shall
 *   be included in all copies or substantial portions of the Software.
 *   
 *   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 *   EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
 *   OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 *   NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
 *   HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
 *   WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 *   FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 *   OTHER DEALINGS IN THE SOFTWARE.
 *
 * ----------------------------------------------------------------------- */

#include <stdbool.h>
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <getopt.h>
#include <string.h>
#include <inttypes.h>
#include <time.h>
#ifdef __WIN32__
# ifndef _WIN32_WINNT
#  define _WIN32_WINNT 0x0501	/* Windows XP/2003 or higher */
# endif
# include <winsock2.h>
# include <ws2tcpip.h>
# include "lib/sysexits.h"
typedef int socklen_t;
#else
# include <sysexits.h>
# include <unistd.h>
# include <sys/socket.h>
# include <sys/types.h>
# include <sys/time.h>
# include <arpa/inet.h>
# include <netinet/in.h>
# include <netdb.h>
#endif

#include "ipx.h"
#include "trunk.h"

#ifndef AI_ADDRCONFIG
# define AI_ADDRCONFIG 0
#endif

#define VERSION_STRING "0.2j"

const char *_progname;

static struct option long_options[] = {
  { "help",        0, 0, 'h' },
  { "version",     0, 0, 'V' },
  { "port",        1, 0, 'p' },
  { "address",     1, 0, 'a' },
  { "timeout",     1, 0, 't' },
  { "foreground",  0, 0, 'F' },
  { "pidfile",     1, 0, 'P' },
  { "peer",        1, 0, 'r' },
  { "dedup",       1, 0, 'D' },
  { "secret-file", 1, 0, 'k' },
  { 0, 0, 0, 0 }
};
static const char short_options[] = "hVp:a:t:FP:r:D:k:";

static void usage(void)
{
    fprintf(stderr, "Usage: %s [options]\n"
	    "  --help         -h  Print this help\n"
	    "  --version      -V  Print current version\n"
	    "  --port         -p  Specify port to listen on\n"
	    "  --address      -a  Specify local address to listen on\n"
	    "  --timeout      -t  Timeout before dropping a client\n"
	    "  --foreground   -F  Run in the foreground\n"
	    "  --pidfile      -P  Write the process ID to a file\n"
	    "  --peer         -r  Bridge to a peer relay (host[:port]); repeatable\n"
	    "  --dedup        -D  Suppress duplicate broadcasts for N seconds\n"
	    "                     (loop mitigation for meshed peers; 0 = off)\n"
	    "  --secret-file  -k  Authenticate trunks with the key in this file\n"
	    "                     (removes the need for a VPN under the trunk)\n"
	    , _progname);
}

struct opts {
    const char *address;
    const char *pidfile;
    unsigned int port;
    unsigned int timeout;
    unsigned int dedup;		/* broadcast dedup window, seconds; 0 = off */
    bool foreground;
} opt = {
    .address    = NULL,
    .pidfile    = NULL,
    .port       = 213,
    .timeout    = 900,
    .dedup      = 0,
    .foreground = false,
};


union sock_addr {
    struct sockaddr     sa;
    struct sockaddr_in  sin;
#if 0 /* HAVE_IPV6 */
    struct sockaddr_in6 sin6;
#endif
};

struct ipx_client {
    struct ipx_client *next, *prev;
    time_t last_seen;
    struct ipx_addr ipx;
    struct sockaddr_in sin;
};

static struct ipx_client client_head =
{
    .next = &client_head,
    .prev = &client_head,
};

/*
 * Trunk links to peer relays.  Unlike clients these are configured at
 * startup with --peer and never expire.  A frame arriving from a trunk is
 * injected into the local segment (and forwarded to the other trunks)
 * rather than treated as originating from a registering client.
 */
struct ipx_trunk {
    struct ipx_trunk *next;
    struct sockaddr_in sin;
    uint64_t peer_epoch;	/* last authenticated epoch seen from this peer */
    uint64_t rwin_top;		/* highest accepted sequence number */
    uint64_t rwin_mask;		/* replay window: bit i set => (rwin_top - i) seen */
};

static struct ipx_trunk *trunk_head;

/*
 * Trunk authentication.  When a shared secret is configured with
 * --secret-file, frames between peer relays are wrapped in a SipHash-2-4
 * authenticated envelope so a spoofed source address cannot inject trunk
 * traffic, removing the need for a VPN under the trunk.  Disabled (and the
 * relay falls back to source-address trust) when no secret is given.
 * Clients are never authenticated, so DOSBox compatibility is unaffected.
 */
static bool trunk_auth;
static uint8_t trunk_key[16];
static uint64_t our_epoch;	/* this relay's boot nonce */
static uint64_t our_seq;	/* monotonic sequence for frames we send */

/*
 * Forwarding database: maps a remote node address to the trunk it was last
 * heard on, so unicast to that node goes to one trunk instead of being
 * flooded.  Learned from the source address of every frame seen on a trunk.
 */
struct fdb_entry {
    struct fdb_entry *next;
    struct ipx_addr node;
    struct ipx_trunk *via;
    time_t last_seen;
};

#define FDB_HASH 256
static struct fdb_entry *fdb[FDB_HASH];
static time_t fdb_last_aged;

static void fdb_age(time_t now);

/*
 * Simple timeout to make sure that stale clients don't hog memory
 * indefinitely due to no activity at all.  Note that there is no
 * point to run the timeout if there are no currently registered
 * clients, so disable the timeout in that case so that an idle server
 * can consume zero CPU resources.
 */

/*
 * Set the receive timeout.  Windows expects SO_RCVTIMEO as a DWORD of
 * milliseconds; POSIX expects a struct timeval.
 */
static void set_rcvtimeout(int fd, unsigned int seconds)
{
#ifdef __WIN32__
    DWORD timeout = seconds * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
	       sizeof timeout);
#else
    struct timeval timeout;

    timeout.tv_sec  = seconds;
    timeout.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (void *)&timeout, sizeof timeout);
#endif
}

static void enable_timeout(int fd)
{
    set_rcvtimeout(fd, opt.timeout);
}

static void disable_timeout(int fd)
{
    set_rcvtimeout(fd, 0);
}

static void cleanup_timeouts(int fd, time_t now)
{
    struct ipx_client *c, *p;

    c = client_head.prev;

    while (c != &client_head &&
	   (unsigned int)(now - c->last_seen) > opt.timeout) {
	p = c->prev;
	p->next = c->next;
	c->next->prev = p;
	free(c);
	c = p;
    }

    if (client_head.next == &client_head)
	disable_timeout(fd);

    /*
     * Age out stale forwarding entries too, but at most once a second: this
     * runs per packet and a full sweep of the table is wasteful otherwise.
     */
    if (now != fdb_last_aged) {
	fdb_age(now);
	fdb_last_aged = now;
    }
}

static void bump_timeout(struct ipx_client *c, time_t now)
{
    /* Remove from list */
    c->prev->next = c->next;
    c->next->prev = c->prev;

    /* Update time */
    c->last_seen = now;

    /* Add to head of list */
    c->next = client_head.next;
    c->prev = &client_head;
    client_head.next = c;
    c->next->prev    = c;
}

static struct ipx_client *find_client(const struct sockaddr *from,
				      const struct ipx_addr *src_addr)
{
    struct ipx_client *c;

    /* Note: this disallows further routing of packets.  That's okay. */

    for (c = client_head.next; c != &client_head; c = c->next) {
	if (!memcmp(from, &c->sin, sizeof c->sin) &&
	    !memcmp(src_addr, &c->ipx, sizeof c->ipx)) {
	    return c;
	}
    }

    return NULL;
}

static int send_to_addr(int fd, const struct sockaddr_in *to,
			const void *data, int len)
{
    return sendto(fd, data, len, 0, (const struct sockaddr *)to,
		  sizeof *to) != len;
}

static int send_ipx_packet(int fd, const struct ipx_client *ipx,
			   const void *data, int len)
{
    return send_to_addr(fd, &ipx->sin, data, len);
}

static int register_client(int fd, const struct ipx_header *hdr,
			   const struct sockaddr *from, time_t now)
{
    struct ipx_client *c;
    struct ipx_header reply;

    if (!is_ipx_null(&hdr->src_addr))
	return -1;

    /*
     * A current DOSBOX registration packet carries no payload.
     */
    if (htons(hdr->length) != sizeof *hdr)
	return -1;

    c = malloc(sizeof *c);
    if (!c)
	return -1;

    memcpy(&c->sin, from, sizeof c->sin);

    c->ipx.network = 0;
    c->ipx.ip_addr = c->sin.sin_addr.s_addr;
    c->ipx.ip_port = c->sin.sin_port;

    /* Update time */
    c->last_seen = now;

    /* Add to head of list */
    c->next = client_head.next;
    c->prev = &client_head;
    client_head.next = c;
    c->next->prev    = c;

    /* Was this the first client? */
    if (c->next == &client_head)
	enable_timeout(fd);

    /* Send an acknowledgement packet */
    reply.checksum     = 0xffff;
    reply.length       = htons(sizeof reply);
    reply.ptype        = 0;
    reply.transcontrol = 0;
    reply.dst_addr     = c->ipx;
    reply.dst_sock     = hdr->src_sock;
    reply.src_addr     = hdr->dst_addr;
    reply.src_sock     = hdr->dst_sock;

    return send_ipx_packet(fd, c, &reply, sizeof reply);
}

static unsigned int fdb_hash(const struct ipx_addr *node)
{
    uint32_t h = node->ip_addr * 2654435761u + node->ip_port;
    return (h ^ (h >> 15)) & (FDB_HASH - 1);
}

static void fdb_learn(const struct ipx_addr *node, struct ipx_trunk *via,
		      time_t now)
{
    unsigned int i = fdb_hash(node);
    struct fdb_entry *e;

    for (e = fdb[i]; e; e = e->next) {
	if (!memcmp(&e->node, node, sizeof *node)) {
	    e->via = via;
	    e->last_seen = now;
	    return;
	}
    }

    e = malloc(sizeof *e);
    if (!e)
	return;

    e->node = *node;
    e->via = via;
    e->last_seen = now;
    e->next = fdb[i];
    fdb[i] = e;
}

static struct ipx_trunk *fdb_lookup(const struct ipx_addr *node)
{
    struct fdb_entry *e;

    for (e = fdb[fdb_hash(node)]; e; e = e->next)
	if (!memcmp(&e->node, node, sizeof *node))
	    return e->via;

    return NULL;
}

/* Drop forwarding entries not heard from within the client timeout. */
static void fdb_age(time_t now)
{
    struct fdb_entry **pp, *e;
    unsigned int i;

    for (i = 0; i < FDB_HASH; i++) {
	pp = &fdb[i];
	while ((e = *pp)) {
	    if ((unsigned int)(now - e->last_seen) > opt.timeout) {
		*pp = e->next;
		free(e);
	    } else {
		pp = &e->next;
	    }
	}
    }
}

static struct ipx_trunk *find_trunk(const struct sockaddr_in *from)
{
    struct ipx_trunk *t;

    for (t = trunk_head; t; t = t->next)
	if (t->sin.sin_addr.s_addr == from->sin_addr.s_addr &&
	    t->sin.sin_port == from->sin_port)
	    return t;

    return NULL;
}

static struct ipx_client *find_local_dst(const struct ipx_addr *dst)
{
    struct ipx_client *c;

    for (c = client_head.next; c != &client_head; c = c->next)
	if (!memcmp(&c->ipx, dst, sizeof *dst))
	    return c;

    return NULL;
}

/*
 * Broadcast dedup cache.  A broadcast circulating a loop of meshed peers
 * arrives repeatedly, identical except for the transcontrol hop count.  When
 * dedup is enabled we hash each broadcast (ignoring transcontrol) and drop a
 * frame whose signature was seen within the window, so each relay forwards a
 * given broadcast at most once.  Off by default: trees and point-to-point
 * links have no loops, and content hashing would otherwise risk dropping a
 * legitimately repeated broadcast.
 */
#define DEDUP_SIZE 1024

struct dedup_entry {
    uint64_t sig;
    time_t   when;
};

static struct dedup_entry dedup_ring[DEDUP_SIZE];
static unsigned int dedup_pos;

/* FNV-1a over the frame, treating the transcontrol byte (offset 4) as zero. */
static uint64_t frame_sig(const void *data, int len)
{
    const uint8_t *p = data;
    uint64_t h = 1469598103934665603ull;
    int i;

    for (i = 0; i < len; i++) {
	h ^= (i == 4) ? 0 : p[i];
	h *= 1099511628211ull;
    }
    return h;
}

/*
 * Return true if this frame is a recent duplicate (and should be dropped).
 * Otherwise record it and return false.  A no-op when dedup is disabled.
 */
static bool dedup_seen(const void *data, int len, time_t now)
{
    uint64_t sig;
    unsigned int i;

    if (!opt.dedup)
	return false;

    sig = frame_sig(data, len);

    for (i = 0; i < DEDUP_SIZE; i++)
	if (dedup_ring[i].sig == sig &&
	    (unsigned int)(now - dedup_ring[i].when) <= opt.dedup)
	    return true;

    dedup_ring[dedup_pos].sig  = sig;
    dedup_ring[dedup_pos].when = now;
    dedup_pos = (dedup_pos + 1) % DEDUP_SIZE;
    return false;
}

/*
 * Anti-replay for a trunk, using a 64-entry sliding window over sequence
 * numbers.  A new epoch (peer restart) resets the window.  Returns true if
 * the frame is a replay (or too old) and should be dropped.
 */
static bool replay_reject(struct ipx_trunk *t, uint64_t epoch, uint64_t seq)
{
    uint64_t d;

    if (epoch != t->peer_epoch) {
	t->peer_epoch = epoch;
	t->rwin_top = seq;
	t->rwin_mask = 1;
	return false;
    }

    if (seq > t->rwin_top) {
	d = seq - t->rwin_top;
	t->rwin_mask = (d >= 64) ? 0 : (t->rwin_mask << d);
	t->rwin_mask |= 1;
	t->rwin_top = seq;
	return false;
    }

    d = t->rwin_top - seq;
    if (d >= 64)
	return true;			/* older than the window */
    if (t->rwin_mask & ((uint64_t)1 << d))
	return true;			/* already seen */
    t->rwin_mask |= (uint64_t)1 << d;
    return false;
}

/*
 * Send an IPX frame out a trunk, wrapping it in an authenticated envelope
 * when a shared secret is configured.
 */
static int send_trunk(int fd, const struct ipx_trunk *t,
		      const void *ipx, int len)
{
    if (trunk_auth) {
	uint8_t out[IPX_TRUNK_HDRLEN + 65536];
	int n = trunk_wrap(out, ipx, len, trunk_key, our_epoch, ++our_seq);
	return send_to_addr(fd, &t->sin, out, n);
    }
    return send_to_addr(fd, &t->sin, ipx, len);
}

static int ipx_relay_server(int fd)
{
    time_t now;
    union {
	struct ipx_header hdr;
	char buf[65536];
    } pkt;
    struct sockaddr from;
    socklen_t fromlen;
    int len, hlen;
    struct ipx_client *s, *d;
    struct ipx_trunk *in_trunk, *t;
    uint8_t in_tc;

    now = time(NULL);

    while (1) {
	/* Potentially redundant, but if so very cheap so we don't care */
	cleanup_timeouts(fd, now);

        fromlen = sizeof from;
	len = recvfrom(fd, (void *)pkt.buf, sizeof pkt, 0, &from, &fromlen);
	now = time(NULL);

	if ((size_t)fromlen < sizeof(struct sockaddr_in))
	    continue;	/* WTF? */

	s = NULL;
	in_trunk = find_trunk((const struct sockaddr_in *)&from);

	/*
	 * In authenticated mode a frame from a configured peer must carry a
	 * valid trunk envelope; unwrap it to the bare IPX frame before any
	 * further processing.  A forged or replayed envelope is dropped here.
	 * Client frames (non-peer sources) are never wrapped.
	 */
	if (trunk_auth && in_trunk) {
	    uint64_t epoch, seq;
	    int ilen = trunk_unwrap((uint8_t *)pkt.buf, len, trunk_key,
				    &epoch, &seq);
	    if (ilen < 0)
		continue;
	    if (replay_reject(in_trunk, epoch, seq))
		continue;
	    memmove(pkt.buf, pkt.buf + IPX_TRUNK_HDRLEN, ilen);
	    len = ilen;
	}

	if (len < (int)sizeof(struct ipx_header))
	    continue;

	if (pkt.hdr.checksum != 0xffff)
	    continue;

	hlen = ntohs(pkt.hdr.length);
	if (hlen < 30 || hlen > len)
	    continue;

	/* Network number is always zero: one flat bridged segment */
	if (pkt.hdr.dst_addr.network | pkt.hdr.src_addr.network)
	    continue;

	/*
	 * A frame from a configured peer is a trunk frame carrying remote
	 * nodes: learn its source for reverse unicast.  Otherwise it is a
	 * local client, which may be registering and must match a known node
	 * before we relay anything from it.
	 */
	if (in_trunk) {
	    fdb_learn(&pkt.hdr.src_addr, in_trunk, now);
	} else {
	    if (is_ipx_null(&pkt.hdr.dst_addr)) {
		/* Sent to the null address: registration packet */
		register_client(fd, &pkt.hdr, &from, now);
		continue;
	    }

	    s = find_client(&from, &pkt.hdr.src_addr);
	    if (!s)
		continue;

	    bump_timeout(s, now);

	    /* Handle timeouts here rather than sending to a dead client */
	    cleanup_timeouts(fd, now);
	}

	in_tc = pkt.hdr.transcontrol;	/* hop count as received */

	if (is_ipx_bcst(&pkt.hdr.dst_addr)) {
	    /* Drop a broadcast already seen circulating a meshed loop. */
	    if (dedup_seen(pkt.buf, hlen, now))
		continue;

	    /* Broadcast: to every local client except the sender... */
	    pkt.hdr.transcontrol = 0;
	    for (d = client_head.next; d != &client_head; d = d->next)
		if (d != s)
		    send_ipx_packet(fd, d, pkt.buf, hlen);

	    /* ...and out every trunk except the one it arrived on. */
	    if (in_tc < IPX_HOP_LIMIT) {
		pkt.hdr.transcontrol = in_tc + 1;
		for (t = trunk_head; t; t = t->next)
		    if (t != in_trunk)
			send_trunk(fd, t, pkt.buf, hlen);
	    }
	} else {
	    d = find_local_dst(&pkt.hdr.dst_addr);
	    if (d) {
		/* Destination is on this segment. */
		pkt.hdr.transcontrol = 0;
		send_ipx_packet(fd, d, pkt.buf, hlen);
	    } else if (in_tc < IPX_HOP_LIMIT) {
		/* Off-segment: the learned trunk, else flood all trunks. */
		t = fdb_lookup(&pkt.hdr.dst_addr);
		pkt.hdr.transcontrol = in_tc + 1;
		if (t) {
		    if (t != in_trunk)
			send_trunk(fd, t, pkt.buf, hlen);
		} else {
		    for (t = trunk_head; t; t = t->next)
			if (t != in_trunk)
			    send_trunk(fd, t, pkt.buf, hlen);
		}
	    }
	}
    }

    return -1;
}	


static int set_sock_addr(const char *host, union sock_addr *s, char **name)
{
    struct addrinfo *addrResult;
    struct addrinfo hints;
    int err;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = s->sa.sa_family;
    hints.ai_flags = AI_CANONNAME | AI_ADDRCONFIG;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    err = getaddrinfo(host, NULL, &hints, &addrResult);
    if (err)
        return err;
    if (addrResult == NULL)
        return EAI_NONAME;
    memcpy(s, addrResult->ai_addr, addrResult->ai_addrlen);
    if (name) {
        if (addrResult->ai_canonname)
            *name = strdup(addrResult->ai_canonname);
        else
            *name = strdup(host);
    }
    freeaddrinfo(addrResult);
    return 0;
}

/*
 * Add a peer relay as a trunk.  Accepts "host" or "host:port"; the port
 * defaults to our own listen port.  IPv4 only, matching the rest of the
 * server.
 */
static int add_trunk(const char *hostport)
{
    char host[256];
    const char *colon;
    unsigned long port = opt.port;
    union sock_addr sa;
    struct ipx_trunk *t;
    char *ep;
    int err;

    colon = strrchr(hostport, ':');
    if (colon) {
	size_t hlen = colon - hostport;
	if (hlen == 0 || hlen >= sizeof host)
	    return -1;
	memcpy(host, hostport, hlen);
	host[hlen] = '\0';
	port = strtoul(colon + 1, &ep, 10);
	if (*ep || port == 0 || port > 65535)
	    return -1;
    } else {
	if (strlen(hostport) >= sizeof host)
	    return -1;
	strcpy(host, hostport);
    }

    memset(&sa, 0, sizeof sa);
    sa.sa.sa_family = AF_INET;
    err = set_sock_addr(host, &sa, NULL);
    if (err) {
	fprintf(stderr, "%s: cannot resolve peer: %s: %s\n",
		_progname, host, gai_strerror(err));
	return -1;
    }
    sa.sin.sin_port = htons((uint16_t)port);

    t = malloc(sizeof *t);
    if (!t)
	return -1;
    t->sin = sa.sin;
    t->peer_epoch = 0;
    t->rwin_top = 0;
    t->rwin_mask = 0;
    t->next = trunk_head;
    trunk_head = t;
    return 0;
}

/*
 * Load the shared trunk secret from a file and enable trunk authentication.
 * The first 16 bytes are used as the SipHash key; the file must hold at least
 * that much random key material.
 */
static int load_secret(const char *path)
{
    FILE *f;
    size_t n;

    f = fopen(path, "rb");
    if (!f) {
	fprintf(stderr, "%s: cannot open secret file: %s: %s\n",
		_progname, path, strerror(errno));
	return -1;
    }

    n = fread(trunk_key, 1, sizeof trunk_key, f);
    fclose(f);

    if (n < sizeof trunk_key) {
	fprintf(stderr, "%s: secret file %s must contain at least %zu bytes\n",
		_progname, path, sizeof trunk_key);
	return -1;
    }

    trunk_auth = true;
    return 0;
}

/*
 * Basic stuff for a daemon to do.  Is there any equivalent for Windows?
 */
static void daemonize_and_write_pidfile(void)
{
#ifndef __WIN32__
  FILE *pidfile = NULL;

  if (opt.pidfile)
      pidfile = fopen(opt.pidfile, "w");
  
  if (!opt.foreground)
      daemon(0, 0);

  if (pidfile) {
      fprintf(pidfile, "%lu\n", (unsigned long)getpid());
      fclose(pidfile);
  }
#endif
}

int main(int argc, char *argv[])
{
    int c;
    char *ep;
    int fd = -1;
    const char *peers[64];
    int npeers = 0;
    int i;

    _progname = argv[0];

#ifdef __WIN32__
    {
	WSADATA wsa;
	if (WSAStartup(MAKEWORD(2, 2), &wsa)) {
	    fprintf(stderr, "%s: WSAStartup failed\n", _progname);
	    exit(EX_OSERR);
	}
    }
#endif

    while ((c = getopt_long(argc, argv, short_options, long_options, NULL))
	   != -1) {
	switch (c) {
	case 'h':
	    usage();
	    exit(0);
	case 'V':
	    printf("%s: version %s\n", _progname, VERSION_STRING);
	    exit(0);
	case 'p':
	    opt.port = strtoul(optarg, &ep, 10);
	    if (*ep || opt.port > 65535) {
		usage();
		exit(EX_USAGE);
	    }
	    break;
	case 'a':
	    opt.address = optarg;
	    break;
	case 't':
	    opt.timeout = strtoul(optarg, &ep, 10);
	    if (*ep) {
		usage();
		exit(EX_USAGE);
	    }
	    break;
	case 'F':
	    opt.foreground = true;
	    break;
	case 'P':
	    opt.pidfile = optarg;
	    break;
	case 'r':
	    if (npeers >= (int)(sizeof peers / sizeof peers[0])) {
		fprintf(stderr, "%s: too many --peer entries\n", _progname);
		exit(EX_USAGE);
	    }
	    peers[npeers++] = optarg;
	    break;
	case 'D':
	    opt.dedup = strtoul(optarg, &ep, 10);
	    if (*ep) {
		usage();
		exit(EX_USAGE);
	    }
	    break;
	case 'k':
	    if (load_secret(optarg))
		exit(EX_NOINPUT);
	    break;
	default:
	    usage();
	    exit(EX_USAGE);
	}
    }

    if (optind != argc) {
      usage();
      exit(EX_USAGE);
    }

    /* Resolve peers after option parsing so --peer can default to --port. */
    for (i = 0; i < npeers; i++) {
	if (add_trunk(peers[i])) {
	    fprintf(stderr, "%s: invalid peer: %s\n", _progname, peers[i]);
	    exit(EX_USAGE);
	}
    }

    if (fd < 0) {
	int err;
	union sock_addr sa;

	/*** XXX: Fix hardcoded IPv4 assumptions here ***/

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
	    perror(_progname);
	    exit(EX_OSERR);
	}

	memset(&sa, 0, sizeof sa);
	sa.sa.sa_family = AF_INET;
	if (opt.address) {
	    err = set_sock_addr(opt.address, &sa, NULL);
	    if (err) {
		fprintf(stderr, "%s: cannot resolve bind address: %s: %s\n",
			_progname, opt.address, gai_strerror(err));
		exit(EX_NOINPUT);
	    }
	} else {
	    sa.sin.sin_addr.s_addr = INADDR_ANY;
	}
	sa.sin.sin_port = htons(opt.port);

	if (bind(fd, &sa.sa, sizeof sa.sin) < 0) {
	    fprintf(stderr, "%s: cannot bind to port: %s\n",
		    _progname, strerror(errno));
	    exit(EX_OSERR);
	}
    }

    daemonize_and_write_pidfile();

    /*
     * Boot nonce for authenticated trunks, chosen after daemonizing so it
     * reflects the final PID.  A peer restart yields a fresh epoch, which
     * resets the receiver's replay window.
     */
    our_epoch = (uint64_t)time(NULL) << 16;
#ifndef __WIN32__
    our_epoch ^= (uint64_t)(getpid() & 0xffff);
#endif
    our_seq = 0;

    return ipx_relay_server(fd);
}
