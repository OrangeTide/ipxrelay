/* ipxinject.c : synthetic IPX-over-UDP packet injector for testing ipxrelay */
/* Jon Mayo. PUBLIC DOMAIN (CC0-1.0) */

#include <stdbool.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "ipx.h"
#include "trunk.h"

/*
 * A line-oriented driver for poking an ipxrelay instance with hand-crafted
 * IPX frames.  Two roles share one binary:
 *
 *   client role  - bind an ephemeral (or fixed) port, register, then send
 *                  unicast/broadcast frames the way a DOSBox node would.
 *   trunk  role  - bind the exact port a relay lists in its --peer config and
 *                  forge frames with arbitrary src_addr and transcontrol, to
 *                  exercise forwarding, split horizon, TTL and dedup.
 *
 * Commands are read one per line from stdin so the test harness can drive it
 * from plain sh.  See usage() for the command list.
 */

#define TEST_SOCKET 0x4000	/* arbitrary IPX socket number for test frames */

static const char *progname;

static int sock = -1;
static struct sockaddr_in server;
static unsigned int timeout_sec = 2;

static struct ipx_addr cur_src = { 0, 0, 0 };	/* source node for sends */
static uint8_t cur_tc = 0;			/* transcontrol for next send */

/*
 * Raw header overrides for forging malformed frames.  The negative/zero
 * defaults mean "use the correct value"; once set they persist for the rest
 * of the run.  Used to exercise the relay's frame-validation guards.
 */
static int      ov_cksum   = -1;	/* >=0 overrides the checksum field */
static long     ov_hlen    = -1;	/* >=0 overrides the IPX length field */
static long     ov_wirelen = -1;	/* >=0 overrides the bytes actually sent */
static uint32_t ov_dstnet  = 0;		/* nonzero overrides dst network number */
static uint32_t ov_srcnet  = 0;		/* nonzero overrides src network number */
static bool     ov_badmac  = false;	/* corrupt the MAC on the next send */

/*
 * Authenticated trunk mode: when a secret is loaded the injector behaves as a
 * trunk peer, wrapping what it sends and unwrapping what it receives.
 */
static bool     inj_auth;
static uint8_t  inj_key[16];
static uint64_t inj_epoch;
static uint64_t inj_seq;

/* The last datagram put on the wire, verbatim, for the "resend" command. */
static uint8_t  last_dgram[IPX_TRUNK_HDRLEN + 65536];
static int      last_dgram_len = -1;

static void usage(void)
{
    fprintf(stderr,
        "Usage: %s -s host:port [-b bindport] [-t timeout] [-k secret-file]\n"
        "With -k the injector acts as an authenticated trunk peer (wraps sends,\n"
        "unwraps receives).  Reads commands from stdin, one per line:\n"
        "  register            Send a registration frame, await ack, adopt the\n"
        "                      assigned node address as the source for sends.\n"
        "  src <node>          Force the source node address (trunk forging).\n"
        "  tc <n>              Set transcontrol for subsequent sends (0-255).\n"
        "  cksum <n>           Override the checksum field (forge malformed).\n"
        "  hlen <n>            Override the IPX length field.\n"
        "  wirelen <n>         Override the number of bytes actually sent.\n"
        "  dstnet <n>          Override the destination network number.\n"
        "  srcnet <n>          Override the source network number.\n"
        "  badmac              Corrupt the MAC on the next send (auth mode).\n"
        "  resend              Retransmit the last datagram verbatim (replay).\n"
        "  send <node> [text]  Send a data frame to <node>.\n"
        "  bcast [text]        Send a broadcast data frame.\n"
        "  recv                Print one received frame, or TIMEOUT.\n"
        "  expect <substr>     Receive one frame; fail unless its decode\n"
        "                      contains <substr>.\n"
        "  expect-timeout      Receive one frame; fail if any arrives.\n"
        "  echo <text>         Print text to stdout (script readability).\n"
        "\n"
        "  <node> is A.B.C.D:port, or the keywords 'bcast', 'null', 'self'.\n",
        progname);
}

/* Parse "A.B.C.D:port", or the keywords bcast/null/self, into a node addr. */
static int parse_node(const char *s, struct ipx_addr *node)
{
    char host[64];
    const char *colon;
    struct in_addr in;
    unsigned long port;
    size_t hlen;
    char *ep;

    node->network = 0;

    if (!strcmp(s, "bcast")) {
        node->ip_addr = 0xffffffff;
        node->ip_port = 0xffff;
        return 0;
    }
    if (!strcmp(s, "null")) {
        node->ip_addr = 0;
        node->ip_port = 0;
        return 0;
    }
    if (!strcmp(s, "self")) {
        *node = cur_src;
        return 0;
    }

    colon = strrchr(s, ':');
    if (!colon)
        return -1;
    hlen = colon - s;
    if (hlen == 0 || hlen >= sizeof host)
        return -1;
    memcpy(host, s, hlen);
    host[hlen] = '\0';

    if (!inet_aton(host, &in))
        return -1;
    port = strtoul(colon + 1, &ep, 10);
    if (*ep || port > 65535)
        return -1;

    node->ip_addr = in.s_addr;		/* network order, as the relay stores it */
    node->ip_port = htons((uint16_t)port);
    return 0;
}

/* Render a node addr the way the harness greps for it. */
static void format_node(const struct ipx_addr *node, char *buf, size_t buflen)
{
    struct in_addr in;

    if (is_ipx_bcst(node)) {
        snprintf(buf, buflen, "bcast");
        return;
    }
    if (is_ipx_null(node)) {
        snprintf(buf, buflen, "null");
        return;
    }
    in.s_addr = node->ip_addr;
    snprintf(buf, buflen, "%s:%u", inet_ntoa(in), ntohs(node->ip_port));
}

/*
 * Put one frame on the wire.  In authenticated trunk mode it is wrapped in a
 * trunk envelope (with the MAC optionally corrupted for negative tests).  The
 * final datagram is remembered for "resend".
 */
static int emit(const void *frame, int len)
{
    uint8_t dg[IPX_TRUNK_HDRLEN + 65536];
    int dglen;

    if (inj_auth) {
        dglen = trunk_wrap(dg, frame, len, inj_key, inj_epoch, ++inj_seq);
        if (ov_badmac) {
            dg[20] ^= 0x01;		/* flip a tag bit: MAC must now fail */
            ov_badmac = false;
        }
    } else {
        if (len > (int)sizeof dg)
            len = sizeof dg;
        memcpy(dg, frame, len);
        dglen = len;
    }

    memcpy(last_dgram, dg, dglen);
    last_dgram_len = dglen;

    if (sendto(sock, dg, dglen, 0,
               (struct sockaddr *)&server, sizeof server) != (ssize_t)dglen) {
        fprintf(stderr, "%s: sendto: %s\n", progname, strerror(errno));
        return -1;
    }
    return 0;
}

/* Build and send one IPX frame. */
static int send_frame(const struct ipx_addr *dst, bool is_register,
                      const char *payload)
{
    union {
        struct ipx_header hdr;
        char buf[65536];
    } pkt;
    size_t plen, len, wlen;

    plen = payload ? strlen(payload) : 0;
    if (is_register)
        plen = 0;			/* registration carries no payload */
    len = sizeof pkt.hdr + plen;
    if (len > sizeof pkt.buf)
        return -1;

    memset(&pkt.hdr, 0, sizeof pkt.hdr);
    pkt.hdr.checksum     = (ov_cksum >= 0) ? (uint16_t)ov_cksum : 0xffff;
    pkt.hdr.length       = htons((uint16_t)(ov_hlen >= 0 ? (size_t)ov_hlen : len));
    pkt.hdr.transcontrol = cur_tc;
    pkt.hdr.ptype        = 0;
    pkt.hdr.dst_addr     = *dst;
    pkt.hdr.dst_addr.network = ov_dstnet;
    pkt.hdr.dst_sock     = htons(TEST_SOCKET);
    pkt.hdr.src_addr     = is_register ? (struct ipx_addr){ 0, 0, 0 } : cur_src;
    pkt.hdr.src_addr.network = ov_srcnet;
    pkt.hdr.src_sock     = htons(TEST_SOCKET);
    if (plen)
        memcpy(pkt.buf + sizeof pkt.hdr, payload, plen);

    wlen = (ov_wirelen >= 0) ? (size_t)ov_wirelen : len;
    if (wlen > sizeof pkt.buf)
        wlen = sizeof pkt.buf;

    return emit(pkt.buf, (int)wlen);
}

/*
 * Receive one frame within the timeout.  On success fills hdr/decode and
 * returns the byte length; returns 0 on timeout, -1 on hard error.
 */
static int recv_frame(struct ipx_header *hdr, char *decode, size_t dlen)
{
    union {
        struct ipx_header hdr;
        char buf[65536];
    } pkt;
    char src[64], dst[64];
    ssize_t len;

    len = recv(sock, pkt.buf, sizeof pkt.buf, 0);
    if (len < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        fprintf(stderr, "%s: recv: %s\n", progname, strerror(errno));
        return -1;
    }

    /* In trunk mode the relay wraps what it forwards; unwrap to the IPX. */
    if (inj_auth) {
        uint64_t epoch, seq;
        int ilen = trunk_unwrap((uint8_t *)pkt.buf, (int)len, inj_key,
                                &epoch, &seq);
        if (ilen < 0) {
            snprintf(decode, dlen, "BADTRUNK len=%zd", len);
            return (int)len;
        }
        memmove(pkt.buf, pkt.buf + IPX_TRUNK_HDRLEN, ilen);
        len = ilen;
    }

    if (len < (ssize_t)sizeof pkt.hdr) {
        snprintf(decode, dlen, "RUNT len=%zd", len);
        return (int)len;
    }

    *hdr = pkt.hdr;
    format_node(&pkt.hdr.src_addr, src, sizeof src);
    format_node(&pkt.hdr.dst_addr, dst, sizeof dst);
    snprintf(decode, dlen,
             "RX src=%s dst=%s tc=%u ptype=%u len=%u dsock=%u ssock=%u",
             src, dst, pkt.hdr.transcontrol, pkt.hdr.ptype,
             ntohs(pkt.hdr.length), ntohs(pkt.hdr.dst_sock),
             ntohs(pkt.hdr.src_sock));
    return (int)len;
}

/* register: send registration, adopt the assigned node from the ack. */
static int do_register(void)
{
    struct ipx_addr nulladdr = { 0, 0, 0 };
    struct ipx_header ack;
    char decode[256], node[64];
    int len;

    if (send_frame(&nulladdr, true, NULL))
        return -1;

    len = recv_frame(&ack, decode, sizeof decode);
    if (len <= 0) {
        fprintf(stderr, "%s: register: no ack (%s)\n", progname,
                len == 0 ? "timeout" : "error");
        return -1;
    }

    cur_src = ack.dst_addr;		/* the relay told us who we are */
    format_node(&cur_src, node, sizeof node);
    printf("REGISTERED node=%s\n", node);
    return 0;
}

static char *trim(char *s)
{
    char *e;
    while (*s == ' ' || *s == '\t')
        s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == '\n' || e[-1] == ' ' || e[-1] == '\t'))
        *--e = '\0';
    return s;
}

/* Run one command line.  Returns 0 to continue, 1 on a test failure. */
static int run_command(char *line)
{
    char decode[256];
    struct ipx_header hdr;
    char *cmd, *arg;
    int len;

    line = trim(line);
    if (*line == '\0' || *line == '#')
        return 0;

    cmd = line;
    arg = strpbrk(line, " \t");
    if (arg) {
        *arg++ = '\0';
        arg = trim(arg);
    }

    if (!strcmp(cmd, "register")) {
        return do_register() ? 1 : 0;
    } else if (!strcmp(cmd, "src")) {
        struct ipx_addr node;
        if (!arg || parse_node(arg, &node)) {
            fprintf(stderr, "%s: src: bad node\n", progname);
            return 1;
        }
        cur_src = node;
        return 0;
    } else if (!strcmp(cmd, "tc")) {
        char *ep;
        unsigned long v = arg ? strtoul(arg, &ep, 0) : 999;
        if (!arg || *ep || v > 255) {
            fprintf(stderr, "%s: tc: bad value\n", progname);
            return 1;
        }
        cur_tc = (uint8_t)v;
        return 0;
    } else if (!strcmp(cmd, "cksum")) {
        char *ep;
        unsigned long v = arg ? strtoul(arg, &ep, 0) : 0;
        if (!arg || *ep || v > 0xffff) {
            fprintf(stderr, "%s: cksum: bad value\n", progname);
            return 1;
        }
        ov_cksum = (int)v;
        return 0;
    } else if (!strcmp(cmd, "hlen")) {
        char *ep;
        unsigned long v = arg ? strtoul(arg, &ep, 0) : 0;
        if (!arg || *ep || v > 0xffff) {
            fprintf(stderr, "%s: hlen: bad value\n", progname);
            return 1;
        }
        ov_hlen = (long)v;
        return 0;
    } else if (!strcmp(cmd, "wirelen")) {
        char *ep;
        unsigned long v = arg ? strtoul(arg, &ep, 0) : 0;
        if (!arg || *ep) {
            fprintf(stderr, "%s: wirelen: bad value\n", progname);
            return 1;
        }
        ov_wirelen = (long)v;
        return 0;
    } else if (!strcmp(cmd, "dstnet")) {
        char *ep;
        unsigned long v = arg ? strtoul(arg, &ep, 0) : 0;
        if (!arg || *ep) {
            fprintf(stderr, "%s: dstnet: bad value\n", progname);
            return 1;
        }
        ov_dstnet = (uint32_t)v;
        return 0;
    } else if (!strcmp(cmd, "srcnet")) {
        char *ep;
        unsigned long v = arg ? strtoul(arg, &ep, 0) : 0;
        if (!arg || *ep) {
            fprintf(stderr, "%s: srcnet: bad value\n", progname);
            return 1;
        }
        ov_srcnet = (uint32_t)v;
        return 0;
    } else if (!strcmp(cmd, "badmac")) {
        ov_badmac = true;
        return 0;
    } else if (!strcmp(cmd, "resend")) {
        if (last_dgram_len < 0) {
            fprintf(stderr, "%s: resend: nothing sent yet\n", progname);
            return 1;
        }
        if (sendto(sock, last_dgram, last_dgram_len, 0,
                   (struct sockaddr *)&server, sizeof server)
                != last_dgram_len) {
            fprintf(stderr, "%s: resend: %s\n", progname, strerror(errno));
            return 1;
        }
        return 0;
    } else if (!strcmp(cmd, "send")) {
        struct ipx_addr node;
        char *payload = NULL;
        char *sp = arg ? strpbrk(arg, " \t") : NULL;
        if (sp) {
            *sp++ = '\0';
            payload = trim(sp);
        }
        if (!arg || parse_node(arg, &node)) {
            fprintf(stderr, "%s: send: bad node\n", progname);
            return 1;
        }
        return send_frame(&node, false, payload) ? 1 : 0;
    } else if (!strcmp(cmd, "bcast")) {
        struct ipx_addr node = { 0, 0xffffffff, 0xffff };
        return send_frame(&node, false, arg && *arg ? arg : NULL) ? 1 : 0;
    } else if (!strcmp(cmd, "recv")) {
        len = recv_frame(&hdr, decode, sizeof decode);
        if (len < 0)
            return 1;
        printf("%s\n", len == 0 ? "TIMEOUT" : decode);
        return 0;
    } else if (!strcmp(cmd, "expect")) {
        len = recv_frame(&hdr, decode, sizeof decode);
        if (len <= 0) {
            printf("FAIL expect '%s': TIMEOUT\n", arg ? arg : "");
            return 1;
        }
        printf("%s\n", decode);
        if (arg && !strstr(decode, arg)) {
            printf("FAIL expect '%s'\n", arg);
            return 1;
        }
        return 0;
    } else if (!strcmp(cmd, "expect-timeout")) {
        len = recv_frame(&hdr, decode, sizeof decode);
        if (len < 0)
            return 1;
        if (len > 0) {
            printf("FAIL expect-timeout: %s\n", decode);
            return 1;
        }
        printf("TIMEOUT (ok)\n");
        return 0;
    } else if (!strcmp(cmd, "echo")) {
        printf("%s\n", arg ? arg : "");
        return 0;
    }

    fprintf(stderr, "%s: unknown command: %s\n", progname, cmd);
    return 1;
}

static int set_server(const char *hostport)
{
    char host[64];
    const char *colon;
    struct in_addr in;
    unsigned long port;
    size_t hlen;
    char *ep;

    colon = strrchr(hostport, ':');
    if (!colon)
        return -1;
    hlen = colon - hostport;
    if (hlen == 0 || hlen >= sizeof host)
        return -1;
    memcpy(host, hostport, hlen);
    host[hlen] = '\0';

    if (!inet_aton(host, &in))
        return -1;
    port = strtoul(colon + 1, &ep, 10);
    if (*ep || port == 0 || port > 65535)
        return -1;

    memset(&server, 0, sizeof server);
    server.sin_family = AF_INET;
    server.sin_addr = in;
    server.sin_port = htons((uint16_t)port);
    return 0;
}

/* Load the shared secret and switch to authenticated trunk mode. */
static int load_secret(const char *path)
{
    FILE *f = fopen(path, "rb");
    size_t n;

    if (!f) {
        fprintf(stderr, "%s: cannot open secret file: %s: %s\n",
                progname, path, strerror(errno));
        return -1;
    }
    n = fread(inj_key, 1, sizeof inj_key, f);
    fclose(f);
    if (n < sizeof inj_key) {
        fprintf(stderr, "%s: secret file %s must contain at least %zu bytes\n",
                progname, path, sizeof inj_key);
        return -1;
    }

    inj_auth = true;
    inj_epoch = (uint64_t)time(NULL) << 16 | (uint64_t)(getpid() & 0xffff);
    inj_seq = 0;
    return 0;
}

static const struct option long_options[] = {
    { "server",      1, 0, 's' },
    { "bind",        1, 0, 'b' },
    { "timeout",     1, 0, 't' },
    { "secret-file", 1, 0, 'k' },
    { "help",        0, 0, 'h' },
    { 0, 0, 0, 0 },
};

int main(int argc, char *argv[])
{
    const char *server_arg = NULL;
    unsigned int bind_port = 0;
    struct timeval tv;
    char line[70000];
    int c, rv = 0;

    progname = argv[0];

    while ((c = getopt_long(argc, argv, "s:b:t:k:h", long_options, NULL)) != -1) {
        char *ep;
        switch (c) {
        case 's':
            server_arg = optarg;
            break;
        case 'k':
            if (load_secret(optarg))
                return 2;
            break;
        case 'b':
            bind_port = strtoul(optarg, &ep, 10);
            if (*ep || bind_port > 65535) {
                usage();
                return 2;
            }
            break;
        case 't':
            timeout_sec = strtoul(optarg, &ep, 10);
            if (*ep) {
                usage();
                return 2;
            }
            break;
        case 'h':
            usage();
            return 0;
        default:
            usage();
            return 2;
        }
    }

    if (!server_arg || set_server(server_arg)) {
        usage();
        return 2;
    }

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror(progname);
        return 1;
    }

    if (bind_port) {
        struct sockaddr_in local;
        memset(&local, 0, sizeof local);
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        local.sin_port = htons((uint16_t)bind_port);
        if (bind(sock, (struct sockaddr *)&local, sizeof local) < 0) {
            fprintf(stderr, "%s: bind %u: %s\n", progname, bind_port,
                    strerror(errno));
            return 1;
        }
    }

    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    while (fgets(line, sizeof line, stdin)) {
        if (run_command(line)) {
            rv = 1;
            break;
        }
        fflush(stdout);
    }

    return rv;
}
