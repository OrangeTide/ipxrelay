/* ipx.h : IPX-over-UDP on-wire types shared by the relay and test tools */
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

#ifndef IPX_H
#define IPX_H

#include <stdbool.h>
#include <inttypes.h>

/*
 * IPX transport control is a hop count.  A router (here, a trunk forward)
 * increments it and discards the frame once it would exceed this limit,
 * which bounds the lifetime of a frame circulating a bridged loop.
 */
#define IPX_HOP_LIMIT 16

/*
 * Authenticated trunk envelope.  When a shared secret is configured, frames
 * exchanged between peer relays are wrapped in this header so a spoofed
 * source address cannot inject trunk traffic.  Clients never use it.  All
 * fields are big-endian on the wire; the tag is SipHash-2-4 over the whole
 * datagram (this header with the tag field zeroed, followed by the IPX
 * frame).  See trunk.h.
 */
#define IPX_TRUNK_MAGIC  0x49505854u	/* "IPXT" */
#define IPX_TRUNK_HDRLEN 28		/* magic(4) + epoch(8) + seq(8) + tag(8) */

static inline void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}
static inline uint32_t get_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
	   (uint32_t)p[2] << 8  | (uint32_t)p[3];
}
static inline void put_be64(uint8_t *p, uint64_t v)
{
    p[0] = v >> 56; p[1] = v >> 48; p[2] = v >> 40; p[3] = v >> 32;
    p[4] = v >> 24; p[5] = v >> 16; p[6] = v >> 8;  p[7] = v;
}
static inline uint64_t get_be64(const uint8_t *p)
{
    return (uint64_t)p[0] << 56 | (uint64_t)p[1] << 48 |
	   (uint64_t)p[2] << 40 | (uint64_t)p[3] << 32 |
	   (uint64_t)p[4] << 24 | (uint64_t)p[5] << 16 |
	   (uint64_t)p[6] << 8  | (uint64_t)p[7];
}

/*
 * An IPX node address as carried on the wire.  In this relay the network
 * number is always zero (a single flat segment) and the ip_addr/ip_port
 * fields hold the UDP endpoint a client was last seen at.
 */
struct ipx_addr {
    uint32_t network;
    uint32_t ip_addr;
    uint16_t ip_port;
} __attribute__((packed));

static inline bool is_ipx_null(const struct ipx_addr *addr)
{
    return addr->ip_addr == 0 && addr->ip_port == 0;
}
static inline bool is_ipx_bcst(const struct ipx_addr *addr)
{
    return addr->ip_addr == 0xffffffff && addr->ip_port == 0xffff;
}

struct ipx_header {
    uint16_t checksum;
    uint16_t length;
    uint8_t  transcontrol;
    uint8_t  ptype;
    struct ipx_addr dst_addr;
    uint16_t dst_sock;
    struct ipx_addr src_addr;
    uint16_t src_sock;
} __attribute__((packed));

#endif /* IPX_H */
