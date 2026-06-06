/* trunk.h : authenticated trunk envelope wrap/unwrap, shared by relay and tools */
/* Jon Mayo. PUBLIC DOMAIN (CC0-1.0) */

#ifndef TRUNK_H
#define TRUNK_H

#include <string.h>

#include "ipx.h"
#include "siphash.h"

/*
 * Wrap an IPX frame in an authenticated trunk envelope.  out must have room
 * for IPX_TRUNK_HDRLEN + ipxlen bytes.  Returns the total datagram length.
 */
static inline int trunk_wrap(uint8_t *out, const void *ipx, int ipxlen,
			     const uint8_t key[16], uint64_t epoch,
			     uint64_t seq)
{
    uint64_t tag;

    put_be32(out, IPX_TRUNK_MAGIC);
    put_be64(out + 4, epoch);
    put_be64(out + 12, seq);
    memset(out + 20, 0, 8);		/* tag field zeroed for the MAC */
    memcpy(out + IPX_TRUNK_HDRLEN, ipx, ipxlen);

    tag = siphash24(out, IPX_TRUNK_HDRLEN + ipxlen, key);
    put_be64(out + 20, tag);

    return IPX_TRUNK_HDRLEN + ipxlen;
}

/*
 * Verify and unwrap a trunk envelope in place.  On success returns the inner
 * IPX frame length (the frame starts at buf + IPX_TRUNK_HDRLEN) and fills
 * epoch/seq.  Returns -1 if the datagram is not a valid, correctly
 * authenticated envelope.  buf is modified (the tag field is zeroed).
 */
static inline int trunk_unwrap(uint8_t *buf, int len, const uint8_t key[16],
			       uint64_t *epoch, uint64_t *seq)
{
    uint64_t tag, calc;

    if (len < IPX_TRUNK_HDRLEN)
	return -1;
    if (get_be32(buf) != IPX_TRUNK_MAGIC)
	return -1;

    tag = get_be64(buf + 20);
    memset(buf + 20, 0, 8);
    calc = siphash24(buf, len, key);
    if (calc != tag)
	return -1;

    *epoch = get_be64(buf + 4);
    *seq = get_be64(buf + 12);
    return len - IPX_TRUNK_HDRLEN;
}

#endif /* TRUNK_H */
