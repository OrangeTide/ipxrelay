/* siphash.h : SipHash-2-4 keyed PRF, used as a MAC for authenticated trunks */
/* PUBLIC DOMAIN (CC0-1.0)
 *
 * SipHash-2-4 by Jean-Philippe Aumasson and Daniel J. Bernstein.  This is a
 * compact reimplementation of the reference algorithm.
 */

#ifndef SIPHASH_H
#define SIPHASH_H

#include <stddef.h>
#include <inttypes.h>

static inline uint64_t sip_rotl(uint64_t x, int b)
{
    return (x << b) | (x >> (64 - b));
}

static inline uint64_t sip_le64(const uint8_t *p)
{
    return (uint64_t)p[0]        | (uint64_t)p[1] << 8  |
	   (uint64_t)p[2] << 16  | (uint64_t)p[3] << 24 |
	   (uint64_t)p[4] << 32  | (uint64_t)p[5] << 40 |
	   (uint64_t)p[6] << 48  | (uint64_t)p[7] << 56;
}

#define SIP_ROUND						\
    do {							\
	v0 += v1; v1 = sip_rotl(v1, 13); v1 ^= v0; v0 = sip_rotl(v0, 32); \
	v2 += v3; v3 = sip_rotl(v3, 16); v3 ^= v2;		\
	v0 += v3; v3 = sip_rotl(v3, 21); v3 ^= v0;		\
	v2 += v1; v1 = sip_rotl(v1, 17); v1 ^= v2; v2 = sip_rotl(v2, 32); \
    } while (0)

static inline uint64_t siphash24(const void *src, size_t inlen,
				 const uint8_t key[16])
{
    const uint8_t *in = (const uint8_t *)src;
    const uint8_t *end = in + (inlen - (inlen % 8));
    uint64_t k0 = sip_le64(key);
    uint64_t k1 = sip_le64(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    uint64_t b = (uint64_t)inlen << 56;
    uint64_t m;

    for (; in != end; in += 8) {
	m = sip_le64(in);
	v3 ^= m;
	SIP_ROUND;
	SIP_ROUND;
	v0 ^= m;
    }

    switch (inlen & 7) {
    case 7: b |= (uint64_t)in[6] << 48; /* fall through */
    case 6: b |= (uint64_t)in[5] << 40; /* fall through */
    case 5: b |= (uint64_t)in[4] << 32; /* fall through */
    case 4: b |= (uint64_t)in[3] << 24; /* fall through */
    case 3: b |= (uint64_t)in[2] << 16; /* fall through */
    case 2: b |= (uint64_t)in[1] << 8;  /* fall through */
    case 1: b |= (uint64_t)in[0];       /* fall through */
    case 0: break;
    }

    v3 ^= b;
    SIP_ROUND;
    SIP_ROUND;
    v0 ^= b;

    v2 ^= 0xff;
    SIP_ROUND;
    SIP_ROUND;
    SIP_ROUND;
    SIP_ROUND;

    return v0 ^ v1 ^ v2 ^ v3;
}

#undef SIP_ROUND

#endif /* SIPHASH_H */
