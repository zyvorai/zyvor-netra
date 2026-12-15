// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#ifndef NETRA_FLOWHASH_H
#define NETRA_FLOWHASH_H

// Directional 64-bit flow hash for rate-limit keys. Every address byte and both
// ports take part: keying on a few octets made distinct hosts that share a first
// and last octet fight over one rate-limit slot, silently dropping samples.
// Plain C types only, so the userspace test in bpf/tests includes it unchanged.

// clang (the BPF build) unrolls the fixed-size loops; gcc (the userspace test)
// rejects the pragma under -Werror, so only emit it for clang.
#ifdef __clang__
#define NETRA_UNROLL _Pragma("unroll")
#else
#define NETRA_UNROLL
#endif

static __inline__ __attribute__((always_inline)) unsigned long long
netra_flow_mix(unsigned long long h, unsigned long long v)
{
    h ^= v;
    h *= 0x9E3779B97F4A7C15ULL;
    h ^= h >> 32;
    return h;
}

static __inline__ __attribute__((always_inline)) unsigned long long
netra_flow_hash(const unsigned char saddr[16], const unsigned char daddr[16],
                unsigned short sport, unsigned short dport, unsigned char dir)
{
    unsigned long long h = 0xCBF29CE484222325ULL ^ ((unsigned long long)dir << 56);
NETRA_UNROLL
    for (int i = 0; i < 16; i += 8) {
        unsigned long long s = 0, d = 0;
NETRA_UNROLL
        for (int j = 0; j < 8; j++) {
            s = (s << 8) | saddr[i + j];
            d = (d << 8) | daddr[i + j];
        }
        h = netra_flow_mix(h, s);
        h = netra_flow_mix(h, d);
    }
    return netra_flow_mix(h, ((unsigned long long)sport << 16) | dport);
}

#endif
