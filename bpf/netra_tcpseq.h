// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#ifndef NETRA_TCPSEQ_H
#define NETRA_TCPSEQ_H

// TCP sequence and ack numbers are 32-bit serial numbers: they wrap, so a plain
// unsigned ">=" is wrong near 2^32. Compare through the signed difference.
static __inline__ __attribute__((always_inline)) int
netra_seq_geq(unsigned int a, unsigned int b)
{
    return (int)(a - b) >= 0;
}

#endif
