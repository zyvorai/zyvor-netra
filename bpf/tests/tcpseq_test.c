// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#include <assert.h>
#include <stdio.h>

#include "../netra_tcpseq.h"

int main(void)
{
    assert(netra_seq_geq(100, 100));
    assert(netra_seq_geq(101, 100));
    assert(!netra_seq_geq(99, 100));
    /* An ack that wrapped past 2^32 still acknowledges data ending just before it. */
    assert(netra_seq_geq(5u, 0xFFFFFFF0u));
    assert(!netra_seq_geq(0xFFFFFFF0u, 5u));
    assert(netra_seq_geq(0u, 0xFFFFFFFFu));
    assert(!netra_seq_geq(0xFFFFFFFFu, 0u));
    printf("PASS tcpseq\n");
    return 0;
}
