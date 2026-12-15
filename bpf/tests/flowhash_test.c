// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../netra_flowhash.h"

static unsigned long long h4(unsigned char a, unsigned char b, unsigned char c, unsigned char d,
                             unsigned short sp, unsigned short dp, unsigned char dir)
{
    unsigned char s[16] = {a, b, c, d}, dst[16] = {10, 96, 0, 1};
    return netra_flow_hash(s, dst, sp, dp, dir);
}

int main(void)
{
    /* Hosts sharing the first and last octet used to collide on one slot. */
    assert(h4(10, 1, 2, 9, 40000, 80, 0) != h4(10, 7, 8, 9, 40000, 80, 0));
    assert(h4(10, 1, 2, 9, 40000, 80, 0) != h4(10, 1, 3, 9, 40000, 80, 0));
    /* Ports and direction take part. */
    assert(h4(10, 1, 2, 9, 40000, 80, 0) != h4(10, 1, 2, 9, 40001, 80, 0));
    assert(h4(10, 1, 2, 9, 40000, 80, 0) != h4(10, 1, 2, 9, 40000, 81, 0));
    assert(h4(10, 1, 2, 9, 40000, 80, 0) != h4(10, 1, 2, 9, 40000, 80, 1));
    /* Same tuple, same hash. */
    assert(h4(10, 1, 2, 9, 40000, 80, 0) == h4(10, 1, 2, 9, 40000, 80, 0));

    /* IPv6: differ only in a middle byte the old hash never read. */
    unsigned char a[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, b[16], dst[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    memcpy(b, a, 16);
    b[8] = 0x55;
    assert(netra_flow_hash(a, dst, 1000, 443, 0) != netra_flow_hash(b, dst, 1000, 443, 0));
    b[8] = a[8];
    b[15] = 9;
    assert(netra_flow_hash(a, dst, 1000, 443, 0) != netra_flow_hash(b, dst, 1000, 443, 0));

    /* No collisions over a /16 of sources at fixed ports. */
    static unsigned long long seen[65536];
    for (int x = 0; x < 256; x++)
        for (int y = 0; y < 256; y++)
            seen[x * 256 + y] = h4(10, (unsigned char)x, (unsigned char)y, 5, 40000, 80, 0);
    for (int i = 0; i < 65536; i += 97)
        for (int j = i + 1; j < 65536 && j < i + 4000; j++)
            assert(seen[i] != seen[j]);
    printf("PASS flowhash\n");
    return 0;
}
