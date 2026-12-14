// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { describe, expect, it } from 'vitest';
import { BOARDS, pickList } from './surfaceBoards';

const keys = (id: string) => BOARDS.find((b) => b.id === id)!.listKeys;

describe('pickList', () => {
  it('finds the rows of wrapped handlers via a dotted path', () => {
    // /api/v1/ebpf/ai-destinations and /ebpf/encrypted-dns send {result: {hits: [...]}, note: ...}
    expect(pickList({ result: { hits: [{ host: 'api.openai.com' }], count: 1 }, note: 'x' }, keys('ainet'))).toEqual([{ host: 'api.openai.com' }]);
    expect(pickList({ result: { hits: [{ host: 'dns.google' }] } }, keys('encdns'))).toEqual([{ host: 'dns.google' }]);
  });

  it('reads flat responses and tolerates no data', () => {
    expect(pickList({ findings: [{ kind: 'x' }] }, keys('exfil'))).toEqual([{ kind: 'x' }]);
    expect(pickList({ leaseDrafts: [{ a: 1 }], steps: ['s'] }, keys('microseg'))).toEqual([{ a: 1 }]);
    expect(pickList(undefined, keys('ainet'))).toEqual([]);
  });
});
