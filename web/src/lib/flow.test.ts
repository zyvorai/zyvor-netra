import{describe,it,expect}from'vitest';import{endpointName,tuple,verdictClass,protoNameClass,flowStreamEvent}from'./flow';
describe('flow helpers',()=>{it('formats endpoint',()=>expect(endpointName({namespace:'ns',podName:'p'})).toBe('ns/p'));it('formats tuple',()=>expect(tuple({IP:{source:'1.1.1.1',destination:'2.2.2.2'},l4:{TCP:{sourcePort:10,destinationPort:443}}})).toContain('443'))});
describe('verdictClass',()=>{it('maps known verdicts',()=>{expect(verdictClass('FORWARDED')).toBe('verdict-forwarded');expect(verdictClass('dropped')).toBe('verdict-dropped');expect(verdictClass('AUDIT')).toBe('verdict-audit');expect(verdictClass('ERROR')).toBe('verdict-audit')});it('returns empty for unknown/missing verdict',()=>{expect(verdictClass('')).toBe('');expect(verdictClass(undefined)).toBe('');expect(verdictClass('WEIRD')).toBe('')})});
describe('protoNameClass',()=>{it('maps known protocol names case-insensitively',()=>{expect(protoNameClass('TCP')).toBe('proto-tcp');expect(protoNameClass('udp')).toBe('proto-udp');expect(protoNameClass('ICMP')).toBe('proto-icmp');expect(protoNameClass('icmpv6')).toBe('proto-icmpv6')});it('falls back to proto-other for unknown/missing names',()=>{expect(protoNameClass('SCTP')).toBe('proto-other');expect(protoNameClass(undefined)).toBe('proto-other')})});

describe('flowStreamEvent', () => {
  it('reads a flow and a failed stream', () => {
    expect(flowStreamEvent('event: flow\ndata: {"verdict":"DROPPED"}')).toEqual({ flow: { verdict: 'DROPPED' } });
    expect(flowStreamEvent('event: error\ndata: {"error":"the Hubble relay closed the stream"}')).toEqual({ error: 'the Hubble relay closed the stream' });
    expect(flowStreamEvent('event: error\ndata: "session ended"')).toEqual({ error: 'session ended' });
    expect(flowStreamEvent('event: error\ndata: plain text')).toEqual({ error: 'plain text' });
  });
  it('ignores other events', () => {
    expect(flowStreamEvent('event: ready\ndata: {"source":"hubble-relay"}')).toBeNull();
    expect(flowStreamEvent(': keep-alive')).toBeNull();
  });
});
