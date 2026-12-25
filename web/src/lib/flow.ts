export function endpointName(x:any){if(!x)return 'world';const pod=x.podName||x.workloads?.[0]?.name;return [x.namespace,pod].filter(Boolean).join('/')||x.identity?.toString()||'world'}
export function tuple(f:any){const ip=f?.IP||f?.ip||{};const l4=f?.l4||{};const tcp=l4.TCP||l4.tcp;const udp=l4.UDP||l4.udp;const p=tcp||udp||{};return `${ip.source||'?'}:${p.sourcePort||''} → ${ip.destination||'?'}:${p.destinationPort||''}`}
// verdictClass maps a Hubble/Cilium flow verdict to a .flowrow-scoped color
// class (see styles.css's .flowrow .verdict-* rules) — same "class family
// keyed off an enum" shape as Capture's PROTO_CLASS/dir-* classes.
export function verdictClass(verdict?:string):string{const v=(verdict||'').toUpperCase();if(v==='FORWARDED')return 'verdict-forwarded';if(v==='DROPPED')return 'verdict-dropped';if(v==='AUDIT'||v==='ERROR')return 'verdict-audit';return ''}
// protoNameClass is protoClass's text-keyed sibling for pages (Traffic.tsx)
// whose API already returns a protocol name string rather than Capture's
// numeric IP protocol field.
export function protoNameClass(name?:string):string{const p=(name||'').toUpperCase();if(p==='TCP')return 'proto-tcp';if(p==='UDP')return 'proto-udp';if(p==='ICMPV6')return 'proto-icmpv6';if(p==='ICMP')return 'proto-icmp';return 'proto-other'}

/**
 * One server-sent event of a flow stream: a flow record, or the controller saying the stream failed
 * (`event: error`, the only way it can after the 200 is sent). Null for anything else.
 */
export function flowStreamEvent(part: string): { flow?: any; error?: string } | null {
  const lines = part.split('\n');
  const event = lines.find((l) => l.startsWith('event: '))?.slice(7).trim();
  const data = lines.find((l) => l.startsWith('data: '))?.slice(6);
  if (data === undefined || (event !== 'flow' && event !== 'error')) return null;
  let body: any;
  try {
    body = JSON.parse(data);
  } catch {
    return event === 'error' ? { error: data } : null;
  }
  if (event === 'flow') return { flow: body };
  return { error: typeof body === 'string' ? body : String(body?.error || data) };
}
