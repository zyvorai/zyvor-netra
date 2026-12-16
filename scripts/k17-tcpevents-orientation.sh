#!/usr/bin/env bash
# K17 — does bpf/netra_tcpevents.c key a retransmit and a RST-sent for the SAME
# connection under the SAME orientation?
#
# bpf/netra_tcpevents.c builds the tcp_ev_flows key straight from each
# tracepoint record (src = the record's "saddr"). tcp_retransmit_skb fills its
# addresses from the socket (local -> remote). tcp_send_reset on a kernel that
# passes an skb may fill them from the offending packet instead (peer -> local).
# If so, rst_sent for a connection lands under the reversed tuple of that
# connection's retransmit counter. This script measures it on the running kernel.
#
# Run as root in the isolated test container (Linux, go, clang, ip, python3; no
# network needed). Everything it creates is a netns "k17ns", a veth pair
# k17h/k17c, a tc qdisc on k17h, and a temp dir; all are removed on exit. It
# attaches only the four read-only netra_tcpevents tracepoints from its own
# process (removed when the script's test binary exits) and pins nothing.
#
# One connection (host side H = server, netns side C = client):
#   A  H sends data while a 100% netem loss is on k17h  -> H retransmits
#   B  H close()s with unread data (still lossy)        -> H sends a RST (active, socket-based)
#   C  loss removed; C sends on the now-dead connection -> H has no socket and
#                                                          answers with a RST (skb-based)
# Plus a second connection from C to a closed port on H (D): a RST H sends with
# no socket at all.
#
# Last line of output: K17 RESULT: PASS|FINDING|INCONCLUSIVE <reason>
# Exit status: 0 PASS, 1 FINDING, 2 INCONCLUSIVE.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NS=k17ns; HIF=k17h; CIF=k17c
HIP=10.251.77.1; CIP=10.251.77.2
D=""; TESTPID=""
RESULT="INCONCLUSIVE script did not finish"; RC=2

cleanup() {
  set +e
  [[ -n "$D" ]] && touch "$D/s/quit" 2>/dev/null
  if [[ -n "$TESTPID" ]]; then
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$TESTPID" 2>/dev/null || break; sleep 0.2; done
    kill -9 "$TESTPID" 2>/dev/null
  fi
  ip netns pids "$NS" 2>/dev/null | xargs -r kill -9 2>/dev/null
  tc qdisc del dev "$HIF" root 2>/dev/null
  ip link del "$HIF" 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  [[ -n "$D" && "${KEEP:-}" != 1 ]] && rm -rf "$D"
  echo "K17 RESULT: $RESULT"
  exit "$RC"
}
trap cleanup EXIT
inconclusive() { RESULT="INCONCLUSIVE $*"; RC=2; exit 2; }

[[ "$(uname -s)" == Linux ]] || inconclusive "requires Linux"
[[ "$EUID" -eq 0 ]] || inconclusive "run as root"
for c in go clang ip tc python3; do command -v "$c" >/dev/null 2>&1 || inconclusive "missing command: $c"; done

# Refuse to run over leftovers rather than delete something we did not create.
ip netns list 2>/dev/null | grep -q "^$NS\b" && inconclusive "netns $NS already exists"
ip link show "$HIF" >/dev/null 2>&1 && inconclusive "link $HIF already exists"

D="$(mktemp -d /tmp/netra-k17.XXXXXX)"; mkdir -p "$D/s"
cd "$ROOT" || inconclusive "cannot cd to $ROOT"

echo "K17: kernel $(uname -r)"
echo "== build"
INC="/usr/include/$(uname -m)-linux-gnu"
clang -target bpfel -O2 -g -Wall -Wextra -Werror -I"$INC" -c bpf/netra_tcpevents.c -o "$D/netra_tcpevents.o" \
  2>"$D/clang.log" || { tail -n 5 "$D/clang.log" >&2; inconclusive "clang failed to compile bpf/netra_tcpevents.c"; }
go test -tags=bpfintegration -c -o "$D/k17.test" ./bpf/integration/ \
  >"$D/gobuild.log" 2>&1 || { tail -n 5 "$D/gobuild.log" >&2; inconclusive "go test -c ./bpf/integration failed"; }

echo "== lab"
ip netns add "$NS" || inconclusive "cannot create netns"
ip link add "$HIF" type veth peer name "$CIF" || inconclusive "cannot create veth"
ip link set "$CIF" netns "$NS" || inconclusive "cannot move veth into netns"
ip addr add "$HIP/30" dev "$HIF" && ip link set "$HIF" up || inconclusive "cannot configure $HIF"
ip -n "$NS" addr add "$CIP/30" dev "$CIF" && ip -n "$NS" link set "$CIF" up && ip -n "$NS" link set lo up \
  || inconclusive "cannot configure $CIF"
if ! tc qdisc add dev "$HIF" root netem loss 100% 2>"$D/tc.log"; then
  inconclusive "tc netem unavailable: $(head -c 120 "$D/tc.log" | tr '\n' ' ')"
fi
tc qdisc del dev "$HIF" root

echo "== load sensors"
NETRA_BPF_TCPEVENTS_TEST_OBJECT="$D/netra_tcpevents.o" K17_DIR="$D/s" \
  "$D/k17.test" -test.run '^TestK17SnapshotServer$' -test.v >"$D/k17test.log" 2>&1 &
TESTPID=$!
for _ in $(seq 1 300); do
  [[ -f "$D/s/ready" ]] && break
  kill -0 "$TESTPID" 2>/dev/null || { tail -n 8 "$D/k17test.log" >&2; inconclusive "sensor load failed (see stderr)"; }
  sleep 0.1
done
[[ -f "$D/s/ready" ]] || inconclusive "sensors did not become ready in 30s"
echo "attached: $(cat "$D/s/ready")"

echo "== drive traffic and analyse"
cat >"$D/driver.py" <<'PYEOF'
import json, os, socket, subprocess, sys, time

D, NS, HIP, CIP, HIF = sys.argv[1:6]
RESULT = None


class Done(Exception):
    pass


def finish(rc, text):
    with open(os.path.join(D, "result"), "w") as f:
        f.write("%d %s\n" % (rc, text))
    raise Done()


def snap(label):
    p = os.path.join(D, "s", "snap.%s.json" % label)
    open(os.path.join(D, "s", "req.%s" % label), "w").close()
    for _ in range(500):
        if os.path.exists(p):
            with open(p) as f:
                return json.load(f)
        time.sleep(0.02)
    finish(2, "INCONCLUSIVE snapshot %s timed out" % label)


CLIENT = r'''
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)
print("PORT", s.getsockname()[1], flush=True)
for line in sys.stdin:
    c = line.split()
    if not c or c[0] == "quit":
        break
    if c[0] == "send":
        try:
            s.sendall(b"x" * int(c[1])); print("sent", flush=True)
        except OSError as e:
            print("senderr", e.errno, flush=True)
    elif c[0] == "recv":
        s.settimeout(3)
        try:
            print("eof" if not s.recv(100) else "data", flush=True)
        except ConnectionResetError:
            print("reset", flush=True)
        except socket.timeout:
            print("timeout", flush=True)
        except OSError as e:
            print("err", e.errno, flush=True)
'''
CLOSED = r'''
import socket, sys
s = socket.socket()
s.bind((sys.argv[3], 0))
print("PORT", s.getsockname()[1], flush=True)
try:
    s.settimeout(3); s.connect((sys.argv[1], int(sys.argv[2]))); print("connected", flush=True)
except ConnectionRefusedError:
    print("refused", flush=True)
except OSError as e:
    print("err", e.errno, flush=True)
'''


def run_ns(code, *args):
    return subprocess.Popen(["ip", "netns", "exec", NS, "python3", "-u", "-c", code, *args],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def say(p, cmd):
    p.stdin.write(cmd + "\n"); p.stdin.flush()
    return p.stdout.readline().strip()


def flows(sn):
    out = {}
    for f in sn.get("flows") or []:
        out[(f["src"], f["srcPort"], f["dst"], f["dstPort"])] = (
            f.get("retransmits", 0), f.get("rstSent", 0), f.get("rstReceived", 0))
    return out


def delta(a, b):
    out = {}
    for k, v in flows(b).items():
        o = flows(a).get(k, (0, 0, 0))
        d = tuple(x - y for x, y in zip(v, o))
        if any(d):
            out[k] = d
    return out


PORTS = {}


def name(k):
    def ep(ip, port):
        n = {HIP: "HOST", CIP: "CLIENT"}.get(ip)
        if n is None:
            return None
        return "%s:%s" % (n, PORTS.get(port, port))
    s, d = ep(k[0], k[1]), ep(k[2], k[3])
    return None if s is None or d is None else "%s -> %s" % (s, d)


def show(tag, d):
    lines = []
    for k, (rt, rs, rr) in d.items():
        n = name(k)
        if n:
            lines.append("  [%s] %-34s retrans=%s rst_sent=%d rst_recv=%d" % (tag, n, ">=1" if rt else "0", rs, rr))
    for l in sorted(lines):
        print(l)
    if not lines:
        print("  [%s] (no flow between %s and %s changed)" % (tag, "HOST", "CLIENT"))


def main():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HIP, 0)); srv.listen(4)
    sport = srv.getsockname()[1]; PORTS[sport] = "srv"
    cl = run_ns(CLIENT, HIP, str(sport))
    first = cl.stdout.readline().split()
    if len(first) != 2 or first[0] != "PORT":
        finish(2, "INCONCLUSIVE client could not connect through the veth")
    cport = int(first[1]); PORTS[cport] = "cli"
    srv.settimeout(5); conn, _ = srv.accept()
    say(cl, "send 100")                      # unread by H: makes close() send a RST
    time.sleep(0.3)
    s0 = snap("0")

    # A: lossy path, H retransmits
    subprocess.run(["tc", "qdisc", "add", "dev", HIF, "root", "netem", "loss", "100%"], check=True)
    conn.sendall(b"y" * 2000)
    time.sleep(3.5)
    sA = snap("A")
    # B: active RST (close with unread data), still lossy so C stays established
    conn.close()
    time.sleep(0.5)
    sB = snap("B")
    # C: loss off; C talks to a connection H no longer has -> passive RST
    subprocess.run(["tc", "qdisc", "del", "dev", HIF, "root"], check=True)
    sent = say(cl, "send 10")
    rec = say(cl, "recv")
    time.sleep(0.3)
    sC = snap("C")
    cl.stdin.write("quit\n"); cl.stdin.flush(); cl.wait(timeout=5)

    # D: connect to a closed port on H
    srv.close()
    z = socket.socket(); z.bind((HIP, 0)); closed = z.getsockname()[1]; z.close()
    PORTS[closed] = "closed"
    d = run_ns(CLOSED, HIP, str(closed), CIP)
    p = d.stdout.readline().split()
    if len(p) == 2:
        PORTS[int(p[1])] = "cli2"
    d.stdout.readline(); d.wait(timeout=5)
    time.sleep(0.3)
    sD = snap("D")

    print("client after phase C: send=%s recv=%s" % (sent, rec))
    dA, dB, dC, dD = delta(s0, sA), delta(sA, sB), delta(sB, sC), delta(sC, sD)
    print("events per phase (HOST = ip %s side, CLIENT = netns side; src -> dst is the map key):" % "H/C")
    show("A retransmit under loss", dA)
    show("B active RST: H close() with unread data", dB)
    show("C passive RST: C sends to H's dead connection", dC)
    show("D passive RST: C connects to closed port on H", dD)
    t = sD["totals"]
    print("sensor health: read_errors=%d bad_family=%d map_full=%d" % (t.get("readErrors",0), t.get("badFamily",0), t.get("mapFull",0)))

    att = set(sD.get("attached") or [])
    if not {"retransmit", "send_reset"} <= att:
        finish(2, "INCONCLUSIVE retransmit/send_reset sensor not attached (attached=%s skipped=%s)" % (sorted(att), sD.get("skipped")))
    if t.get("readErrors",0) or t.get("badFamily",0):
        finish(2, "INCONCLUSIVE sensor read errors (offsets wrong for this kernel)")

    fwd = (HIP, sport, CIP, cport)       # H -> C : "local -> remote" from H's point of view
    rev = (CIP, cport, HIP, sport)
    retrans_keys = {k for d_ in (dA, dB, dC) for k, v in d_.items() if v[0] and k in (fwd, rev)}
    if not retrans_keys:
        finish(2, "INCONCLUSIVE no retransmit was counted for the test connection (netem loss or tcp_retransmit_skb not effective)")
    rst_conn = {}
    for tag, d_ in (("B", dB), ("C", dC)):
        for k, v in d_.items():
            if v[1] and k in (fwd, rev):
                rst_conn.setdefault(k, []).append(tag)
    rst_d = {k: v for k, v in dD.items() if v[1] and HIP in (k[0], k[2]) and CIP in (k[0], k[2])}

    print("verdict inputs:")
    print("  retransmit key(s):   %s" % (", ".join(sorted(name(k) for k in retrans_keys))))
    print("  rst_sent key(s), same connection:  %s" % (", ".join("%s (phase %s)" % (name(k), "+".join(v)) for k, v in sorted(rst_conn.items(), key=lambda x: name(x[0]))) or "none"))
    print("  rst_sent key(s), closed port:      %s" % (", ".join(sorted(name(k) for k in rst_d)) or "none"))

    if not rst_conn:
        finish(2, "INCONCLUSIVE no rst_sent was counted for the test connection in phases B or C")
    bad = [k for k in rst_conn if k not in retrans_keys]
    bad_d = [k for k in rst_d if k[0] != HIP]       # H is the sender; local-oriented means src == H
    if bad or bad_d:
        parts = []
        if bad:
            parts.append("same connection: retransmit under [%s] but rst_sent under [%s]" % (
                ", ".join(sorted(name(k) for k in retrans_keys)), ", ".join(sorted(name(k) for k in bad))))
        if bad_d:
            parts.append("closed-port RST sent by HOST keyed [%s] (src is the peer)" % ", ".join(sorted(name(k) for k in bad_d)))
        print("FINDING: " + "; ".join(parts))
        finish(1, "FINDING " + "; ".join(parts))
    finish(0, "PASS retransmit and rst_sent share key %s" % ", ".join(sorted(name(k) for k in retrans_keys)))


try:
    main()
except Done:
    pass
PYEOF
python3 "$D/driver.py" "$D" "$NS" "$HIP" "$CIP" "$HIF"
if [[ -f "$D/result" ]]; then
  read -r RC RESULT <"$D/result"
else
  RC=2; RESULT="INCONCLUSIVE driver crashed before producing a verdict"
fi
exit "$RC"
