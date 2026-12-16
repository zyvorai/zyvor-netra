// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && bpfintegration

package bpfintegration

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/zyvorai/netra/internal/dropinfo"
)

// TestK19DropInfoPortsLive is driven by scripts/k19-dropinfo-nonlinear.sh (it is
// skipped unless K19_SCRIPT is set). The script owns the veth/netns lab; this test
// owns the loaded sensor. For every case it asks the script to provoke real drops of
// a TCP flow with a known (src,dst,sport,dport), then compares what the drop map
// recorded. It prints one "K19CASE <name> MATCH|MISMATCH|NODROP ..." line per case
// and never fails on a mismatch itself: the verdict is the script's.
func TestK19DropInfoPortsLive(t *testing.T) {
	script := os.Getenv("K19_SCRIPT")
	if script == "" {
		t.Skip("K19_SCRIPT not set (run scripts/k19-dropinfo-nonlinear.sh)")
	}
	s := loadDropInfo(t)

	type kcase struct {
		name         string
		sport, dport uint16
		src, dst     string
	}
	cases := []kcase{}
	base := 41000
	for _, n := range strings.Fields(os.Getenv("K19_CASES")) {
		src, dst := "10.19.0.1", "10.19.0.2"
		cases = append(cases, kcase{n, uint16(base), uint16(base + 1000), src, dst})
		base += 7
	}

	key := func(f dropinfo.Flow) string {
		return fmt.Sprintf("%s|%s|%s|%s|%d|%d|%s", f.Family, f.Proto, f.Src, f.Dst, f.SrcPort, f.DstPort, f.Reason)
	}
	snapCounts := func() map[string]uint64 {
		m := map[string]uint64{}
		for _, f := range dropSnap(t, s).Flows {
			m[key(f)] += f.Count
		}
		return m
	}

	for _, c := range cases {
		before := snapCounts()
		cmd := exec.Command("bash", script, "traffic", c.name, c.src, c.dst, strconv.Itoa(int(c.sport)), strconv.Itoa(int(c.dport)))
		out, err := cmd.CombinedOutput()
		if err != nil {
			fmt.Printf("K19CASE %s ERROR traffic helper failed: %v: %s\n", c.name, err, strings.TrimSpace(string(out)))
			continue
		}
		sn := dropSnap(t, s)
		var exact, wrongPorts, wrongAddr, unattrib uint64
		var examples []string
		for _, f := range sn.Flows {
			d := f.Count - before[key(f)]
			if f.Count < before[key(f)] || d == 0 {
				continue
			}
			isLab := strings.HasPrefix(f.Src, "10.19.0.") || strings.HasPrefix(f.Dst, "10.19.0.")
			switch {
			case f.Family == "":
				unattrib += d
			case f.Family == "ipv4" && f.Proto == "tcp" && f.Src == c.src && f.Dst == c.dst:
				if f.SrcPort == c.sport && f.DstPort == c.dport {
					exact += d
				} else {
					wrongPorts += d
					examples = append(examples, fmt.Sprintf("%s:%d>%s:%d(%s,x%d)", f.Src, f.SrcPort, f.Dst, f.DstPort, f.Reason, d))
				}
			case isLab && f.Proto == "tcp":
				wrongAddr += d
				examples = append(examples, fmt.Sprintf("%s:%d>%s:%d(%s,x%d)", f.Src, f.SrcPort, f.Dst, f.DstPort, f.Reason, d))
			}
		}
		verdict := "MATCH"
		switch {
		case wrongPorts+wrongAddr > 0:
			verdict = "MISMATCH"
		case exact == 0:
			verdict = "NODROP"
		}
		if len(examples) > 5 {
			examples = examples[:5]
		}
		fmt.Printf("K19CASE %s %s expected=%s:%d>%s:%d exact=%d wrongPorts=%d wrongAddr=%d unattributed=%d wrong=%v\n",
			c.name, verdict, c.src, c.sport, c.dst, c.dport, exact, wrongPorts, wrongAddr, unattrib, examples)
	}

	// Case (b): raw frames, see the script. The helper prints its expectation as
	// "RAW <name> <kind>"; we only report what the map holds for the lab prefix.
	if os.Getenv("K19_RAW") == "1" {
		before := snapCounts()
		out, err := exec.Command("bash", script, "traffic", "raw", "10.19.0.1", "10.19.0.2", "4000", "5000").CombinedOutput()
		if err != nil {
			fmt.Printf("K19CASE raw ERROR %v: %s\n", err, strings.TrimSpace(string(out)))
			return
		}
		sn := dropSnap(t, s)
		var good, bogus uint64
		var examples []string
		for _, f := range sn.Flows {
			d := f.Count - before[key(f)]
			if f.Count < before[key(f)] || d == 0 || f.Family == "" {
				continue
			}
			if f.Src == "10.19.0.1" && f.Dst == "10.19.0.2" && f.Proto == "udp" && f.SrcPort == 4000 && f.DstPort == 5000 {
				good += d
			} else if strings.HasPrefix(f.Src, "10.19.0.") || strings.HasPrefix(f.Dst, "10.19.0.") || strings.HasPrefix(f.Src, "69.") || strings.HasPrefix(f.Src, "0.") {
				// a tuple the sensor invented from the bait frame (or a wrong read)
				bogus += d
				examples = append(examples, fmt.Sprintf("%s>%s %s %d>%d (%s)", f.Src, f.Dst, f.Proto, f.SrcPort, f.DstPort, f.Reason))
			}
		}
		verdict := "MATCH"
		if bogus > 0 {
			verdict = "MISMATCH"
		} else if good == 0 {
			verdict = "NODROP"
		}
		if len(examples) > 5 {
			examples = examples[:5]
		}
		fmt.Printf("K19CASE raw %s validUDPTuple=%d bogusTuples=%d examples=%v\n", verdict, good, bogus, examples)
	}
}
