// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package flowsink

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/zyvorai/netra/internal/flowlog"
)

var identRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ClickHouseConfig configures the ClickHouse HTTP interface. The table must
// exist; docs/flow-stream-export.md has its schema.
type ClickHouseConfig struct {
	URL      string // e.g. https://clickhouse:8443
	Database string // default "default"
	Table    string // default "netra_flows"
	User     string
	Password string
	TLS      TLSConfig
}

// NewClickHouse builds a destination that inserts JSONEachRow.
func NewClickHouse(c ClickHouseConfig) (*Destination, error) {
	u, err := parseBaseURL("clickhouse", c.URL)
	if err != nil {
		return nil, err
	}
	if c.Database == "" {
		c.Database = "default"
	}
	if c.Table == "" {
		c.Table = "netra_flows"
	}
	if !identRE.MatchString(c.Database) || !identRE.MatchString(c.Table) {
		return nil, errors.New("clickhouse database and table must be plain identifiers (letters, digits, underscore)")
	}
	if c.Password != "" && c.User == "" {
		return nil, errors.New("clickhouse password is set without a user")
	}
	headers := map[string]string{"Content-Type": "application/x-ndjson"}
	if c.User != "" {
		headers["X-ClickHouse-User"] = c.User
	}
	var secrets []string
	if c.Password != "" {
		headers["X-ClickHouse-Key"] = c.Password
		secrets = append(secrets, c.Password)
	}
	if err := checkHeaders("clickhouse", headers); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("query", fmt.Sprintf("INSERT INTO `%s`.`%s` FORMAT JSONEachRow", c.Database, c.Table))
	// Report insert errors in the status instead of after a 200 has started.
	q.Set("wait_end_of_query", "1")
	// A table without a newer column still accepts rows.
	q.Set("input_format_skip_unknown_fields", "1")
	return &Destination{
		name: "clickhouse", url: strings.TrimRight(u.String(), "/") + "/?" + q.Encode(),
		headers: headers, secrets: secrets, tls: c.TLS,
		encode: encodeClickHouse,
		check: func(h http.Header, _ []byte) (int, error) {
			if code := h.Get("X-ClickHouse-Exception-Code"); code != "" {
				return 0, fmt.Errorf("clickhouse exception code %q", code)
			}
			return 0, nil
		},
	}, nil
}

type chRow struct {
	ObservedAt      string `json:"observed_at"`
	Node            string `json:"node"`
	Namespace       string `json:"namespace"`
	Pod             string `json:"pod"`
	WorkloadKind    string `json:"workload_kind"`
	WorkloadName    string `json:"workload_name"`
	Peer            string `json:"peer"`
	Port            uint16 `json:"port"`
	Protocol        string `json:"protocol"`
	Direction       string `json:"direction"`
	AppProtocol     string `json:"app_protocol"`
	Packets         uint64 `json:"packets"`
	Bytes           uint64 `json:"bytes"`
	Blocked         uint64 `json:"blocked"`
	Retransmissions uint64 `json:"retransmissions"`
	RTOs            uint64 `json:"rtos"`
	SRTTUS          uint64 `json:"srtt_us"`
	PID             uint32 `json:"pid"`
	Comm            string `json:"comm"`
	DNSName         string `json:"dns_name"`
	TLSSNI          string `json:"tls_sni"`
}

func encodeClickHouse(recs []flowlog.Record) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, r := range recs {
		if err := enc.Encode(chRow{
			ObservedAt: r.ObservedAt.UTC().Format("2006-01-02 15:04:05.000"),
			Node:       r.Node, Namespace: r.Namespace, Pod: r.Pod,
			WorkloadKind: r.WorkloadKind, WorkloadName: r.WorkloadName,
			Peer: r.Peer, Port: r.Port, Protocol: r.Protocol, Direction: r.Direction, AppProtocol: r.AppProtocol,
			Packets: r.Packets, Bytes: r.Bytes, Blocked: r.Blocked, Retransmissions: r.Retrans, RTOs: r.RTOs,
			SRTTUS: r.SRTTUS, PID: r.PID, Comm: r.Comm, DNSName: r.DNSName, TLSSNI: r.TLSSNI,
		}); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}
