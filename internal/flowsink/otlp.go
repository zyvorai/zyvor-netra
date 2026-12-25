// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package flowsink

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/zyvorai/netra/internal/flowlog"
)

// OTLPConfig configures OTLP/HTTP JSON logs, one log record per flow delta.
type OTLPConfig struct {
	Endpoint string // collector base URL; /v1/logs is appended
	Headers  map[string]string
	TLS      TLSConfig
}

// NewOTLP builds an OTLP logs destination.
func NewOTLP(c OTLPConfig) (*Destination, error) {
	u, err := parseBaseURL("otlp", c.Endpoint)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(u.String(), "/")
	if strings.HasSuffix(base, "/v1/logs") {
		return nil, errors.New("otlp endpoint is a base URL; drop the trailing /v1/logs")
	}
	if err := checkHeaders("otlp", c.Headers); err != nil {
		return nil, err
	}
	headers := map[string]string{}
	var secrets []string
	for k, v := range c.Headers {
		headers[k] = v
		secrets = append(secrets, v)
		// "Bearer x": also redact the bare token.
		if _, token, ok := strings.Cut(v, " "); ok && len(token) >= 8 {
			secrets = append(secrets, token)
		}
	}
	headers["Content-Type"] = "application/json"
	return &Destination{
		name: "otlp", url: base + "/v1/logs", headers: headers, secrets: secrets, tls: c.TLS,
		encode: encodeOTLP, check: checkOTLP,
	}, nil
}

// checkOTLP reads the partial-success answer. Rejected records are counted,
// not resent: the collector already took the rest.
func checkOTLP(_ http.Header, body []byte) (int, error) {
	var r struct {
		PartialSuccess struct {
			Rejected json.RawMessage `json:"rejectedLogRecords"`
		} `json:"partialSuccess"`
	}
	if json.Unmarshal(body, &r) != nil {
		return 0, nil
	}
	// int64 is a string in OTLP JSON, but accept a number too.
	n, _ := strconv.Atoi(strings.Trim(string(r.PartialSuccess.Rejected), `"`))
	return n, nil
}

type otlpValue struct {
	String *string `json:"stringValue,omitempty"`
	Int    string  `json:"intValue,omitempty"`
}

type otlpAttr struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpLog struct {
	TimeUnixNano   string     `json:"timeUnixNano"`
	SeverityNumber int        `json:"severityNumber"`
	SeverityText   string     `json:"severityText"`
	Body           otlpValue  `json:"body"`
	Attributes     []otlpAttr `json:"attributes"`
}

func encodeOTLP(recs []flowlog.Record) ([]byte, error) {
	logs := make([]otlpLog, 0, len(recs))
	for _, r := range recs {
		var attrs []otlpAttr
		str := func(k, v string) {
			if v != "" {
				attrs = append(attrs, otlpAttr{k, otlpValue{String: &v}})
			}
		}
		num := func(k string, v uint64) {
			attrs = append(attrs, otlpAttr{k, otlpValue{Int: strconv.FormatUint(v, 10)}})
		}
		str("event.name", "netra.flow")
		str("k8s.node.name", r.Node)
		str("k8s.namespace.name", r.Namespace)
		str("k8s.pod.name", r.Pod)
		str("netra.workload.kind", r.WorkloadKind)
		str("netra.workload.name", r.WorkloadName)
		str("netra.peer", r.Peer)
		num("netra.port", uint64(r.Port))
		str("network.transport", r.Protocol)
		str("netra.direction", r.Direction)
		str("netra.app_protocol", r.AppProtocol)
		num("netra.packets", r.Packets)
		num("netra.bytes", r.Bytes)
		num("netra.blocked", r.Blocked)
		num("netra.retransmissions", r.Retrans)
		num("netra.rtos", r.RTOs)
		num("netra.srtt_us", r.SRTTUS)
		if r.PID != 0 {
			num("process.pid", uint64(r.PID))
		}
		str("process.command", r.Comm)
		str("netra.dns_name", r.DNSName)
		str("netra.tls_sni", r.TLSSNI)
		sev, text := 9, "INFO"
		if r.Blocked > 0 {
			sev, text = 13, "WARN"
		}
		body := fmt.Sprintf("flow %s/%s %s %s:%d", r.Namespace, r.Pod, r.Protocol, r.Peer, r.Port)
		logs = append(logs, otlpLog{
			TimeUnixNano:   strconv.FormatInt(r.ObservedAt.UnixNano(), 10),
			SeverityNumber: sev, SeverityText: text,
			Body: otlpValue{String: &body}, Attributes: attrs,
		})
	}
	service := "netra"
	return json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": []otlpAttr{{"service.name", otlpValue{String: &service}}}},
		"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": "netra.flow"}, "logRecords": logs}},
	}}})
}
