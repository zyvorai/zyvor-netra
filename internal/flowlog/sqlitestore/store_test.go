// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package sqlitestore

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/zyvorai/netra/internal/flowlog"
	"github.com/zyvorai/netra/internal/models"
)

func TestSQLiteAppendQueryPrune(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "flows.db")
	s, err := Open(path, flowlog.Options{Retain: time.Hour, Max: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Now().UTC().Truncate(time.Second)
	recs := []flowlog.Record{
		{ObservedAt: now.Add(-2 * time.Minute), Peer: "10.0.0.1", Port: 80, Namespace: "a", Pod: "p", Packets: 1},
		{ObservedAt: now.Add(-time.Minute), Peer: "10.0.0.2", Port: 443, Namespace: "a", Pod: "p", Packets: 2},
		{ObservedAt: now.Add(-30 * time.Second), Peer: "10.0.0.3", Port: 53, Namespace: "b", Pod: "q", Packets: 3},
		{ObservedAt: now, Peer: "10.0.0.4", Port: 22, Namespace: "a", Pod: "p", Packets: 4},
	}
	if err := s.Append(recs); err != nil {
		t.Fatal(err)
	}
	if s.Len() != 3 {
		t.Fatalf("len after max prune: %d", s.Len())
	}
	res := s.Query(flowlog.Query{Namespace: "a", Limit: 10})
	if res.Matched != 2 {
		t.Fatalf("matched %d want 2: %+v", res.Matched, res.Records)
	}
	if len(res.Records) != 2 || res.Records[0].Peer != "10.0.0.4" {
		t.Fatalf("newest-first: %+v", res.Records)
	}
	for _, line := range res.Limitations {
		if line == "" {
			t.Fatal("empty limitation")
		}
	}
}

func TestSQLiteByteBudget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "flows.db")
	s, err := Open(path, flowlog.Options{Retain: 24 * time.Hour, Max: 10000, MaxBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	batch := make([]flowlog.Record, 0, 200)
	for i := 0; i < 200; i++ {
		batch = append(batch, flowlog.Record{
			ObservedAt: now.Add(time.Duration(i) * time.Second),
			Peer:       "10.0.0.9", Port: 8080, Namespace: "ns", Pod: "pod",
			Packets: uint64(i + 1), Bytes: uint64(i * 100), Comm: "pad-comm-value",
		})
	}
	if err := s.Append(batch); err != nil {
		t.Fatal(err)
	}
	if s.Len() >= 200 {
		t.Fatalf("expected row prune under byte budget, len=%d", s.Len())
	}
}

// The byte budget trims the oldest rows until the data fits. Deleted pages stay
// in the file, so measuring the file size instead of the live pages made every
// prune run until the table was empty.
func TestSQLiteByteBudgetKeepsTheNewestRows(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "flows.db"), flowlog.Options{Retain: 24 * time.Hour, Max: 100000, MaxBytes: 64 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	const total = 3000
	batch := make([]flowlog.Record, 0, total)
	for i := 0; i < total; i++ {
		batch = append(batch, flowlog.Record{
			ObservedAt: now.Add(time.Duration(i) * time.Second),
			Peer:       "10.0.0.9", Port: 8080, Namespace: "ns", Pod: "pod",
			Packets: uint64(i + 1), Bytes: uint64(i * 100), Comm: "pad-comm-value",
		})
	}
	if err := s.Append(batch); err != nil {
		t.Fatal(err)
	}
	if s.Len() == 0 {
		t.Fatal("the byte budget wiped the whole history")
	}
	if s.Len() >= total {
		t.Fatalf("expected some pruning under the budget, len=%d", s.Len())
	}
	res := s.Query(flowlog.Query{Limit: 1})
	if len(res.Records) != 1 || res.Records[0].Packets != uint64(total) {
		t.Fatalf("the newest row must survive the prune: %+v", res.Records)
	}
}

func TestImportJSON(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "state.flows")
	dbPath := filepath.Join(dir, "state.flows.db")
	mem := flowlog.NewLimited(time.Hour, 100)
	base := time.Now().UTC().Truncate(time.Second)
	mk := func(packets uint64) models.AgentReport {
		return models.AgentReport{
			Node: "n1",
			Stats: []models.DestinationStat{{
				DestinationIP: "10.0.0.8", Port: 80, Protocol: "TCP",
				Packets: packets, Bytes: packets * 10, Namespace: "app", Pod: "api",
			}},
		}
	}
	mem.Ingest(base, mk(10))
	mem.Ingest(base.Add(time.Second), mk(20))
	if err := mem.Save(jsonPath); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dbPath, flowlog.Options{Retain: time.Hour, Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.ImportJSON(jsonPath); err != nil {
		t.Fatal(err)
	}
	if s.Len() != 1 {
		t.Fatalf("imported len %d", s.Len())
	}
}

func TestSQLiteQueryPortFiltersBeforeTheLimit(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "flows.db"), flowlog.Options{Retain: 24 * time.Hour, Max: 10000})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	recs := []flowlog.Record{{ObservedAt: now.Add(-time.Hour), Peer: "10.0.0.1", Port: 443, Packets: 1}}
	for i := 0; i < 10; i++ {
		recs = append(recs, flowlog.Record{ObservedAt: now.Add(-time.Duration(i) * time.Second), Peer: "10.0.0.2", Port: 80, Packets: 2})
	}
	if err := s.Append(recs); err != nil {
		t.Fatal(err)
	}
	res := s.Query(flowlog.Query{Port: 443, Limit: 3})
	if len(res.Records) != 1 || res.Records[0].Port != 443 || res.Matched != 1 || res.Truncated {
		t.Fatalf("port 443 with limit 3: %+v", res)
	}
}

func TestSQLiteKeepsDNSNameAndTLSSNI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "flows.db")
	s, err := Open(path, flowlog.Options{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := s.Append([]flowlog.Record{{ObservedAt: now, Peer: "10.0.0.9", Port: 443, Packets: 1, DNSName: "api.example.com", TLSSNI: "api.example.com"}}); err != nil {
		t.Fatal(err)
	}
	check := func(s *Store) {
		t.Helper()
		res := s.Query(flowlog.Query{Limit: 10})
		if len(res.Records) != 1 || res.Records[0].DNSName != "api.example.com" || res.Records[0].TLSSNI != "api.example.com" {
			t.Fatalf("dns/sni lost: %+v", res.Records)
		}
	}
	check(s)
	_ = s.Close()
	s2, err := Open(path, flowlog.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	check(s2)
}

func TestSQLiteMigratesOldDBWithoutDNSColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "flows.db")
	s, err := Open(path, flowlog.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE flows DROP COLUMN dns_name`, `ALTER TABLE flows DROP COLUMN tls_sni`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Skip("drop column unsupported: ", err)
		}
	}
	_ = s.Close()
	s2, err := Open(path, flowlog.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if err := s2.Append([]flowlog.Record{{ObservedAt: time.Now(), Peer: "1.1.1.1", Port: 1, Packets: 1, DNSName: "x"}}); err != nil {
		t.Fatal(err)
	}
}
