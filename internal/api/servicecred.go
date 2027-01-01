// Copyright 2027 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/zyvorai/netra/internal/oidcauth"
)

// bcryptCost is the work factor for hashing service credential keys at load.
// Cost 10 keeps verify under a few ms on typical controller hardware while
// remaining expensive for offline guessing.
var bcryptCost = 10

// serviceCred is one scoped API credential loaded from
// NETRA_SERVICE_CREDENTIALS_FILE.
type serviceCred struct {
	ID         string
	Role       oidcauth.Role
	Hash       []byte // bcrypt hash
	Namespaces []string
	Clusters   []string
	Tenants    []string
}

type serviceCredFile struct {
	ID         string   `json:"id"`
	Key        string   `json:"key,omitempty"`     // plaintext; bcrypt-hashed at load
	KeyHash    string   `json:"keyHash,omitempty"` // bcrypt hash string
	Role       string   `json:"role"`
	Namespaces []string `json:"namespaces,omitempty"`
	Clusters   []string `json:"clusters,omitempty"`
	Tenants    []string `json:"tenants,omitempty"`
}

// loadServiceCreds reads a JSON array of scoped credentials. Empty path is OK.
func loadServiceCreds(path string) ([]serviceCred, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // operator-configured path
	if err != nil {
		return nil, err
	}
	var rows []serviceCredFile
	if err := json.Unmarshal(b, &rows); err != nil {
		return nil, fmt.Errorf("parse service credentials: %w", err)
	}
	out := make([]serviceCred, 0, len(rows))
	for i, row := range rows {
		id := strings.TrimSpace(row.ID)
		if id == "" {
			return nil, fmt.Errorf("service credentials[%d]: id is required", i)
		}
		role, err := oidcauth.ParseRole(row.Role)
		if err != nil || role == oidcauth.RoleNone {
			return nil, fmt.Errorf("service credentials[%d]: role: %w", i, err)
		}
		var hash []byte
		switch {
		case strings.TrimSpace(row.KeyHash) != "":
			hash = []byte(strings.TrimSpace(row.KeyHash))
			if _, err := bcrypt.Cost(hash); err != nil {
				return nil, fmt.Errorf("service credentials[%d]: keyHash must be a bcrypt hash: %w", i, err)
			}
		case row.Key != "":
			hash, err = bcrypt.GenerateFromPassword([]byte(row.Key), bcryptCost)
			if err != nil {
				return nil, fmt.Errorf("service credentials[%d]: hash key: %w", i, err)
			}
		default:
			return nil, fmt.Errorf("service credentials[%d]: key or keyHash is required", i)
		}
		out = append(out, serviceCred{
			ID: id, Role: role, Hash: hash,
			Namespaces: trimList(row.Namespaces),
			Clusters:   trimList(row.Clusters),
			Tenants:    trimList(row.Tenants),
		})
	}
	return out, nil
}

func trimList(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// credCompare is the bcrypt check; a variable so tests can count calls.
var credCompare = bcrypt.CompareHashAndPassword

// credResult is the outcome of matching a bearer token against the service
// credentials.
type credResult int

const (
	credNoMatch credResult = iota
	credMatch
	credBusy // too many bcrypt compares already running; nothing was decided
)

const (
	credPosTTL   = time.Minute      // a verified token skips bcrypt for this long
	credNegTTL   = 30 * time.Second // a rejected token is not re-hashed for this long
	credCacheMax = 2048             // entries per table; a full table stops caching, never grows
)

// credCache keeps bcrypt (about 50ms of CPU per credential) off the hot path.
// It is keyed by an HMAC of the token under a per-process random key, so no
// token is held in memory, and
// bounded. A concurrency cap stops a flood of distinct bad tokens from taking
// every core: callers over the cap are told to retry, not queued.
type credCache struct {
	mu      sync.Mutex
	macOnce sync.Once
	macKey  [32]byte
	pos     map[[32]byte]credHit
	neg     map[[32]byte]time.Time
	sem     chan struct{}
	clock   func() time.Time // tests; nil means time.Now
}

// key derives the cache key for a token.
func (c *credCache) key(tok string) (out [32]byte) {
	c.macOnce.Do(func() {
		if _, err := rand.Read(c.macKey[:]); err != nil {
			panic(err)
		}
	})
	m := hmac.New(sha256.New, c.macKey[:])
	_, _ = m.Write([]byte(tok))
	copy(out[:], m.Sum(nil))
	return out
}

type credHit struct {
	idx int
	id  string
	exp time.Time
}

func (c *credCache) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

// acquire takes one bcrypt slot without waiting.
func (c *credCache) acquire() bool {
	c.mu.Lock()
	if c.sem == nil {
		n := runtime.GOMAXPROCS(0) / 2
		if n < 1 {
			n = 1
		}
		c.sem = make(chan struct{}, n)
	}
	sem := c.sem
	c.mu.Unlock()
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (c *credCache) release() {
	c.mu.Lock()
	sem := c.sem
	c.mu.Unlock()
	<-sem
}

func (c *credCache) lookup(key [32]byte, now time.Time) (hit credHit, pos, neg bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.pos[key]; ok {
		if now.Before(h.exp) {
			return h, true, false
		}
		delete(c.pos, key)
	}
	if exp, ok := c.neg[key]; ok {
		if now.Before(exp) {
			return credHit{}, false, true
		}
		delete(c.neg, key)
	}
	return credHit{}, false, false
}

func (c *credCache) remember(key [32]byte, hit *credHit, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if hit != nil {
		if c.pos == nil {
			c.pos = map[[32]byte]credHit{}
		}
		if len(c.pos) >= credCacheMax {
			for k, h := range c.pos {
				if !now.Before(h.exp) {
					delete(c.pos, k)
				}
			}
			if len(c.pos) >= credCacheMax {
				return
			}
		}
		hit.exp = now.Add(credPosTTL)
		c.pos[key] = *hit
		return
	}
	if c.neg == nil {
		c.neg = map[[32]byte]time.Time{}
	}
	if len(c.neg) >= credCacheMax {
		for k, exp := range c.neg {
			if !now.Before(exp) {
				delete(c.neg, k)
			}
		}
		if len(c.neg) >= credCacheMax {
			return
		}
	}
	c.neg[key] = now.Add(credNegTTL)
}

func (s *Server) credPrincipal(c serviceCred) principal {
	return principal{
		kind:       "service",
		name:       "svc:" + c.ID,
		role:       c.Role,
		Namespaces: append([]string(nil), c.Namespaces...),
		Clusters:   append([]string(nil), c.Clusters...),
		Tenants:    append([]string(nil), c.Tenants...),
	}
}

func (s *Server) matchServiceCred(tok string) (principal, credResult) {
	if s == nil || tok == "" || len(s.serviceCreds) == 0 {
		return principal{}, credNoMatch
	}
	key := s.credCache.key(tok)
	now := s.credCache.now()
	if hit, pos, neg := s.credCache.lookup(key, now); pos {
		// serviceCreds is fixed after startup; the ID check is a guard, not a hot path.
		if hit.idx < len(s.serviceCreds) && s.serviceCreds[hit.idx].ID == hit.id {
			return s.credPrincipal(s.serviceCreds[hit.idx]), credMatch
		}
	} else if neg {
		return principal{}, credNoMatch
	}
	if !s.credCache.acquire() {
		return principal{}, credBusy
	}
	defer s.credCache.release()
	tokBytes := []byte(tok)
	for i, c := range s.serviceCreds {
		if credCompare(c.Hash, tokBytes) != nil {
			continue
		}
		s.credCache.remember(key, &credHit{idx: i, id: c.ID}, s.credCache.now())
		return s.credPrincipal(c), credMatch
	}
	s.credCache.remember(key, nil, s.credCache.now())
	return principal{}, credNoMatch
}
