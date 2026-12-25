// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package store

import (
	"fmt"
	"time"
)

// maxRevokedSessions bounds the list; entries also lapse with their session.
const maxRevokedSessions = 10000

// RevokeSession records a signed-out console session until it would have
// expired anyway. id is a digest, never the cookie itself. On a persistence
// error the session stays revoked for this process.
func (s *Store) RevokeSession(id string, until time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, t := range s.revokedSessions {
		if !now.Before(t) {
			delete(s.revokedSessions, k)
		}
	}
	if s.revokedSessions == nil {
		s.revokedSessions = map[string]time.Time{}
	}
	if len(s.revokedSessions) >= maxRevokedSessions {
		return fmt.Errorf("revoked session list is full")
	}
	s.revokedSessions[id] = until.UTC()
	if err := s.persistLocked(); err != nil {
		return fmt.Errorf("%w: %v", ErrPersistence, err)
	}
	return nil
}

// SessionRevoked reports whether RevokeSession recorded id.
func (s *Store) SessionRevoked(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.revokedSessions[id]
	return ok
}
