// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package chatops

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// teamsConfirmTTL is how long a Teams confirmation stays valid. The Slack
// button needs no such limit because Slack signs the click; a Teams user
// types the token, so it has to prove it came from this bot.
const teamsConfirmTTL = 5 * time.Minute

// teamsNow is overridable for tests.
var teamsNow = time.Now

// processTeamsKey signs confirmation tokens when TeamsConfig.TokenKey is not
// set. It is random per process, so a restart invalidates pending tokens,
// which only live five minutes anyway.
var processTeamsKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("chatops: cannot read random bytes: " + err.Error())
	}
	return k
}()

type teamsTokenClaims struct {
	M   string `json:"m"`
	P   string `json:"p"`
	B   string `json:"b"`
	S   string `json:"s"`
	U   string `json:"u"`
	Exp int64  `json:"e"`
}

func teamsKey(cfg TeamsConfig) []byte {
	if len(cfg.TokenKey) > 0 {
		return cfg.TokenKey
	}
	return processTeamsKey
}

func teamsMAC(key []byte, payload string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// sealTeamsPending turns a pending action into a token only this bot can
// have produced, only the user it was issued to can use, and only for a few
// minutes: <base64url claims>.<base64url HMAC-SHA256>.
func sealTeamsPending(cfg TeamsConfig, p pendingAction, userID string) string {
	raw, _ := json.Marshal(teamsTokenClaims{M: p.Method, P: p.Path, B: p.Body, S: p.Summary, U: userID, Exp: teamsNow().Add(teamsConfirmTTL).Unix()})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + base64.RawURLEncoding.EncodeToString(teamsMAC(teamsKey(cfg), payload))
}

var errTeamsToken = errors.New("confirmation token is invalid, expired or belongs to another user")

// openTeamsPending checks the signature, the expiry and that userID is the
// user the token was issued to, then returns the action it carries.
func openTeamsPending(cfg TeamsConfig, token, userID string) (pendingAction, error) {
	payload, sig, ok := strings.Cut(token, ".")
	if !ok {
		return pendingAction{}, errTeamsToken
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(want, teamsMAC(teamsKey(cfg), payload)) {
		return pendingAction{}, errTeamsToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return pendingAction{}, errTeamsToken
	}
	var c teamsTokenClaims
	if err := json.Unmarshal(raw, &c); err != nil || c.U == "" || c.U != userID || teamsNow().Unix() > c.Exp {
		return pendingAction{}, errTeamsToken
	}
	return pendingAction{Method: c.M, Path: c.P, Body: c.B, Summary: c.S}, nil
}
