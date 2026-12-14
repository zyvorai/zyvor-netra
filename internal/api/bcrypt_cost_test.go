package api

import "golang.org/x/crypto/bcrypt"

// Tests that load plaintext service credentials would otherwise pay the
// production bcrypt cost on every authenticated request; under -race the
// admin-route sweeps then run for minutes and trip the package timeout.
func init() { bcryptCost = bcrypt.MinCost }
