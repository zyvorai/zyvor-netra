// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build !linux

package agent

import "github.com/zyvorai/netra/internal/models"

func readNetDiag() *models.NetDiagSnapshot { return nil }
