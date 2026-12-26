// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build !linux

package ctstats

import "errors"

func read() (map[string]uint64, error) { return nil, errors.New("conntrack statistics need Linux") }
