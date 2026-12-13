// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// parseUID reads a UID typed into a box. An empty box is not 0: Number('') is
// 0, which would add a rule for root, so only a plain run of digits that fits a
// Linux UID (32 bits) is accepted. It returns null for anything else.
export function parseUID(raw: string): number | null {
  const s = raw.trim();
  if (!/^\d{1,10}$/.test(s)) return null;
  const n = Number(s);
  return n <= 4294967295 ? n : null;
}
