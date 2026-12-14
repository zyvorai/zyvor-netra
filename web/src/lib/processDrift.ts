// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Shape of GET /api/v1/ebpf/{capdrift,nsdrift,exehash} (models.CapDriftResponse,
// NamespaceDriftResponse, ExeHashDriftResponse): `anomalies` (severity/kind/subject/message)
// plus the raw `events`. There is no `findings`/`items`/`changes` field. The agent-restart
// blind spot arrives as an anomaly whose kind ends in "-coverage-gap", not as a flag.
export type DriftAnomaly = { severity?: string; kind?: string; subject?: string; message?: string };
export type DriftResponse = { anomalies?: DriftAnomaly[]; events?: { comm?: string; pid?: number }[] };

export function summarizeDrift(data: DriftResponse | null | undefined): { rows: DriftAnomaly[]; coverageGap: boolean } {
  const all = data?.anomalies || [];
  const isGap = (a: DriftAnomaly) => (a.kind || '').endsWith('-coverage-gap');
  return { rows: all.filter((a) => !isGap(a)), coverageGap: all.some(isGap) };
}
