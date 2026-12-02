// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
import { useCallback, useState } from 'react';

/**
 * A status line that can hold a success note or a failure. Pages used to tell them apart by
 * looking for an "Error:" prefix in String(e); errors now read as plain sentences, so the
 * failure is remembered explicitly. A later success message is never mistaken for a failure.
 */
export function useMessage(initial = '') {
  const [msg, setMsg] = useState(initial);
  const [failed, setFailed] = useState('');
  const fail = useCallback((e: unknown) => {
    const text = String(e);
    setFailed(text);
    setMsg(text);
  }, []);
  return { msg, setMsg, fail, isError: msg !== '' && msg === failed };
}
