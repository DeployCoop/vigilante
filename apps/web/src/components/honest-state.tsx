'use client';

import React from 'react';
import { AlertTriangle, Info } from 'lucide-react';

/**
 * Shared honest-state banners (sweep4 hunt C).
 *
 * hunt3 made the API routes honest — empty results carry
 * `dataSource: 'none'` / `synthetic: true`, failures return
 * `{ success: false, error }` — but several pages never consumed those
 * flags and rendered no-source / load-failure states as live, clean, or
 * empty. These banners are the consistent page-side rendering:
 * a load failure (including 401/403) is shown as a failure, and a
 * no-source/synthetic result is labelled as such, never as healthy.
 */

/** Describe a failed initial load, keeping the HTTP status visible so
 *  authz denials (401/403) don't read as empty results. */
export function describeLoadFailure(status: number, data: unknown, fallback: string): string {
  const serverError =
    data && typeof data === 'object' && 'error' in data && typeof (data as { error: unknown }).error === 'string'
      ? ((data as { error: string }).error as string)
      : null;
  if (status === 401 || status === 403) {
    return `access denied (HTTP ${status})${serverError ? `: ${serverError}` : ''}`;
  }
  if (status >= 400) {
    return `request failed (HTTP ${status})${serverError ? `: ${serverError}` : ''}`;
  }
  return serverError || fallback;
}

export function LoadErrorBanner({ label, message }: { label: string; message: string }) {
  return (
    <div className="p-3 rounded-xl border border-rose-800 bg-rose-950/40 text-rose-300 font-mono text-xs flex items-start gap-2">
      <AlertTriangle className="w-4 h-4 shrink-0" />
      <span>
        {label} unavailable: {message}. This is a load failure, not an empty result.
      </span>
    </div>
  );
}

export function NoSourceBanner({ message }: { message: string }) {
  return (
    <div className="p-3 rounded-xl border border-amber-800/80 bg-amber-950/30 text-amber-200 font-mono text-xs flex items-start gap-2">
      <Info className="w-4 h-4 shrink-0" />
      <span>{message}</span>
    </div>
  );
}
