import { useState } from 'react';
import {
  Check,
  Copy,
  Fingerprint,
  KeyRound,
  LogOut,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { api } from '../api';
import type { AgentSession } from '../types';

interface SessionsViewProps {
  sessions: AgentSession[];
  onRefreshAll: () => void;
}

export function SessionsView({ sessions, onRefreshAll }: SessionsViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleRefresh(sessionId: string) {
    setBusyId(sessionId);
    setError(null);
    try {
      await api.refreshSession(sessionId);
      onRefreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Refresh failed');
    } finally {
      setBusyId(null);
    }
  }

  async function handleRevoke(sessionId: string) {
    setBusyId(sessionId);
    setError(null);
    try {
      await api.revokeSession(sessionId);
      onRefreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Revocation failed');
    } finally {
      setBusyId(null);
    }
  }

  async function handleDirectSignIn(companyId: string) {
    setError(null);
    try {
      const res = await api.startOAuth(companyId, [
        'orders:read',
        'orders:write',
        'poppy:browser-sign-in',
      ]);
      window.location.href = res.authorization_url;
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to start sign-in');
    }
  }

  function copyText(key: string, text: string) {
    navigator.clipboard.writeText(text);
    setCopiedId(key);
    setTimeout(() => setCopiedId(null), 1500);
  }

  return (
    <div className="flex h-full flex-col overflow-y-auto">
      <div className="border-b border-slate-200 bg-white px-6 py-4">
        <h1 className="text-lg font-semibold text-slate-900">Sessions &amp; Permissions</h1>
        <p className="text-xs text-slate-500">
          Pairwise zero-PII User IDs, scoped OAuth status, and redacted <code className="rounded bg-slate-100 px-1">Poppy-Session</code> claim metadata (raw tokens and signed headers are never exposed in UI)
        </p>
      </div>

      <div className="mx-auto w-full max-w-5xl space-y-5 p-6">
        {error && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800">
            {error}
          </div>
        )}

        {sessions.map((s) => (
          <div
            key={s.session_id}
            className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs"
          >
            {/* Header */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50/70 px-5 py-4">
              <div className="flex items-center gap-3">
                <div
                  className={`flex h-10 w-10 items-center justify-center rounded-xl ${
                    s.signed_in
                      ? 'bg-emerald-900 text-emerald-300'
                      : 'bg-slate-200 text-slate-600'
                  }`}
                >
                  {s.signed_in ? (
                    <ShieldCheck className="h-5 w-5" />
                  ) : (
                    <ShieldOff className="h-5 w-5" />
                  )}
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="text-base font-semibold text-slate-900">{s.company_name}</h2>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                        s.signed_in
                          ? 'bg-emerald-100 text-emerald-800'
                          : 'bg-slate-200 text-slate-700'
                      }`}
                    >
                      {s.signed_in ? 'Signed In' : 'Signed Out (Pseudonymous)'}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-500">
                    sid: {s.session_id} · aud: {s.company_identifier}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                {s.signed_in ? (
                  <>
                    <button
                      onClick={() => handleRefresh(s.session_id)}
                      disabled={busyId === s.session_id || !s.has_refresh_token}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                    >
                      <RefreshCw
                        className={`h-3.5 w-3.5 ${busyId === s.session_id ? 'animate-spin' : ''}`}
                      />
                      Refresh Token
                    </button>
                    <button
                      onClick={() => handleRevoke(s.session_id)}
                      disabled={busyId === s.session_id}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
                    >
                      <LogOut className="h-3.5 w-3.5" />
                      Revoke Access
                    </button>
                  </>
                ) : (
                  <button
                    onClick={() => handleDirectSignIn(s.company_id)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-800"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    Sign in via OAuth PKCE
                  </button>
                )}
              </div>
            </div>

            <div className="space-y-4 p-5">
              {/* Pairwise User ID + Scopes */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <div className="flex items-center justify-between">
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-800">
                      <Fingerprint className="h-4 w-4 text-emerald-700" />
                      Pairwise User ID (Zero PII)
                    </span>
                    <button
                      onClick={() => copyText(s.session_id, s.pairwise_user_id)}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 hover:text-slate-900"
                    >
                      {copiedId === s.session_id ? (
                        <Check className="h-3 w-3 text-emerald-600" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      {copiedId === s.session_id ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <div className="mt-1.5 font-mono text-xs font-semibold text-slate-900">
                    {s.pairwise_user_id}
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500">
                    HMAC-SHA256 derived per Company issuer (§5.1). Companies cannot correlate users across domains.
                  </p>
                </div>

                <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-800">Granted Scopes</span>
                    {s.expires_in !== null && (
                      <span className="font-mono text-[11px] text-slate-500">
                        expires in {Math.floor(s.expires_in / 60)}m {s.expires_in % 60}s
                      </span>
                    )}
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {s.granted_scopes.length > 0 ? (
                      s.granted_scopes.map((scope) => (
                        <span
                          key={scope}
                          className="rounded-md bg-emerald-100 px-2.5 py-1 font-mono text-[11px] font-semibold text-emerald-900"
                        >
                          {scope}
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-slate-400">
                        No account scopes granted (signed-out session only)
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {/* Redacted Poppy-Session Status & Claim Metadata */}
              <div className="rounded-xl border border-slate-200 bg-slate-950 p-4 text-slate-100">
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-emerald-400">
                    Poppy-Session Header Configuration &amp; Claim Metadata
                  </span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-amber-300">
                    Header Value: {s.session_header_redacted}
                  </span>
                </div>
                <div className="mb-2 font-mono text-[11px] text-slate-400">
                  Status: {s.session_header_status}
                </div>
                <pre className="max-h-48 overflow-auto rounded-lg bg-slate-900 p-3 font-mono text-[11px] text-emerald-300">
                  {JSON.stringify(s.session_claim_metadata, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
