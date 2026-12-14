import { useState } from 'react';
import { Activity, ChevronDown, ChevronRight, Trash2, X } from 'lucide-react';
import type { ProtocolTrace } from '../types';

interface TraceDrawerProps {
  open: boolean;
  traces: ProtocolTrace[];
  onClose: () => void;
  onClear: () => void;
}

const FILTERS = ['all', 'discovery', 'oauth', 'openapi', 'mcp', 'conversations', 'web_browsing'];

export function TraceDrawer({ open, traces, onClose, onClear }: TraceDrawerProps) {
  const [filter, setFilter] = useState('all');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  if (!open) return null;

  const filtered =
    filter === 'all' ? traces : traces.filter((t) => t.interface === filter);

  return (
    <aside className="flex h-full w-96 shrink-0 flex-col border-l border-slate-200 bg-slate-950 text-slate-100">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3.5">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-emerald-400" />
          <span className="text-xs font-semibold tracking-wide text-white">
            Protocol Trace Inspector
          </span>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
            {filtered.length}
          </span>
        </div>
        <div className="flex items-center gap-1">
          <button
            onClick={onClear}
            title="Clear traces"
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={onClose}
            title="Close inspector"
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Filter pills */}
      <div className="flex flex-wrap gap-1 border-b border-slate-800 px-3 py-2">
        {FILTERS.map((f) => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            className={`rounded-md px-2 py-0.5 font-mono text-[10px] font-medium transition ${
              filter === f
                ? 'bg-emerald-600 text-white'
                : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
            }`}
          >
            {f}
          </button>
        ))}
      </div>

      {/* Trace list */}
      <div className="flex-1 overflow-y-auto divide-y divide-slate-800/80">
        {filtered.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No protocol traces recorded yet. Run a chat prompt or Protocol Lab action to inspect live HTTP headers and payloads.
          </div>
        ) : (
          filtered.map((t) => {
            const isOpen = !!expanded[t.id];
            const statusOk = t.status_code !== null && t.status_code < 400;
            return (
              <div key={t.id} className="p-3">
                <button
                  onClick={() => setExpanded((prev) => ({ ...prev, [t.id]: !prev[t.id] }))}
                  className="flex w-full items-start gap-2 text-left"
                >
                  {isOpen ? (
                    <ChevronDown className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
                  ) : (
                    <ChevronRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-bold text-sky-300">
                          {t.method}
                        </span>
                        <span
                          className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                            statusOk
                              ? 'bg-emerald-950 text-emerald-300'
                              : 'bg-amber-950 text-amber-300'
                          }`}
                        >
                          {t.status_code ?? 'ERR'}
                        </span>
                        <span className="font-mono text-[10px] text-slate-500">
                          {t.duration_ms}ms
                        </span>
                      </div>
                      <span className="font-mono text-[9px] uppercase text-slate-500">
                        {t.interface}
                      </span>
                    </div>
                    <div className="mt-1 truncate text-xs font-medium text-slate-200">
                      {t.summary}
                    </div>
                    <div className="truncate font-mono text-[10px] text-slate-500">{t.url}</div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {t.poppy_session_present && (
                        <span className="rounded bg-emerald-950/90 px-1.5 py-0.5 font-mono text-[9px] text-emerald-300">
                          Poppy-Session: redacted
                        </span>
                      )}
                      {t.authorization_present && (
                        <span className="rounded bg-amber-950/90 px-1.5 py-0.5 font-mono text-[9px] text-amber-300">
                          Auth: redacted
                        </span>
                      )}
                      {t.poppy_extensions && (
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[9px] text-slate-300">
                          Ext: {t.poppy_extensions}
                        </span>
                      )}
                    </div>
                  </div>
                </button>

                {isOpen && (
                  <div className="mt-2.5 space-y-2 pl-5">
                    <div>
                      <div className="font-mono text-[10px] font-semibold uppercase text-slate-400">
                        Request Headers (auth &amp; session headers redacted)
                      </div>
                      <pre className="mt-1 max-h-36 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-sky-200">
                        {JSON.stringify(t.request_headers, null, 2)}
                      </pre>
                    </div>
                    {t.request_body !== null && t.request_body !== undefined && (
                      <div>
                        <div className="font-mono text-[10px] font-semibold uppercase text-slate-400">
                          Request Body
                        </div>
                        <pre className="mt-1 max-h-40 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-slate-200">
                          {JSON.stringify(t.request_body, null, 2)}
                        </pre>
                      </div>
                    )}
                    <div>
                      <div className="font-mono text-[10px] font-semibold uppercase text-slate-400">
                        Response Body
                      </div>
                      <pre className="mt-1 max-h-48 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-emerald-300">
                        {JSON.stringify(t.response_body, null, 2)}
                      </pre>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </aside>
  );
}
