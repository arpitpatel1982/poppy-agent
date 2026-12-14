import { useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ExternalLink,
  KeyRound,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  User,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import type { ChatMessage } from '../types';

interface ChatViewProps {
  messages: ChatMessage[];
  onMessagesChange: (messages: ChatMessage[]) => void;
  onRefreshAll: () => void;
}

const DEMO_PROMPTS = [
  'Return my Manzanita rain jacket for something warmer',
  'Browse winter gear via MCP',
  'Show my Manzanita orders',
  'Open Manzanita orders in my browser',
  'Connect me to a human specialist',
];

export function ChatView({ messages, onMessagesChange, onRefreshAll }: ChatViewProps) {
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [busyOp, setBusyOp] = useState<string | null>(null);
  const [mediatedEmail, setMediatedEmail] = useState('demo@manzanita.example');
  const [mediatedPassword, setMediatedPassword] = useState('poppy-demo');
  const [showMediated, setShowMediated] = useState<Record<string, boolean>>({});
  const [error, setError] = useState<string | null>(null);

  async function sendPrompt(text: string) {
    const trimmed = text.trim();
    if (!trimmed || loading) return;
    setError(null);
    setLoading(true);
    setInput('');
    try {
      const res = await api.sendChat(trimmed);
      onMessagesChange(res.messages);
      onRefreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to send message');
    } finally {
      setLoading(false);
    }
  }

  async function handleApprove(opId: string) {
    setBusyOp(opId);
    setError(null);
    try {
      await api.approveOperation(opId, 'tap');
      const hist = await api.getChatHistory();
      onMessagesChange(hist.messages);
      onRefreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to approve operation');
    } finally {
      setBusyOp(null);
    }
  }

  async function handleDecline(opId: string) {
    setBusyOp(opId);
    setError(null);
    try {
      await api.declineOperation(opId);
      const hist = await api.getChatHistory();
      onMessagesChange(hist.messages);
      onRefreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to decline operation');
    } finally {
      setBusyOp(null);
    }
  }

  async function handleMediatedSignIn(companyId: string, scopes: string[]) {
    setLoading(true);
    setError(null);
    try {
      await api.mediatedSignIn(companyId, mediatedEmail, mediatedPassword, scopes);
      onRefreshAll();
      await sendPrompt('Return my Manzanita rain jacket for something warmer');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Mediated sign-in failed');
      setLoading(false);
    }
  }

  async function handleReset() {
    await api.resetChat();
    onMessagesChange([]);
  }

  return (
    <div className="flex h-full flex-col">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-200 bg-white px-6 py-4">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-lg font-semibold text-slate-900">Protocol Demo Chat</h1>
            <span className="rounded-full bg-slate-100 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-slate-700 ring-1 ring-slate-200">
              Rule-Based Demo · No LLM
            </span>
          </div>
          <p className="text-xs text-slate-500">
            Deterministic rule-based workflows exercising Poppy v1.0 Discovery, OAuth PKCE, MCP, OpenAPI, Conversations &amp; Operations v3
          </p>
        </div>
        {messages.length > 0 && (
          <button
            onClick={handleReset}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-50"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Clear chat
          </button>
        )}
      </div>

      {/* Messages */}
      <div className="flex-1 overflow-y-auto px-6 py-6">
        {messages.length === 0 ? (
          <div className="mx-auto max-w-2xl py-8">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xs">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-950 text-emerald-300">
                  <Sparkles className="h-5 w-5" />
                </div>
                <div>
                  <h2 className="text-base font-semibold text-slate-900">
                    Poppy v1.0 Rule-Based Protocol Demo
                  </h2>
                  <p className="text-xs text-slate-500">
                    Deterministic keyword routing (no LLM connected) against Manzanita Supply at <code className="rounded bg-slate-100 px-1 py-0.5">/mock-company</code>
                  </p>
                </div>
              </div>
              <p className="mt-4 text-sm leading-relaxed text-slate-600">
                Try a one-click prompt below to see zero-PII pairwise sessions, OAuth Direct Sign-In with PKCE S256,
                exact-terms Operations v3 approvals, Disclosures badges, and human specialist attribution in action.
              </p>
              <div className="mt-5 flex flex-wrap gap-2">
                {DEMO_PROMPTS.map((prompt) => (
                  <button
                    key={prompt}
                    onClick={() => sendPrompt(prompt)}
                    disabled={loading}
                    className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-left text-xs font-medium text-emerald-900 transition hover:border-emerald-300 hover:bg-emerald-100/80 disabled:opacity-50"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div className="mx-auto max-w-3xl space-y-5">
            {messages.map((msg) => {
              const isUser = msg.role === 'user';
              return (
                <div
                  key={msg.id}
                  className={`flex flex-col ${isUser ? 'items-end' : 'items-start'}`}
                >
                  {/* Attribution badge */}
                  <div className="mb-1.5 flex items-center gap-2 text-xs">
                    {msg.author_type === 'human' ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-indigo-50 px-2 py-0.5 font-medium text-indigo-700 ring-1 ring-indigo-200">
                        <User className="h-3 w-3" />
                        {msg.author_name}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 font-medium text-emerald-800 ring-1 ring-emerald-200">
                        <Bot className="h-3 w-3" />
                        {msg.author_name}
                      </span>
                    )}
                    {msg.company_name && !isUser && (
                      <span className="text-[11px] text-slate-400">{msg.company_name}</span>
                    )}
                  </div>

                  {/* Bubble */}
                  <div
                    className={`w-full max-w-2xl rounded-2xl px-4 py-3 text-sm leading-relaxed shadow-xs ${
                      isUser
                        ? 'bg-slate-900 text-white'
                        : 'border border-slate-200 bg-white text-slate-800'
                    }`}
                  >
                    <p className="whitespace-pre-wrap">{msg.text}</p>

                    {/* Disclosures extension chips */}
                    {msg.disclosures && msg.disclosures.length > 0 && (
                      <div className="mt-3 space-y-1.5">
                        {msg.disclosures.map((d, idx) => (
                          <div
                            key={idx}
                            className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
                          >
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600" />
                            <div>
                              <span className="font-semibold uppercase tracking-wide text-[10px] text-amber-700">
                                Disclosure ·{' '}
                              </span>
                              {d}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Inline OAuth Sign-In Card */}
                    {msg.oauth_card && (
                      <div className="mt-4 rounded-xl border border-emerald-200 bg-emerald-50/50 p-4">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <KeyRound className="h-4 w-4 text-emerald-700" />
                            <span className="text-sm font-semibold text-slate-900">
                              OAuth 2.0 Direct Sign-In · {msg.oauth_card.company_name}
                            </span>
                          </div>
                          <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-800">
                            PKCE S256
                          </span>
                        </div>
                        <div className="mt-3 space-y-1.5">
                          {msg.oauth_card.scopes.map((scope) => {
                            const hint = msg.oauth_card?.scope_hints?.[scope];
                            const desc = msg.oauth_card?.scope_descriptions?.[scope];
                            return (
                              <div
                                key={scope}
                                className="flex items-center justify-between rounded-lg bg-white px-3 py-2 text-xs ring-1 ring-slate-200/80"
                              >
                                <div>
                                  <code className="font-semibold text-slate-900">{scope}</code>
                                  {desc && <div className="text-[11px] text-slate-500">{desc}</div>}
                                </div>
                                {hint && (
                                  <span
                                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                      hint.changes === 'irreversible'
                                        ? 'bg-rose-100 text-rose-800'
                                        : 'bg-slate-100 text-slate-700'
                                    }`}
                                  >
                                    {hint.changes}
                                  </span>
                                )}
                              </div>
                            );
                          })}
                        </div>
                        <div className="mt-4 flex flex-wrap items-center gap-2">
                          <a
                            href={msg.oauth_card.authorization_url}
                            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-4 py-2 text-xs font-semibold text-white shadow-xs hover:bg-emerald-800"
                          >
                            Sign in at {msg.oauth_card.company_name}
                            <ExternalLink className="h-3.5 w-3.5" />
                          </a>
                          <button
                            type="button"
                            onClick={() =>
                              setShowMediated((prev) => ({ ...prev, [msg.id]: !prev[msg.id] }))
                            }
                            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            {showMediated[msg.id] ? 'Hide Mediated Sign-In' : 'Use Mediated Sign-In'}
                          </button>
                        </div>

                        {showMediated[msg.id] && (
                          <div className="mt-3 rounded-lg border border-slate-200 bg-white p-3">
                            <div className="mb-2 text-[11px] font-medium text-slate-500">
                              Poppy Mediated Sign-In Extension (grant_type: mediated-sign-in)
                            </div>
                            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                              <input
                                type="email"
                                value={mediatedEmail}
                                onChange={(e) => setMediatedEmail(e.target.value)}
                                placeholder="Email"
                                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                              />
                              <input
                                type="password"
                                value={mediatedPassword}
                                onChange={(e) => setMediatedPassword(e.target.value)}
                                placeholder="Password"
                                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                              />
                            </div>
                            <button
                              type="button"
                              disabled={loading}
                              onClick={() =>
                                handleMediatedSignIn(
                                  msg.oauth_card!.company_id,
                                  msg.oauth_card!.scopes.filter((s) => s !== 'poppy:browser-sign-in'),
                                )
                              }
                              className="mt-2 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                            >
                              Submit Mediated Sign-In &amp; Continue
                            </button>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Inline Operations v3 Exact-Terms Approval Card */}
                    {msg.operation_card && (
                      <div className="mt-4 rounded-xl border border-slate-300 bg-slate-50 p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <ShieldAlert className="h-4 w-4 text-emerald-700" />
                            <span className="text-sm font-semibold text-slate-900">
                              Exact-Terms Approval Required
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 font-mono text-[10px]">
                            <span className="rounded bg-slate-200 px-1.5 py-0.5 text-slate-700">
                              {msg.operation_card.operation_id}
                            </span>
                            <span className="rounded bg-slate-200 px-1.5 py-0.5 text-slate-600">
                              rev: {msg.operation_card.revision}
                            </span>
                          </div>
                        </div>

                        <p className="mt-2.5 rounded-lg bg-white p-3 text-xs font-medium text-slate-800 ring-1 ring-slate-200">
                          {msg.operation_card.summary}
                        </p>

                        {/* Terms table */}
                        <div className="mt-3 overflow-hidden rounded-lg border border-slate-200 bg-white">
                          <table className="w-full text-left text-xs">
                            <tbody className="divide-y divide-slate-100">
                              {Object.entries(msg.operation_card.terms).map(([k, v]) => (
                                <tr key={k}>
                                  <td className="w-40 bg-slate-50 px-3 py-1.5 font-mono text-[11px] font-medium text-slate-600">
                                    {k}
                                  </td>
                                  <td className="px-3 py-1.5 font-mono text-[11px] text-slate-900">
                                    {typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v)}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>

                        <div className="mt-3 flex items-center justify-between gap-2">
                          {msg.operation_card.status === 'pending' ? (
                            <div className="flex items-center gap-2">
                              <button
                                onClick={() => handleApprove(msg.operation_card!.operation_id)}
                                disabled={busyOp === msg.operation_card.operation_id}
                                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
                              >
                                <ShieldCheck className="h-3.5 w-3.5" />
                                Approve Exact Terms
                              </button>
                              <button
                                onClick={() => handleDecline(msg.operation_card!.operation_id)}
                                disabled={busyOp === msg.operation_card.operation_id}
                                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                              >
                                <XCircle className="h-3.5 w-3.5" />
                                Decline
                              </button>
                            </div>
                          ) : msg.operation_card.status === 'approved' ? (
                            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-800">
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              Approved &amp; Executed
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 rounded-full bg-slate-200 px-3 py-1 text-xs font-semibold text-slate-700">
                              <XCircle className="h-3.5 w-3.5" />
                              Declined — No Action Taken
                            </span>
                          )}
                          {msg.operation_card.expires_at && (
                            <span className="font-mono text-[10px] text-slate-400">
                              expires {new Date(msg.operation_card.expires_at).toLocaleTimeString()}
                            </span>
                          )}
                        </div>
                      </div>
                    )}

                    {/* Structured Data Card */}
                    {msg.data_card && (
                      <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50 p-3">
                        <div className="mb-2 text-xs font-semibold text-slate-700">
                          {msg.data_card.title}
                        </div>
                        {msg.data_card.kind === 'products' && msg.data_card.items && (
                          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                            {msg.data_card.items.map((item, idx) => {
                              const price = item.price as { amount?: string; currency?: string } | undefined;
                              return (
                                <div
                                  key={idx}
                                  className="rounded-lg border border-slate-200 bg-white p-3 text-xs"
                                >
                                  <div className="flex items-center justify-between">
                                    <span className="font-semibold text-slate-900">
                                      {String(item.name || '')}
                                    </span>
                                    <span className="font-mono font-semibold text-emerald-700">
                                      ${price?.amount ?? '—'}
                                    </span>
                                  </div>
                                  <p className="mt-1 text-[11px] text-slate-500">
                                    {String(item.description || '')}
                                  </p>
                                  <div className="mt-1.5 font-mono text-[10px] text-slate-400">
                                    SKU: {String(item.sku || '')} · warmth: {String(item.warmth_rating || '')}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                        {msg.data_card.kind === 'orders' && msg.data_card.items && (
                          <div className="space-y-2">
                            {msg.data_card.items.map((ord, idx) => {
                              const items = (ord.items as Array<Record<string, unknown>>) || [];
                              const total = ord.total as { amount?: string } | undefined;
                              return (
                                <div
                                  key={idx}
                                  className="flex items-center justify-between rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs"
                                >
                                  <div>
                                    <div className="font-semibold text-slate-900">
                                      Order {String(ord.order_number)} ({String(ord.order_id)})
                                    </div>
                                    <div className="text-[11px] text-slate-500">
                                      {items[0] ? String(items[0].name) : 'Item'}
                                    </div>
                                  </div>
                                  <div className="text-right">
                                    <div className="font-mono font-semibold text-slate-900">
                                      ${total?.amount ?? '—'}
                                    </div>
                                    <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-medium text-emerald-700">
                                      {String(ord.status)}
                                    </span>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                        {msg.data_card.kind === 'kv' && msg.data_card.data && (
                          <pre className="overflow-x-auto rounded-lg bg-slate-900 p-3 font-mono text-[11px] text-emerald-300">
                            {JSON.stringify(msg.data_card.data, null, 2)}
                          </pre>
                        )}
                      </div>
                    )}

                    {/* Browser Sign-In Link */}
                    {msg.browser_link && (
                      <div className="mt-3">
                        <a
                          href={msg.browser_link.url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-800"
                        >
                          {msg.browser_link.label}
                          <ExternalLink className="h-3.5 w-3.5" />
                        </a>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Quick prompt bar + Input */}
      <div className="border-t border-slate-200 bg-white px-6 py-4">
        {error && (
          <div className="mb-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
            {error}
          </div>
        )}
        {messages.length > 0 && (
          <div className="mb-2.5 flex flex-wrap gap-1.5">
            {DEMO_PROMPTS.slice(0, 4).map((p) => (
              <button
                key={p}
                onClick={() => sendPrompt(p)}
                disabled={loading}
                className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-600 hover:border-emerald-300 hover:bg-emerald-50 hover:text-emerald-800 disabled:opacity-50"
              >
                {p}
              </button>
            ))}
          </div>
        )}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            sendPrompt(input);
          }}
          className="flex items-center gap-2"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask Poppy to browse gear, check orders, return a jacket, or connect a human specialist..."
            className="flex-1 rounded-xl border border-slate-300 bg-slate-50 px-4 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-emerald-500 focus:bg-white focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
          >
            <Send className="h-4 w-4" />
            {loading ? 'Working…' : 'Send'}
          </button>
        </form>
      </div>
    </div>
  );
}
