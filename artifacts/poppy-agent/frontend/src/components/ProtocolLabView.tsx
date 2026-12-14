import { useState } from 'react';
import { Code2, ExternalLink, Globe, MessageSquare, Play, Terminal } from 'lucide-react';
import { api } from '../api';
import type { DiscoveredCompany } from '../types';

interface ProtocolLabViewProps {
  companies: DiscoveredCompany[];
  onRefreshTraces: () => void;
}

type LabTab = 'openapi' | 'mcp' | 'conversations' | 'browser';

export function ProtocolLabView({ companies, onRefreshTraces }: ProtocolLabViewProps) {
  const [tab, setTab] = useState<LabTab>('openapi');
  const [companyId, setCompanyId] = useState('manzanita-supply');
  const [loading, setLoading] = useState(false);
  const [output, setOutput] = useState<unknown>(null);
  const [error, setError] = useState<string | null>(null);

  // OpenAPI state
  const [oaMethod, setOaMethod] = useState('GET');
  const [oaPath, setOaPath] = useState('/api/products');
  const [oaBody, setOaBody] = useState('{\n  "item_id": "itm_4Qa",\n  "replacement_sku": "stormline-insulated-m"\n}');
  const [oaApproval, setOaApproval] = useState('');

  // MCP state
  const [mcpMethod, setMcpMethod] = useState('tools/call');
  const [mcpParams, setMcpParams] = useState(
    '{\n  "name": "search_catalog",\n  "arguments": {\n    "query": "winter"\n  }\n}',
  );

  // Conversations state
  const [convAction, setConvAction] = useState('start');
  const [convId, setConvId] = useState('');
  const [convText, setConvText] = useState('Can I exchange my Stormline rain jacket for something warmer?');

  // Browser sign-in state
  const [browserTarget, setBrowserTarget] = useState<'orders' | 'shop'>('orders');
  const [browserOpenUrl, setBrowserOpenUrl] = useState<string | null>(null);

  async function runOpenAPI() {
    setLoading(true);
    setError(null);
    try {
      const parsedBody = oaMethod !== 'GET' && oaBody.trim() ? JSON.parse(oaBody) : undefined;
      const res = await api.labOpenAPI({
        company_id: companyId,
        method: oaMethod,
        path: oaPath,
        body: parsedBody,
        approval_header: oaApproval.trim() || undefined,
      });
      setOutput(res);
      onRefreshTraces();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'OpenAPI call failed');
    } finally {
      setLoading(false);
    }
  }

  async function runMCP() {
    setLoading(true);
    setError(null);
    try {
      const parsed = mcpParams.trim() ? JSON.parse(mcpParams) : {};
      const res = await api.labMCP({
        company_id: companyId,
        method: mcpMethod,
        params: parsed,
      });
      setOutput(res);
      onRefreshTraces();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'MCP call failed');
    } finally {
      setLoading(false);
    }
  }

  async function runConversation() {
    setLoading(true);
    setError(null);
    try {
      const res = await api.labConversation({
        company_id: companyId,
        action: convAction,
        conversation_id: convId.trim() || undefined,
        text: convText.trim() || undefined,
      });
      const body = res.body as Record<string, unknown>;
      if (body && typeof body.conversation_id === 'string') {
        setConvId(body.conversation_id);
      }
      setOutput(res);
      onRefreshTraces();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Conversation call failed');
    } finally {
      setLoading(false);
    }
  }

  async function runBrowserSignIn() {
    setLoading(true);
    setError(null);
    setBrowserOpenUrl(null);
    try {
      const res = await api.labBrowserSignIn({
        company_id: companyId,
        target: browserTarget,
      });
      setOutput(res);
      if (typeof res.body?.open_url === 'string') {
        setBrowserOpenUrl(res.body.open_url);
      }
      onRefreshTraces();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Browser sign-in failed');
    } finally {
      setLoading(false);
    }
  }

  const tabs: Array<{ id: LabTab; label: string; icon: typeof Code2 }> = [
    { id: 'openapi', label: 'OpenAPI', icon: Code2 },
    { id: 'mcp', label: 'MCP Tools', icon: Terminal },
    { id: 'conversations', label: 'Conversations', icon: MessageSquare },
    { id: 'browser', label: 'Web Browsing', icon: Globe },
  ];

  return (
    <div className="flex h-full flex-col overflow-y-auto">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white px-6 py-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900">Protocol Lab</h1>
          <p className="text-xs text-slate-500">
            Directly exercise all 4 Poppy v1.0 interfaces with live signed Session headers &amp; trace capture
          </p>
        </div>
        <select
          value={companyId}
          onChange={(e) => setCompanyId(e.target.value)}
          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800"
        >
          {companies.map((c) => (
            <option key={c.company_id} value={c.company_id}>
              {c.name}
            </option>
          ))}
        </select>
      </div>

      <div className="mx-auto w-full max-w-5xl space-y-5 p-6">
        {/* Tabs */}
        <div className="flex flex-wrap gap-2">
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                onClick={() => {
                  setTab(t.id);
                  setError(null);
                }}
                className={`inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold transition ${
                  active
                    ? 'bg-emerald-800 text-white shadow-xs'
                    : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {t.label}
              </button>
            );
          })}
        </div>

        {/* OpenAPI Tab */}
        {tab === 'openapi' && (
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
            <div className="flex flex-wrap gap-1.5">
              <button
                onClick={() => {
                  setOaMethod('GET');
                  setOaPath('/api/products');
                }}
                className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-emerald-100"
              >
                GET /api/products
              </button>
              <button
                onClick={() => {
                  setOaMethod('GET');
                  setOaPath('/api/orders');
                }}
                className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-emerald-100"
              >
                GET /api/orders
              </button>
              <button
                onClick={() => {
                  setOaMethod('POST');
                  setOaPath('/api/orders/ord_7Hk2/return');
                }}
                className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-emerald-100"
              >
                POST /api/orders/ord_7Hk2/return (Operations v3)
              </button>
            </div>

            <div className="flex gap-2">
              <select
                value={oaMethod}
                onChange={(e) => setOaMethod(e.target.value)}
                className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs font-semibold"
              >
                <option>GET</option>
                <option>POST</option>
              </select>
              <input
                value={oaPath}
                onChange={(e) => setOaPath(e.target.value)}
                className="flex-1 rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs"
              />
            </div>

            {oaMethod !== 'GET' && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">JSON Body</label>
                <textarea
                  rows={4}
                  value={oaBody}
                  onChange={(e) => setOaBody(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 p-2.5 font-mono text-xs"
                />
              </div>
            )}

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">
                Optional Poppy-Approval Header (RFC 9651)
              </label>
              <input
                value={oaApproval}
                onChange={(e) => setOaApproval(e.target.value)}
                placeholder='operation_id="exc_...", revision="...", approver="user"'
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs"
              />
            </div>

            <button
              onClick={runOpenAPI}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              Send OpenAPI Request
            </button>
          </div>
        )}

        {/* MCP Tab */}
        {tab === 'mcp' && (
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
            <div className="flex flex-wrap gap-1.5">
              <button
                onClick={() => {
                  setMcpMethod('initialize');
                  setMcpParams('{}');
                }}
                className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-emerald-100"
              >
                initialize
              </button>
              <button
                onClick={() => {
                  setMcpMethod('tools/list');
                  setMcpParams('{}');
                }}
                className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-emerald-100"
              >
                tools/list
              </button>
              <button
                onClick={() => {
                  setMcpMethod('tools/call');
                  setMcpParams(
                    '{\n  "name": "search_catalog",\n  "arguments": { "query": "winter" }\n}',
                  );
                }}
                className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-emerald-100"
              >
                tools/call: search_catalog
              </button>
              <button
                onClick={() => {
                  setMcpMethod('tools/call');
                  setMcpParams(
                    '{\n  "name": "initiate_exchange",\n  "arguments": { "order_id": "ord_7Hk2", "replacement_sku": "stormline-insulated-m" }\n}',
                  );
                }}
                className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-[11px] text-slate-700 hover:bg-emerald-100"
              >
                tools/call: initiate_exchange
              </button>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">JSON-RPC Method</label>
              <input
                value={mcpMethod}
                onChange={(e) => setMcpMethod(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">Params (JSON)</label>
              <textarea
                rows={5}
                value={mcpParams}
                onChange={(e) => setMcpParams(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 p-2.5 font-mono text-xs"
              />
            </div>

            <button
              onClick={runMCP}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              Send MCP JSON-RPC Call
            </button>
          </div>
        )}

        {/* Conversations Tab */}
        {tab === 'conversations' && (
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Action</label>
                <select
                  value={convAction}
                  onChange={(e) => setConvAction(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs"
                >
                  <option value="start">POST /poppy/conversations (start)</option>
                  <option value="send">POST /messages (send)</option>
                  <option value="handoff">POST /handoff (request human)</option>
                  <option value="events">GET /events (read events)</option>
                  <option value="close">POST /close (close)</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">
                  Conversation ID (auto-filled after start)
                </label>
                <input
                  value={convId}
                  onChange={(e) => setConvId(e.target.value)}
                  placeholder="cnv_..."
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs"
                />
              </div>
            </div>

            {(convAction === 'start' || convAction === 'send') && (
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Message Text</label>
                <textarea
                  rows={3}
                  value={convText}
                  onChange={(e) => setConvText(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 p-2.5 text-xs"
                />
              </div>
            )}

            <button
              onClick={runConversation}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              Execute Conversation Action
            </button>
          </div>
        )}

        {/* Web Browsing Tab */}
        {tab === 'browser' && (
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs space-y-4">
            <p className="text-xs leading-relaxed text-slate-600">
              Authorizes a short-lived one-time browser join code using your signed <code className="rounded bg-slate-100 px-1">Poppy-Session</code> JWT
              (and <code className="rounded bg-slate-100 px-1">poppy:browser-sign-in</code> access token if signed in). The access token never enters the browser — the company exchanges the one-time code for a scoped session cookie.
            </p>
            <div className="flex items-center gap-3">
              <select
                value={browserTarget}
                onChange={(e) => setBrowserTarget(e.target.value as 'orders' | 'shop')}
                className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium"
              >
                <option value="orders">Account Orders (/account/orders)</option>
                <option value="shop">Storefront Shop (/shop)</option>
              </select>
              <button
                onClick={runBrowserSignIn}
                disabled={loading}
                className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                Mint One-Time Browser Code
              </button>
            </div>

            {browserOpenUrl && (
              <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-3.5">
                <a
                  href={browserOpenUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-900 hover:underline"
                >
                  Open Signed-In Manzanita Supply Page in New Tab
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
            )}
          </div>
        )}

        {error && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800">
            {error}
          </div>
        )}

        {output !== null && (
          <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-950">
            <div className="border-b border-slate-800 px-4 py-2.5 font-mono text-xs font-semibold text-emerald-400">
              Response Payload
            </div>
            <pre className="max-h-96 overflow-auto p-4 font-mono text-xs text-slate-200">
              {JSON.stringify(output, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
