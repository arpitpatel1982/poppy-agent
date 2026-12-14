import { useState } from 'react';
import {
  CheckCircle2,
  Code2,
  Compass,
  Globe,
  MessageSquare,
  RefreshCw,
  Search,
  Shield,
  Terminal,
} from 'lucide-react';
import { api } from '../api';
import type { DiscoveredCompany } from '../types';

interface CompaniesViewProps {
  companies: DiscoveredCompany[];
  onDiscovered: () => void;
}

export function CompaniesView({ companies, onDiscovered }: CompaniesViewProps) {
  const [urlInput, setUrlInput] = useState('/mock-company');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState<Record<string, boolean>>({});

  async function handleDiscover(e: React.FormEvent) {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setLoading(true);
    setError(null);
    try {
      await api.discoverCompany(urlInput.trim());
      onDiscovered();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Discovery failed');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex h-full flex-col overflow-y-auto">
      <div className="border-b border-slate-200 bg-white px-6 py-4">
        <h1 className="text-lg font-semibold text-slate-900">Companies &amp; Discovery</h1>
        <p className="text-xs text-slate-500">
          Inspect <code className="rounded bg-slate-100 px-1">/.well-known/poppy.json</code>, RFC 9728 protected resource metadata, RFC 8414 OAuth metadata, and negotiated extensions
        </p>
      </div>

      <div className="mx-auto w-full max-w-5xl space-y-6 p-6">
        {/* Discovery form */}
        <form
          onSubmit={handleDiscover}
          className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs"
        >
          <label className="block text-xs font-semibold text-slate-700">
            Discover a Poppy v1.0 Company
          </label>
          <div className="mt-2 flex flex-col gap-2 sm:flex-row">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-400" />
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com or /mock-company"
                className="w-full rounded-xl border border-slate-300 bg-slate-50 py-2 pr-3 pl-9 font-mono text-xs text-slate-900 focus:border-emerald-500 focus:bg-white focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Discover Company
            </button>
          </div>
          {error && (
            <div className="mt-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
              {error}
            </div>
          )}
        </form>

        {/* Company cards */}
        {companies.map((c) => {
          const scopes = c.poppy_doc.auth?.scopes || {};
          const scopeHints = c.poppy_doc.auth?.scope_hints || {};
          const grantTypes = (c.auth_server_metadata.grant_types_supported as string[]) || [];
          return (
            <div
              key={c.company_id}
              className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs"
            >
              {/* Card header */}
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50/70 px-5 py-4">
                <div className="flex items-center gap-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-900 text-emerald-300">
                    <Compass className="h-5 w-5" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-base font-semibold text-slate-900">{c.name}</h2>
                      <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-800">
                        Poppy v{c.protocol_version}
                      </span>
                    </div>
                    <div className="font-mono text-xs text-slate-500">{c.base_url}</div>
                  </div>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(c.negotiated_extensions).map(([name, ver]) => (
                    <span
                      key={name}
                      className="inline-flex items-center gap-1 rounded-full bg-slate-900 px-2.5 py-1 font-mono text-[10px] font-semibold text-emerald-300"
                    >
                      <CheckCircle2 className="h-3 w-3" />
                      {name} v{ver}
                    </span>
                  ))}
                </div>
              </div>

              <div className="space-y-5 p-5">
                {/* 4 Interfaces Matrix */}
                <div>
                  <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-500">
                    Supported Interfaces
                  </h3>
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div className="rounded-xl border border-slate-200 p-3.5">
                      <div className="flex items-center justify-between">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                          <Code2 className="h-4 w-4 text-emerald-700" />
                          OpenAPI REST
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            c.interfaces.openapi
                              ? 'bg-emerald-100 text-emerald-800'
                              : 'bg-slate-100 text-slate-500'
                          }`}
                        >
                          {c.interfaces.openapi ? 'Available' : 'Not listed'}
                        </span>
                      </div>
                      {c.interfaces.openapi && (
                        <>
                          <div className="mt-1.5 truncate font-mono text-[11px] text-slate-500">
                            {c.interfaces.openapi.url}
                          </div>
                          <p className="mt-1 text-xs text-slate-600">
                            {c.interfaces.openapi.description}
                          </p>
                        </>
                      )}
                    </div>

                    <div className="rounded-xl border border-slate-200 p-3.5">
                      <div className="flex items-center justify-between">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                          <Terminal className="h-4 w-4 text-emerald-700" />
                          MCP Streamable HTTP
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            c.interfaces.mcp
                              ? 'bg-emerald-100 text-emerald-800'
                              : 'bg-slate-100 text-slate-500'
                          }`}
                        >
                          {c.interfaces.mcp ? 'Available' : 'Not listed'}
                        </span>
                      </div>
                      {c.interfaces.mcp && (
                        <>
                          <div className="mt-1.5 truncate font-mono text-[11px] text-slate-500">
                            {c.interfaces.mcp.url}
                          </div>
                          <p className="mt-1 text-xs text-slate-600">
                            {c.interfaces.mcp.description}
                          </p>
                        </>
                      )}
                    </div>

                    <div className="rounded-xl border border-slate-200 p-3.5">
                      <div className="flex items-center justify-between">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                          <MessageSquare className="h-4 w-4 text-emerald-700" />
                          Company Agent Conversations
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            c.interfaces.conversations
                              ? 'bg-emerald-100 text-emerald-800'
                              : 'bg-slate-100 text-slate-500'
                          }`}
                        >
                          {c.interfaces.conversations ? 'Available' : 'Not listed'}
                        </span>
                      </div>
                      {c.interfaces.conversations && (
                        <>
                          <div className="mt-1.5 truncate font-mono text-[11px] text-slate-500">
                            {c.interfaces.conversations.endpoint}
                          </div>
                          <p className="mt-1 text-xs text-slate-600">
                            {c.interfaces.conversations.description}
                          </p>
                        </>
                      )}
                    </div>

                    <div className="rounded-xl border border-slate-200 p-3.5">
                      <div className="flex items-center justify-between">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                          <Globe className="h-4 w-4 text-emerald-700" />
                          Web Browsing Join
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            c.interfaces.web_browsing
                              ? 'bg-emerald-100 text-emerald-800'
                              : 'bg-slate-100 text-slate-500'
                          }`}
                        >
                          {c.interfaces.web_browsing ? 'Scoped Join' : 'Signed-out only'}
                        </span>
                      </div>
                      {c.interfaces.web_browsing && (
                        <div className="mt-1.5 truncate font-mono text-[11px] text-slate-500">
                          {c.interfaces.web_browsing.browser_session_endpoint}
                        </div>
                      )}
                    </div>
                  </div>
                </div>

                {/* OAuth & Scopes */}
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <div className="rounded-xl border border-slate-200 p-4">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900">
                      <Shield className="h-4 w-4 text-emerald-700" />
                      OAuth 2.0 Issuer &amp; Grants
                    </div>
                    <div className="mt-2 font-mono text-[11px] text-slate-600">
                      Issuer: <span className="text-slate-900">{c.issuer}</span>
                    </div>
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      {grantTypes.map((gt) => (
                        <span
                          key={gt}
                          className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[10px] text-slate-700"
                        >
                          {gt.replace('urn:ietf:params:oauth:grant-type:', '').replace('https://personalagentprotocol.org/grant/', '')}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-200 p-4">
                    <div className="text-xs font-semibold text-slate-900">
                      Advertised Scopes &amp; Hints
                    </div>
                    <div className="mt-2 space-y-1.5">
                      {Object.entries(scopes).map(([scope, desc]) => {
                        const hint = scopeHints[scope];
                        return (
                          <div key={scope} className="flex items-start justify-between gap-2 text-xs">
                            <div>
                              <code className="font-semibold text-slate-900">{scope}</code>
                              <div className="text-[11px] text-slate-500">{desc}</div>
                            </div>
                            {hint && (
                              <span
                                className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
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
                  </div>
                </div>

                {/* Collapsible raw metadata */}
                <div>
                  <button
                    onClick={() =>
                      setShowRaw((prev) => ({ ...prev, [c.company_id]: !prev[c.company_id] }))
                    }
                    className="text-xs font-medium text-emerald-700 hover:underline"
                  >
                    {showRaw[c.company_id]
                      ? 'Hide raw poppy.json & OAuth metadata'
                      : 'Inspect raw poppy.json & OAuth metadata'}
                  </button>
                  {showRaw[c.company_id] && (
                    <pre className="mt-2 max-h-80 overflow-auto rounded-xl bg-slate-950 p-4 font-mono text-[11px] text-emerald-300">
                      {JSON.stringify(
                        {
                          poppy_json: c.poppy_doc,
                          oauth_protected_resource: c.protected_resource_metadata,
                          oauth_authorization_server: c.auth_server_metadata,
                        },
                        null,
                        2,
                      )}
                    </pre>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
