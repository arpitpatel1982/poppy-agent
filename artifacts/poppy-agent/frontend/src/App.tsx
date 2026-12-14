import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Compass,
  FlaskConical,
  KeyRound,
  MessageSquare,
  ShieldCheck,
} from 'lucide-react';
import { api } from './api';
import { ChatView } from './components/ChatView';
import { CompaniesView } from './components/CompaniesView';
import { ProtocolLabView } from './components/ProtocolLabView';
import { SessionsView } from './components/SessionsView';
import { TraceDrawer } from './components/TraceDrawer';
import type {
  AgentSession,
  ChatMessage,
  DiscoveredCompany,
  HealthStatus,
  ProtocolTrace,
} from './types';

type NavView = 'chat' | 'companies' | 'sessions' | 'lab';

export default function App() {
  const [view, setView] = useState<NavView>('chat');
  const [traceOpen, setTraceOpen] = useState(true);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [companies, setCompanies] = useState<DiscoveredCompany[]>([]);
  const [sessions, setSessions] = useState<AgentSession[]>([]);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [traces, setTraces] = useState<ProtocolTrace[]>([]);
  const [oauthBanner, setOauthBanner] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      const [h, c, s, m, t] = await Promise.all([
        api.health(),
        api.listCompanies(),
        api.listSessions(),
        api.getChatHistory(),
        api.listTraces(),
      ]);
      setHealth(h);
      setCompanies(c.companies);
      setSessions(s.sessions);
      setMessages(m.messages);
      setTraces(t.traces);
    } catch {
      // Ignore transient startup errors
    }
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const status = params.get('oauth_status');
    if (status === 'success') {
      setOauthBanner('OAuth 2.0 Direct Sign-In succeeded — scoped session active.');
      window.history.replaceState({}, '', '/');
    } else if (status === 'error') {
      setOauthBanner(`OAuth sign-in ended with error: ${params.get('error') || 'declined'}`);
      window.history.replaceState({}, '', '/');
    }
    refreshAll();
  }, [refreshAll]);

  const signedInCount = sessions.filter((s) => s.signed_in).length;

  const navItems: Array<{ id: NavView; label: string; icon: typeof MessageSquare; badge?: string }> =
    [
      { id: 'chat', label: 'Agent Chat', icon: MessageSquare },
      {
        id: 'companies',
        label: 'Companies & Discovery',
        icon: Compass,
        badge: String(companies.length),
      },
      {
        id: 'sessions',
        label: 'Sessions & Permissions',
        icon: KeyRound,
        badge: signedInCount > 0 ? `${signedInCount} active` : '0',
      },
      { id: 'lab', label: 'Protocol Lab', icon: FlaskConical },
    ];

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-slate-50">
      {/* Left Sidebar */}
      <nav className="flex w-64 shrink-0 flex-col border-r border-slate-200 bg-slate-950 text-slate-200">
        {/* Brand */}
        <div className="flex items-center gap-3 border-b border-slate-800 px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-900 text-emerald-300 ring-1 ring-emerald-500/30">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-white">Poppy Agent</div>
            <div className="font-mono text-[10px] text-emerald-400">
              Protocol v{health?.protocol_version || '1.0'} · AGPL-3.0
            </div>
          </div>
        </div>

        {/* Navigation */}
        <div className="flex-1 space-y-1 p-3">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setView(item.id)}
                className={`flex w-full items-center justify-between rounded-xl px-3 py-2.5 text-left text-xs font-medium transition ${
                  active
                    ? 'bg-emerald-900/70 text-white ring-1 ring-emerald-500/30'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`h-4 w-4 ${active ? 'text-emerald-400' : 'text-slate-500'}`} />
                  {item.label}
                </span>
                {item.badge && (
                  <span
                    className={`rounded-full px-2 py-0.5 font-mono text-[10px] ${
                      active ? 'bg-emerald-950 text-emerald-300' : 'bg-slate-900 text-slate-400'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Trace Inspector toggle + Status footer */}
        <div className="space-y-3 border-t border-slate-800 p-4">
          <button
            onClick={() => setTraceOpen((v) => !v)}
            className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-xs font-semibold transition ${
              traceOpen
                ? 'bg-emerald-700 text-white'
                : 'bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            <span className="flex items-center gap-2">
              <Activity className="h-3.5 w-3.5" />
              Trace Inspector
            </span>
            <span className="rounded bg-black/25 px-1.5 py-0.5 font-mono text-[10px]">
              {traces.length}
            </span>
          </button>

          <div className="rounded-xl bg-slate-900/80 p-3 text-[11px] text-slate-400">
            <div className="flex items-center gap-1.5 font-medium text-slate-200">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              {health?.orchestrator_mode === 'openai'
                ? `OpenAI ${health.llm_model || 'gpt-6.1-sol'}`
                : 'Rule-Based Demo'}
            </div>
            <div className="mt-1 font-mono text-[10px] text-slate-500">
              Manzanita Supply · /.well-known/oauth-client.json
            </div>
          </div>
        </div>
      </nav>

      {/* Main Content Area */}
      <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {health && (!health.poppy_sdk_installed || !health.poppy_mock_company_installed) && (
          <div className="border-b border-amber-200 bg-amber-50 px-6 py-2.5 text-xs font-medium text-amber-900">
            Dependency notice: {!health.poppy_sdk_installed ? 'poppy_sdk is not installed (protocol calls return HTTP 503). ' : ''}
            {!health.poppy_mock_company_installed ? 'poppy_mock_company is not installed (/mock-company unavailable).' : ''}
          </div>
        )}
        {oauthBanner && (
          <div className="flex items-center justify-between border-b border-emerald-200 bg-emerald-50 px-6 py-2.5 text-xs font-medium text-emerald-900">
            <span className="flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-emerald-700" />
              {oauthBanner}
            </span>
            <button
              onClick={() => setOauthBanner(null)}
              className="text-emerald-700 hover:underline"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="min-h-0 flex-1">
          {view === 'chat' && (
            <ChatView
              messages={messages}
              onMessagesChange={setMessages}
              onRefreshAll={refreshAll}
            />
          )}
          {view === 'companies' && (
            <CompaniesView companies={companies} onDiscovered={refreshAll} />
          )}
          {view === 'sessions' && (
            <SessionsView sessions={sessions} onRefreshAll={refreshAll} />
          )}
          {view === 'lab' && (
            <ProtocolLabView companies={companies} onRefreshTraces={refreshAll} />
          )}
        </div>
      </main>

      {/* Collapsible Protocol Trace Inspector Drawer */}
      <TraceDrawer
        open={traceOpen}
        traces={traces}
        onClose={() => setTraceOpen(false)}
        onClear={async () => {
          await api.clearTraces();
          refreshAll();
        }}
      />
    </div>
  );
}
