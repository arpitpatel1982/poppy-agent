import type {
  AgentSession,
  ChatMessage,
  DiscoveredCompany,
  HealthStatus,
  ProtocolTrace,
} from './types';

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => jsonFetch<HealthStatus>('/api/health'),

  listCompanies: () => jsonFetch<{ companies: DiscoveredCompany[] }>('/api/companies'),

  discoverCompany: (base_url: string) =>
    jsonFetch<{ company: DiscoveredCompany }>('/api/companies/discover', {
      method: 'POST',
      body: JSON.stringify({ base_url }),
    }),

  startOAuth: (company_id: string, scopes: string[]) =>
    jsonFetch<{ authorization_url: string; state: string }>('/api/oauth/start', {
      method: 'POST',
      body: JSON.stringify({ company_id, scopes }),
    }),

  mediatedSignIn: (company_id: string, email: string, password: string, scopes: string[]) =>
    jsonFetch<{ session: AgentSession }>('/api/oauth/mediated', {
      method: 'POST',
      body: JSON.stringify({ company_id, email, password, scopes }),
    }),

  listSessions: () => jsonFetch<{ sessions: AgentSession[] }>('/api/sessions'),

  refreshSession: (sessionId: string) =>
    jsonFetch<{ session: AgentSession }>(`/api/sessions/${sessionId}/refresh`, {
      method: 'POST',
    }),

  revokeSession: (sessionId: string) =>
    jsonFetch<{ session: AgentSession }>(`/api/sessions/${sessionId}/revoke`, {
      method: 'POST',
    }),

  getChatHistory: () => jsonFetch<{ messages: ChatMessage[] }>('/api/chat/history'),

  sendChat: (message: string) =>
    jsonFetch<{ replies: ChatMessage[]; messages: ChatMessage[] }>('/api/chat/send', {
      method: 'POST',
      body: JSON.stringify({ message }),
    }),

  resetChat: () => jsonFetch<{ status: string }>('/api/chat/reset', { method: 'POST' }),

  approveOperation: (operationId: string, input_type = 'tap') =>
    jsonFetch<{ operation: Record<string, unknown>; message: ChatMessage }>(
      `/api/operations/${operationId}/approve`,
      {
        method: 'POST',
        body: JSON.stringify({ input_type }),
      },
    ),

  declineOperation: (operationId: string) =>
    jsonFetch<{ operation: Record<string, unknown>; message: ChatMessage }>(
      `/api/operations/${operationId}/decline`,
      { method: 'POST' },
    ),

  labOpenAPI: (payload: {
    company_id: string;
    method: string;
    path: string;
    body?: unknown;
    approval_header?: string;
  }) =>
    jsonFetch<{ status_code: number; url: string; headers: Record<string, string>; body: unknown }>(
      '/api/lab/openapi',
      { method: 'POST', body: JSON.stringify(payload) },
    ),

  labMCP: (payload: { company_id: string; method: string; params: Record<string, unknown> }) =>
    jsonFetch<{ status_code: number; url: string; body: unknown }>('/api/lab/mcp', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  labConversation: (payload: {
    company_id: string;
    action: string;
    conversation_id?: string;
    text?: string;
    extensions?: Record<string, unknown>;
  }) =>
    jsonFetch<{ status_code: number; url: string; body: unknown }>('/api/lab/conversation', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  labBrowserSignIn: (payload: { company_id: string; target: string }) =>
    jsonFetch<{ status_code: number; url: string; body: Record<string, unknown> }>(
      '/api/lab/browser-signin',
      { method: 'POST', body: JSON.stringify(payload) },
    ),

  listTraces: (interfaceFilter = 'all') =>
    jsonFetch<{ traces: ProtocolTrace[]; total: number }>(
      `/api/traces?interface=${encodeURIComponent(interfaceFilter)}`,
    ),

  clearTraces: () => jsonFetch<{ status: string }>('/api/traces', { method: 'DELETE' }),
};
