export interface ScopeHint {
  changes: 'none' | 'reversible' | 'irreversible' | string;
  personal_data: boolean;
}

export interface DiscoveredCompany {
  company_id: string;
  name: string;
  base_url: string;
  domain: string;
  issuer: string;
  protocol_version: string;
  poppy_doc: {
    protocol_version?: string;
    organization?: { name?: string; domain?: string; logo_uri?: string };
    auth?: {
      issuer?: string;
      disabled?: boolean;
      scopes?: Record<string, string>;
      scope_hints?: Record<string, ScopeHint>;
    };
    agent?: {
      protocols?: Array<{ type: string; endpoint: string; description: string }>;
    };
    web?: {
      browser_session_endpoint?: string;
      disabled?: boolean;
      unscoped?: boolean;
    };
    apis?: Array<{ type: string; url: string; description: string }>;
    extensions?: Record<string, Array<Record<string, unknown>>>;
  };
  protected_resource_metadata: Record<string, unknown>;
  auth_server_metadata: Record<string, unknown>;
  negotiated_extensions: Record<string, string>;
  interfaces: {
    openapi?: { type: string; url: string; description: string } | null;
    mcp?: { type: string; url: string; description: string } | null;
    conversations?: { type: string; endpoint: string; description: string } | null;
    web_browsing?: { browser_session_endpoint?: string; unscoped?: boolean } | null;
  };
  discovered_at: string;
}

export interface AgentSession {
  session_id: string;
  company_id: string;
  company_name: string;
  company_identifier: string;
  pairwise_user_id: string;
  signed_in: boolean;
  granted_scopes: string[];
  expires_in: number | null;
  has_refresh_token: boolean;
  created_at: string;
  session_header_redacted: string;
  session_header_status: string;
  session_claim_metadata: Record<string, unknown>;
}

export interface OAuthCardData {
  authorization_url: string;
  state: string;
  company_id: string;
  company_name: string;
  scopes: string[];
  scope_descriptions: Record<string, string>;
  scope_hints: Record<string, ScopeHint>;
}

export interface OperationCardData {
  operation_id: string;
  revision: string;
  company_id: string;
  company_name: string;
  interface: string;
  summary: string;
  terms: Record<string, unknown>;
  expires_at?: string;
  status: 'pending' | 'approved' | 'declined';
  result?: Record<string, unknown> | null;
}

export interface ChatMessage {
  id: string;
  timestamp: string;
  role: 'user' | 'assistant' | 'company' | 'system';
  author_type: 'human' | 'agent';
  author_name: string;
  text: string;
  company_id?: string | null;
  company_name?: string | null;
  disclosures: string[];
  oauth_card?: OAuthCardData | null;
  operation_card?: OperationCardData | null;
  data_card?: {
    title: string;
    kind: 'products' | 'orders' | 'kv';
    items?: Array<Record<string, unknown>>;
    data?: Record<string, unknown>;
  } | null;
  browser_link?: {
    label: string;
    url: string;
    code?: string;
  } | null;
}

export interface ProtocolTrace {
  id: string;
  timestamp: string;
  interface: string;
  summary: string;
  method: string;
  url: string;
  request_headers: Record<string, string>;
  request_body: unknown;
  status_code: number | null;
  response_headers: Record<string, string>;
  response_body: unknown;
  duration_ms: number;
  poppy_session_present: boolean;
  authorization_present: boolean;
  poppy_extensions: string | null;
}

export interface HealthStatus {
  status: string;
  protocol_version: string;
  orchestrator_mode: string;
  llm_model?: string | null;
  poppy_sdk_installed: boolean;
  poppy_mock_company_installed: boolean;
  companies_discovered: number;
  active_sessions: number;
}
