export interface AuthorizeProfile {
  id: string;
  name?: string | null;
  key?: string | null;
  keyScope?: string | null;
}

export interface AuthorizeResult {
  hub?: {
    id: string;
    name: string;
    relays: string[];
  } | null;
  scopes: string[];
  profile: AuthorizeProfile | null;
  mode: string;
  link: string | null;
}

export interface BuildAuthorizeUrlOptions {
  operaUrl?: string;
  name: string;
  kind?: string;
  appId?: string | null;
  scopes: string[];
  deviceId: string;
  origin: string;
  state: string;
  icon?: string | null;
}

export interface AuthorizeOptions {
  operaUrl?: string;
  name: string;
  kind?: string;
  appId?: string | null;
  scopes: string[];
  deviceId: string;
  timeoutMs?: number;
  icon?: string | null;
}

export function buildAuthorizeUrl(options: BuildAuthorizeUrlOptions): string;

export function authorizeWithPopup(options: AuthorizeOptions): Promise<AuthorizeResult>;

export function deriveAppKey(masterKeyB64: string, appId: string): Promise<string>;
