// Inicio de sesión con Microsoft (OAuth 2.0 + PKCE, sin secretos en el cliente).
// Los tokens viven solo en sessionStorage: se pierden al cerrar la app y nunca se guardan con la bóveda.
import { ENIGMA_WEB_CONFIG as CONFIG } from './config.js';

const TOKEN_KEY = 'enigma.web.msToken';
const PKCE_KEY = 'enigma.web.msPkce';

const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const randomString = (size = 32) => b64url(crypto.getRandomValues(new Uint8Array(size)));
const redirectUri = () => `${location.origin}${location.pathname}`;

export function isConfigured() { return Boolean(CONFIG.microsoftClientId); }

export async function beginLogin(returnAction = '') {
  if (!isConfigured()) throw new Error('Falta configurar el identificador de Microsoft en config.js (ver Manual de administrador).');
  const verifier = randomString(48);
  const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  const state = randomString(16);
  sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier, state, returnAction }));
  const params = new URLSearchParams({
    client_id: CONFIG.microsoftClientId, response_type: 'code', redirect_uri: redirectUri(),
    response_mode: 'query', scope: CONFIG.microsoftScopes, state,
    code_challenge: challenge, code_challenge_method: 'S256', prompt: 'select_account'
  });
  location.assign(`${CONFIG.microsoftAuthority}/oauth2/v2.0/authorize?${params}`);
}

async function tokenRequest(body) {
  const response = await fetch(`${CONFIG.microsoftAuthority}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: CONFIG.microsoftClientId, scope: CONFIG.microsoftScopes, ...body })
  });
  const json = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`Microsoft rechazó el inicio de sesión: ${json.error_description || json.error || response.status}`);
  const token = { access: json.access_token, refresh: json.refresh_token || '', expiresAt: Date.now() + (Number(json.expires_in) || 3600) * 1000 - 60000 };
  sessionStorage.setItem(TOKEN_KEY, JSON.stringify(token));
  return token;
}

// Procesa la vuelta desde Microsoft. Devuelve la acción pendiente ('sync', 'download'…) o null.
export async function handleRedirect() {
  const url = new URL(location.href);
  const code = url.searchParams.get('code'), error = url.searchParams.get('error');
  if (!code && !error) return null;
  const saved = JSON.parse(sessionStorage.getItem(PKCE_KEY) || 'null');
  sessionStorage.removeItem(PKCE_KEY);
  history.replaceState(null, '', redirectUri());
  if (error) throw new Error(`No se pudo conectar OneDrive: ${url.searchParams.get('error_description') || error}`);
  if (!saved || saved.state !== url.searchParams.get('state')) throw new Error('La respuesta de Microsoft no coincide con la solicitud. Vuelve a conectar OneDrive.');
  await tokenRequest({ grant_type: 'authorization_code', code, redirect_uri: redirectUri(), code_verifier: saved.verifier });
  return saved.returnAction || 'connected';
}

export function isSignedIn() { return Boolean(sessionStorage.getItem(TOKEN_KEY)); }

export async function getAccessToken() {
  const token = JSON.parse(sessionStorage.getItem(TOKEN_KEY) || 'null');
  if (!token) return null;
  if (token.expiresAt > Date.now()) return token.access;
  if (!token.refresh) { signOut(); return null; }
  try { return (await tokenRequest({ grant_type: 'refresh_token', refresh_token: token.refresh })).access; }
  catch { signOut(); return null; }
}

export function signOut() { sessionStorage.removeItem(TOKEN_KEY); sessionStorage.removeItem(PKCE_KEY); }
