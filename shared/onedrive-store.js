// Almacén remoto en OneDrive mediante Microsoft Graph. Lee y escribe un único archivo sellado
// (por defecto el mismo Enigma-vault.enigma.json que usa la sincronización por carpeta del PC).
import { RemoteConflictError } from './cloud-sync.js';

export const GRAPH_BASE = 'https://graph.microsoft.com/v1.0';
export const DEFAULT_REMOTE_PATH = 'Enigma/Enigma-vault.enigma.json';

export function normalizeRemotePath(path) {
  const clean = String(path || '').replace(/\\/g, '/').split('/').map(part => part.trim()).filter(Boolean);
  if (!clean.length || clean.some(part => part === '.' || part === '..')) throw new Error('La ruta de OneDrive no es válida.');
  if (!/\.json$/i.test(clean.at(-1))) throw new Error('La ruta debe terminar en el archivo .json de la bóveda (por ejemplo Enigma/Enigma-vault.enigma.json).');
  return clean.join('/');
}

const encodePath = path => normalizeRemotePath(path).split('/').map(encodeURIComponent).join('/');

async function graphError(response, action) {
  let detail = '';
  try { detail = (await response.json())?.error?.message || ''; } catch { /* sin cuerpo */ }
  if (response.status === 401) return new Error('La sesión de OneDrive caducó. Vuelve a conectar OneDrive.');
  if (response.status === 403) return new Error('OneDrive no permite el acceso a ese archivo. Revisa los permisos concedidos a Enigma.');
  return new Error(`No se pudo ${action} en OneDrive (${response.status}${detail ? `: ${detail}` : ''}).`);
}

export function createOneDriveStore({ getAccessToken, path = DEFAULT_REMOTE_PATH, fetchImpl = globalThis.fetch.bind(globalThis) }) {
  const itemUrl = () => `${GRAPH_BASE}/me/drive/root:/${encodePath(path)}`;
  const authHeaders = async () => {
    const token = await getAccessToken();
    if (!token) throw new Error('Conecta OneDrive antes de sincronizar.');
    return { Authorization: `Bearer ${token}` };
  };
  return {
    path: normalizeRemotePath(path),
    async read() {
      const response = await fetchImpl(itemUrl(), { headers: await authHeaders(), cache: 'no-store' });
      if (response.status === 404) return { exists: false };
      if (!response.ok) throw await graphError(response, 'leer la bóveda');
      const item = await response.json();
      const downloadUrl = item['@microsoft.graph.downloadUrl'];
      if (!downloadUrl) throw new Error('OneDrive no devolvió el enlace de descarga del archivo.');
      const file = await fetchImpl(downloadUrl, { cache: 'no-store' });
      if (!file.ok) throw await graphError(file, 'descargar la bóveda');
      return { exists: true, content: await file.text(), revision: item.eTag };
    },
    async write(content, expectedRevision) {
      const headers = { ...(await authHeaders()), 'Content-Type': 'application/json' };
      let url = `${itemUrl()}:/content`;
      if (expectedRevision) headers['If-Match'] = expectedRevision;
      else url += '?@microsoft.graph.conflictBehavior=fail';
      const response = await fetchImpl(url, { method: 'PUT', headers, body: content });
      if (response.status === 412 || response.status === 409) throw new RemoteConflictError();
      if (!response.ok) throw await graphError(response, 'guardar la bóveda');
      const item = await response.json();
      return { revision: item.eTag };
    }
  };
}
