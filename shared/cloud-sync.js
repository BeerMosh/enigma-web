// Sincronización de la bóveda cifrada con un almacén remoto (OneDrive vía Graph, o cualquier otro).
// El almacén solo ve el archivo sellado: nunca recibe la llave maestra ni datos sin cifrar.
//
// Contrato del almacén (store):
//   read()  -> { exists: boolean, content?: string, revision?: string }
//   write(content, expectedRevision) -> { revision }  (lanza RemoteConflictError si la copia cambió)
import { openSealed, openSealedWithKey, sealedParameters, seal } from './vault-crypto.js';
import { mergeVaultData } from './vault-merge.js';

export class RemoteConflictError extends Error {
  constructor(message = 'La copia remota cambió mientras se sincronizaba.') { super(message); this.name = 'RemoteConflictError'; }
}
export class SyncCancelledError extends Error {
  constructor() { super('Sincronización cancelada. No se ha cambiado nada.'); this.name = 'SyncCancelledError'; }
}

const sameBytes = (a, b) => a.length === b.length && a.every((value, index) => value === b[index]);

// Abre la copia remota. Si comparte sal e iteraciones con la bóveda local usa la clave ya derivada
// (no hace falta volver a escribir la llave); si no, pide la llave maestra de esa copia.
export async function openRemote(content, local, askPassword) {
  const remote = sealedParameters(content);
  if (local?.key && remote.iterations === local.iterations && sameBytes(remote.salt, local.salt)) {
    try { return await openSealedWithKey(content, local.key); }
    catch (error) { if (error?.name !== 'OperationError') throw error; }
  }
  const password = await askPassword();
  if (password === null || password === undefined) throw new SyncCancelledError();
  try { return await openSealed(content, password); }
  catch (error) {
    if (error?.name === 'OperationError') throw new Error('No se pudo descifrar la copia remota: la llave maestra no coincide o el archivo aún se está subiendo. La bóveda local no se ha modificado.');
    throw error;
  }
}

// Combina local y remoto y, si push es true, sube el resultado con control de concurrencia.
// Devuelve { data, revision, created, pushed, attempts }. No toca la bóveda local: quien llama la guarda.
export async function syncVault({ store, local, askPassword, push = true, maxAttempts = 3 }) {
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const remote = await store.read();
    let data = local.data;
    if (remote.exists) {
      const opened = await openRemote(remote.content, local, askPassword);
      data = mergeVaultData(local.data, opened.data);
    }
    if (!push) return { data, revision: remote.revision, created: false, pushed: false, attempts: attempt };
    const content = await seal(data, local.key, local.salt, local.iterations);
    try {
      const written = await store.write(content, remote.exists ? remote.revision : null);
      return { data, revision: written?.revision, created: !remote.exists, pushed: true, attempts: attempt };
    } catch (error) {
      if (!(error instanceof RemoteConflictError) || attempt === maxAttempts) throw error;
    }
  }
  throw new RemoteConflictError();
}

// Primera vez en un dispositivo: descarga la copia remota y comprueba que la llave la abre.
// Devuelve el texto sellado tal cual (se guarda como bóveda local) y los datos abiertos.
export async function downloadVault(store, password) {
  const remote = await store.read();
  if (!remote.exists) throw new Error('No hay ninguna bóveda de Enigma en esa ruta de OneDrive. Sincroniza primero desde el PC o revisa la ruta.');
  try { return { content: remote.content, revision: remote.revision, ...(await openSealed(remote.content, password)) }; }
  catch (error) {
    if (error?.name === 'OperationError') throw new Error('La llave maestra no abre la bóveda de OneDrive.');
    throw error;
  }
}
