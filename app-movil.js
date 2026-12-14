// Enigma web (móvil y tableta). Misma bóveda, mismo cifrado y misma licencia que el escritorio.
// La bóveda se guarda cifrada en este dispositivo y se sincroniza cifrada con OneDrive.
import { deriveKey, KDF_ITERATIONS, openSealed, seal } from './shared/vault-crypto.js';
import { LICENSE_STORAGE_KEY, verifyProductLicense } from './shared/license-crypto.js';
import { syncVault, downloadVault, SyncCancelledError, RemoteConflictError } from './shared/cloud-sync.js';
import { mergeVaultData } from './shared/vault-merge.js';
import { createOneDriveStore, DEFAULT_REMOTE_PATH, normalizeRemotePath } from './shared/onedrive-store.js';
import { beginLogin, getAccessToken, handleRedirect, isConfigured, isSignedIn, signOut } from './onedrive-auth.js';
import { ENIGMA_WEB_CONFIG as CONFIG } from './config.js';

const WEB_VERSION = 'web-62019be282';
const DB_KEY = 'enigma.vault.v1';
const PATH_KEY = 'enigma.web.remotePath';
const LAST_SYNC_KEY = 'enigma.web.lastSync';
const $ = id => document.getElementById(id);

let vaultData = null, vaultKey = null, vaultSalt = null, vaultIterations = KDF_ITERATIONS;
let unlockMode = 'open';           // open | create | download
let pendingAction = null;          // acción a retomar tras volver del inicio de sesión de Microsoft
let licenseState = { status: 'checking' };
let activeView = 'entries';
let idleTimer, clipboardTimer, toastTimer, syncTimer;
let syncing = false, busy = false, filePickerOpen = false;

// ---------- utilidades de interfaz ----------
function toast(message, ms = 4000) {
  const el = $('toast'); el.textContent = message; el.classList.remove('hidden');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.add('hidden'), ms);
}
const isReadOnly = () => licenseState.status !== 'valid';
const formatDate = value => { const d = new Date(value); return Number.isFinite(d.getTime()) ? d.toLocaleDateString('es-ES') : value; };
function readOnlyMessage() {
  if (licenseState.status === 'checking') return 'Comprobando la licencia…';
  const tail = 'Puedes ver, copiar y traer cambios de OneDrive. Importa una licencia en Configuración para editar.';
  if (licenseState.status === 'missing') return `Sin licencia de Enigma: modo solo lectura. ${tail}`;
  if (licenseState.status === 'expired') return `La licencia caducó el ${formatDate(licenseState.expiresAt)}: modo solo lectura. ${tail}`;
  return `La licencia no es válida: modo solo lectura. ${tail}`;
}
function applyLicenseMode() {
  const readOnly = isReadOnly();
  document.body.classList.toggle('read-only', readOnly);
  $('licenseBanner').textContent = readOnly ? readOnlyMessage() : '';
  $('licenseBanner').classList.toggle('hidden', !readOnly || !vaultKey);
  for (const id of ['saveEntry', 'deleteEntry']) $(id).disabled = readOnly;
}
const remotePath = () => localStorage.getItem(PATH_KEY) || DEFAULT_REMOTE_PATH;
const store = () => createOneDriveStore({ getAccessToken, path: remotePath() });

// ---------- licencia ----------
async function renderLicense() {
  const raw = localStorage.getItem(LICENSE_STORAGE_KEY);
  const set = (state, text, holder = '—', expiry = '—') => {
    licenseState = state; $('licenseState').textContent = text; $('licenseHolder').textContent = holder; $('licenseExpiry').textContent = expiry; applyLicenseMode();
  };
  if (!raw) return set({ status: 'missing' }, 'Sin licencia (solo lectura)');
  try {
    const r = await verifyProductLicense(JSON.parse(raw));
    const holder = r.licensee || (r.status === 'invalid' ? '—' : 'Sin titular (licencia técnica)');
    const expiry = r.status === 'invalid' ? '—' : (r.expiresAt ? formatDate(r.expiresAt) : 'Permanente');
    const text = r.status === 'valid' ? `Activa (${r.licenseType === 'perpetual' ? 'permanente' : 'anual'})` : r.status === 'expired' ? 'Caducada (solo lectura)' : `No válida: ${r.reason}`;
    set({ status: r.status, expiresAt: r.expiresAt }, text, holder, expiry);
  } catch { set({ status: 'invalid' }, 'No se pudo leer (solo lectura)'); }
}
async function importLicense(file) {
  if (!file) return;
  if (file.size > 32 * 1024) return toast('El archivo de licencia es demasiado grande.');
  try {
    const license = JSON.parse(await file.text());
    const r = await verifyProductLicense(license);
    if (r.status === 'invalid') throw new Error(r.reason);
    localStorage.setItem(LICENSE_STORAGE_KEY, JSON.stringify(license));
    await renderLicense();
    toast(r.status === 'valid' ? 'Licencia instalada y verificada.' : 'Licencia instalada, pero está caducada.');
  } catch (error) { toast(error.message || 'No se pudo verificar la licencia.'); }
}

// ---------- bóveda local ----------
async function persist() {
  const sealed = await seal(vaultData, vaultKey, vaultSalt, vaultIterations);
  localStorage.setItem(DB_KEY, sealed);
}
function showUnlock(mode) {
  unlockMode = mode;
  const hasLocal = localStorage.getItem(DB_KEY) !== null;
  $('unlock').classList.remove('hidden'); $('vault').classList.add('hidden'); $('generator').classList.add('hidden'); $('settings').classList.add('hidden');
  $('bottomNav').classList.add('hidden'); $('lockButton').classList.add('hidden'); $('syncButton').classList.add('hidden'); $('licenseBanner').classList.add('hidden');
  const choice = mode === 'choose';
  $('firstRunChoice').classList.toggle('hidden', !choice);
  $('unlockForm').classList.toggle('hidden', choice);
  $('confirmRow').classList.toggle('hidden', mode !== 'create');
  $('confirmPassword').required = mode === 'create';
  $('unlockBack').classList.toggle('hidden', hasLocal || choice);
  $('unlockError').textContent = '';
  const texts = {
    choose: ['Bienvenido a Enigma', 'Este dispositivo aún no tiene bóveda.'],
    open: ['Abrir bóveda', 'Escribe tu llave maestra.'],
    create: ['Crear bóveda', 'Elige una llave maestra de al menos 15 caracteres. Si la olvidas, nadie puede recuperar los datos.'],
    download: ['Traer bóveda de OneDrive', `Se descargará ${remotePath()} y se abrirá con tu llave maestra de siempre.`]
  }[mode];
  $('unlockTitle').textContent = texts[0]; $('unlockHint').textContent = texts[1];
  $('unlockSubmit').textContent = mode === 'create' ? 'Crear' : mode === 'download' ? 'Descargar y abrir' : 'Abrir';
  if (!choice) setTimeout(() => $('masterPassword').focus(), 50);
}
async function unlock(event) {
  event.preventDefault();
  if (busy) return; busy = true; $('unlockSubmit').disabled = true; $('unlockError').textContent = '';
  const password = $('masterPassword').value;
  try {
    if (unlockMode === 'create') {
      if (Array.from(password).length < 15) throw new Error('Usa al menos 15 caracteres.');
      if (password !== $('confirmPassword').value) throw new Error('Las llaves no coinciden.');
      if (localStorage.getItem(DB_KEY) !== null) throw new Error('Ya hay una bóveda en este dispositivo.');
      vaultSalt = crypto.getRandomValues(new Uint8Array(16)); vaultIterations = KDF_ITERATIONS;
      vaultKey = await deriveKey(password, vaultSalt, vaultIterations);
      vaultData = { entries: [], deleted: {}, createdAt: new Date().toISOString() };
      await persist();
    } else if (unlockMode === 'download') {
      if (!isSignedIn()) { await beginLogin('download'); return; }
      const remote = await downloadVault(store(), password);
      localStorage.setItem(DB_KEY, remote.content);
      ({ key: vaultKey, salt: vaultSalt, iterations: vaultIterations, data: vaultData } = remote);
      localStorage.setItem(LAST_SYNC_KEY, new Date().toISOString());
    } else {
      const sealed = localStorage.getItem(DB_KEY);
      if (!sealed) throw new Error('No hay bóveda en este dispositivo.');
      const opened = await openSealed(sealed, password);
      ({ key: vaultKey, salt: vaultSalt, iterations: vaultIterations, data: vaultData } = opened);
    }
    vaultData.deleted ||= {};
    $('masterPassword').value = ''; $('confirmPassword').value = '';
    showVault();
    if (pendingAction === 'sync' || (unlockMode === 'open' && isSignedIn())) { pendingAction = null; runSync({ quiet: true }); }
  } catch (error) {
    $('masterPassword').value = ''; $('confirmPassword').value = '';
    if (unlockMode === 'create') { vaultKey = null; vaultData = null; }
    $('unlockError').textContent = error?.name === 'OperationError' ? 'Llave incorrecta o archivo dañado.' : (error.message || 'No se pudo abrir la bóveda.');
  } finally { busy = false; $('unlockSubmit').disabled = false; }
}
function lock() {
  clearTimeout(idleTimer); clearTimeout(syncTimer);
  vaultKey = null; vaultData = null; vaultSalt = null;
  for (const id of ['entryDialog', 'remoteMasterDialog']) if ($(id).open) $(id).close('cancel');
  $('entryForm').reset(); $('entryList').replaceChildren(); $('searchInput').value = '';
  $('generatedPassword').textContent = 'Pulsa generar';
  showUnlock(localStorage.getItem(DB_KEY) ? 'open' : 'choose');
}
function scheduleAutoLock() {
  clearTimeout(idleTimer);
  if (vaultKey) idleTimer = setTimeout(lock, CONFIG.autoLockMinutes * 60_000);
}

// ---------- navegación y lista ----------
function showVault() {
  $('unlock').classList.add('hidden'); $('bottomNav').classList.remove('hidden'); $('lockButton').classList.remove('hidden');
  $('syncButton').classList.toggle('hidden', !isConfigured());
  applyLicenseMode(); navigate('entries'); scheduleAutoLock();
}
function navigate(view) {
  activeView = view;
  $('vault').classList.toggle('hidden', !['entries', 'licenses'].includes(view));
  $('generator').classList.toggle('hidden', view !== 'generator');
  $('settings').classList.toggle('hidden', view !== 'settings');
  document.querySelectorAll('#bottomNav button').forEach(b => b.classList.toggle('active', b.dataset.view === view));
  if (view === 'settings') renderSettings();
  if (['entries', 'licenses'].includes(view)) renderEntries();
}
const STATUS = { owned: 'En propiedad', subscription: 'Suscripción', trial: 'Prueba', unspecified: 'Sin especificar' };
function renderEntries() {
  if (!vaultData) return;
  const query = $('searchInput').value.trim().toLocaleLowerCase('es');
  const wantLicenses = activeView === 'licenses';
  const items = vaultData.entries
    .filter(e => (e.type === 'license') === wantLicenses)
    .filter(e => !query || [e.name, e.username, e.environment, e.url, e.notes].some(v => (v || '').toLocaleLowerCase('es').includes(query)))
    .sort((a, b) => (a.name || '').localeCompare(b.name || '', 'es'));
  $('resultLabel').textContent = query ? `${items.length} resultado${items.length === 1 ? '' : 's'}` : '';
  $('emptyState').textContent = isReadOnly() ? 'Aún no hay elementos. Pulsa ⟳ para traer tu bóveda de OneDrive.' : 'Aún no hay elementos. Pulsa + para añadir uno o ⟳ para sincronizar con OneDrive.';
  $('emptyState').classList.toggle('hidden', items.length > 0 || Boolean(query));
  $('entryList').replaceChildren(...items.map(entryRow));
}
function entryRow(entry) {
  const li = document.createElement('li'); li.className = 'entry';
  const avatar = document.createElement('div'); avatar.className = 'avatar'; avatar.textContent = (entry.name || '?').trim().charAt(0).toUpperCase() || '?';
  const text = document.createElement('div'); text.className = 'text';
  const name = document.createElement('div'); name.className = 'name'; name.textContent = entry.name;
  const detail = document.createElement('div'); detail.className = 'detail';
  detail.textContent = entry.type === 'license'
    ? [STATUS[entry.licenseStatus] || 'Sin especificar', entry.licenseExpires && `Vence ${entry.licenseExpires}`].filter(Boolean).join(' · ')
    : [entry.username, entry.environment].filter(Boolean).join(' · ') || entry.url || '';
  text.append(name, detail);
  li.append(avatar, text);
  if (entry.password) {
    const quick = document.createElement('button'); quick.type = 'button'; quick.className = 'quick'; quick.textContent = 'Copiar';
    quick.setAttribute('aria-label', `Copiar contraseña de ${entry.name}`);
    quick.addEventListener('click', ev => { ev.stopPropagation(); copySensitive(entry.password, 'Contraseña copiada'); });
    li.append(quick);
  }
  li.addEventListener('click', () => openEntry(entry.id));
  return li;
}

// ---------- ficha ----------
function setEntryType(type) {
  const license = type === 'license';
  $('licenseFields').classList.toggle('hidden', !license);
  $('usernameLabel').textContent = license ? 'Titular o cuenta' : 'Usuario';
  $('passwordLabel').textContent = license ? 'Clave de licencia' : 'Contraseña';
}
function openEntry(id) {
  const entry = id ? vaultData.entries.find(e => e.id === id) : null;
  $('entryForm').reset(); $('entryStatus').textContent = '';
  $('entryTitle').textContent = entry ? entry.name : (activeView === 'licenses' ? 'Nueva licencia' : 'Nuevo acceso');
  $('entryId').value = entry?.id || '';
  $('entryType').value = entry?.type || (activeView === 'licenses' ? 'license' : 'login');
  for (const [field, input] of [['name', 'entryName'], ['environment', 'entryEnvironment'], ['url', 'entryUrl'], ['username', 'entryUsername'], ['password', 'entryPassword'], ['licenseExpires', 'licenseExpires'], ['licenseSeats', 'licenseSeats'], ['notes', 'entryNotes']]) $(input).value = entry?.[field] || '';
  $('licenseStatus').value = entry?.licenseStatus || 'unspecified';
  $('entryPassword').type = 'password'; $('revealPassword').textContent = 'Ver';
  setEntryType($('entryType').value);
  $('deleteEntry').classList.toggle('hidden', !entry);
  const readOnly = isReadOnly();
  $('entryForm').querySelectorAll('input:not([type=hidden]),select,textarea').forEach(el => { el.readOnly = readOnly; if (el.tagName === 'SELECT') el.disabled = readOnly; });
  applyLicenseMode();
  $('entryDialog').showModal();
}
async function saveEntry(event) {
  event.preventDefault();
  if (isReadOnly()) { $('entryStatus').textContent = readOnlyMessage(); return; }
  if (!$('entryName').value.trim()) { $('entryStatus').textContent = 'El nombre es obligatorio.'; return; }
  const previous = JSON.parse(JSON.stringify(vaultData));
  const type = $('entryType').value === 'license' ? 'license' : 'login';
  const entry = {
    id: $('entryId').value || crypto.randomUUID(), type, name: $('entryName').value.trim(), environment: $('entryEnvironment').value.trim(), url: $('entryUrl').value.trim(),
    username: $('entryUsername').value.trim(), password: $('entryPassword').value,
    licenseExpires: type === 'license' ? $('licenseExpires').value : '', licenseSeats: type === 'license' ? $('licenseSeats').value.trim() : '',
    licenseStatus: type === 'license' ? $('licenseStatus').value : 'unspecified', notes: $('entryNotes').value.trim(), updatedAt: new Date().toISOString()
  };
  const index = vaultData.entries.findIndex(e => e.id === entry.id);
  delete vaultData.deleted[entry.id];
  if (index >= 0) vaultData.entries[index] = entry; else vaultData.entries.unshift(entry);
  try { await persist(); } catch { vaultData = previous; $('entryStatus').textContent = 'No se pudo guardar en este dispositivo.'; return; }
  $('entryDialog').close(); renderEntries(); toast('Guardado.'); queueSync();
}
async function deleteEntry() {
  if (isReadOnly()) return;
  const id = $('entryId').value; if (!id) return;
  const name = vaultData.entries.find(e => e.id === id)?.name || 'este elemento';
  if (!window.confirm(`¿Eliminar «${name}»? Se eliminará también en tus otros equipos al sincronizar.`)) return;
  const previous = JSON.parse(JSON.stringify(vaultData));
  vaultData.deleted[id] = new Date().toISOString(); vaultData.entries = vaultData.entries.filter(e => e.id !== id);
  try { await persist(); } catch { vaultData = previous; $('entryStatus').textContent = 'No se pudo eliminar.'; return; }
  $('entryDialog').close(); renderEntries(); toast('Eliminado.'); queueSync();
}

// ---------- portapapeles ----------
async function copySensitive(value, message) {
  if (!value) return;
  try { await navigator.clipboard.writeText(value); }
  catch { toast('El navegador no permitió copiar.'); return; }
  toast(`${message}. Se borrará del portapapeles en ${CONFIG.clipboardClearSeconds} s.`);
  clearTimeout(clipboardTimer);
  clipboardTimer = setTimeout(() => { if (document.hasFocus()) navigator.clipboard.writeText('').catch(() => {}); }, CONFIG.clipboardClearSeconds * 1000);
}

// ---------- generador (mismo algoritmo que el escritorio) ----------
function generatePassword() {
  const bits = Number($('entropy').value), type = $('charset').value;
  const chars = type === 'hex' ? '0123456789abcdef' : type === 'alnum' ? 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789' : 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-=?_';
  const target = Math.ceil(bits / Math.log2(chars.length));
  const limit = Math.floor(256 / chars.length) * chars.length;
  let output = '';
  while (output.length < target) {
    for (const byte of crypto.getRandomValues(new Uint8Array(Math.max(16, (target - output.length) * 2)))) {
      if (byte >= limit) continue;
      output += chars[byte % chars.length];
      if (output.length === target) break;
    }
  }
  $('generatedPassword').textContent = output;
}

// ---------- OneDrive ----------
function askRemoteMaster() {
  const dialog = $('remoteMasterDialog');
  $('remoteMaster').value = '';
  return new Promise(resolve => {
    dialog.addEventListener('close', () => {
      const value = dialog.returnValue === 'ok' ? $('remoteMaster').value : null;
      $('remoteMaster').value = ''; resolve(value);
    }, { once: true });
    dialog.showModal();
  });
}
function queueSync() {
  if (!isConfigured() || !isSignedIn()) return;
  clearTimeout(syncTimer); syncTimer = setTimeout(() => runSync({ quiet: true }), 1500);
}
async function runSync({ quiet = false } = {}) {
  if (!vaultKey || syncing) return;
  if (!isConfigured()) { if (!quiet) toast('OneDrive aún no está configurado en esta instalación (falta el identificador de Microsoft).'); return; }
  if (!isSignedIn()) { if (!quiet) await beginLogin('sync'); return; }
  syncing = true; $('syncButton').disabled = true; $('syncNow').disabled = true;
  if (!quiet) toast('Sincronizando con OneDrive…', 20000);
  const keyAtStart = vaultKey, snapshot = JSON.stringify(vaultData);
  try {
    const result = await syncVault({ store: store(), local: { data: JSON.parse(snapshot), key: vaultKey, salt: vaultSalt, iterations: vaultIterations }, askPassword: askRemoteMaster, push: !isReadOnly() });
    if (vaultKey !== keyAtStart) return;
    // Si el usuario cambió algo mientras tanto, se combina para no perderlo (se subirá en la próxima sincronización).
    const changedMeanwhile = JSON.stringify(vaultData) !== snapshot;
    vaultData = changedMeanwhile ? mergeVaultData(vaultData, result.data) : result.data;
    vaultData.deleted ||= {};
    await persist();
    localStorage.setItem(LAST_SYNC_KEY, new Date().toISOString());
    renderEntries(); if (activeView === 'settings') renderSettings();
    toast(result.pushed ? (result.created ? 'Copia creada en OneDrive.' : 'Sincronizado con OneDrive.') : 'Cambios de OneDrive traídos (solo lectura: no se sube nada).');
    if (changedMeanwhile) queueSync();
  } catch (error) {
    if (error instanceof SyncCancelledError) toast(error.message);
    else if (error instanceof RemoteConflictError) toast('Otro equipo está sincronizando a la vez. Vuelve a intentarlo en unos segundos.');
    else toast(error.message || 'No se pudo sincronizar.', 8000);
  } finally { syncing = false; $('syncButton').disabled = false; $('syncNow').disabled = false; }
}
function renderSettings() {
  $('remotePath').value = remotePath();
  const last = localStorage.getItem(LAST_SYNC_KEY);
  $('oneDriveState').textContent = !isConfigured()
    ? 'Falta configurar el identificador de Microsoft (lo hace el administrador una vez).'
    : `${isSignedIn() ? 'Conectado en esta sesión.' : 'No conectado.'}${last ? ` Última sincronización: ${new Date(last).toLocaleString('es-ES')}.` : ''}`;
  $('connectOneDrive').classList.toggle('hidden', isSignedIn());
  $('disconnectOneDrive').classList.toggle('hidden', !isSignedIn());
  $('autoLockLabel').textContent = CONFIG.autoLockMinutes; $('clipboardLabel').textContent = CONFIG.clipboardClearSeconds;
  $('webVersion').textContent = WEB_VERSION;
}
function saveRemotePath() {
  try { localStorage.setItem(PATH_KEY, normalizeRemotePath($('remotePath').value)); $('remotePath').value = remotePath(); toast('Ruta de OneDrive guardada.'); }
  catch (error) { toast(error.message); $('remotePath').value = remotePath(); }
}

// ---------- eventos ----------
$('unlockForm').addEventListener('submit', unlock);
$('unlockBack').addEventListener('click', () => showUnlock('choose'));
$('chooseCreate').addEventListener('click', () => showUnlock('create'));
$('chooseDownload').addEventListener('click', async () => {
  if (!isConfigured()) { toast('OneDrive aún no está configurado en esta instalación. Crea una bóveda nueva o pide al administrador que lo configure.', 7000); return; }
  if (!isSignedIn()) { try { await beginLogin('download'); } catch (error) { toast(error.message); } return; }
  showUnlock('download');
});
$('lockButton').addEventListener('click', lock);
$('syncButton').addEventListener('click', () => runSync());
$('syncNow').addEventListener('click', () => runSync());
$('connectOneDrive').addEventListener('click', () => beginLogin('').catch(error => toast(error.message)));
$('disconnectOneDrive').addEventListener('click', () => { signOut(); renderSettings(); toast('Sesión de OneDrive cerrada en este dispositivo.'); });
$('remotePath').addEventListener('change', saveRemotePath);
$('licenseFile').addEventListener('click', () => { filePickerOpen = true; });
$('licenseFile').addEventListener('change', async event => { filePickerOpen = false; const file = event.target.files?.[0]; event.target.value = ''; await importLicense(file); });
$('forgetDevice').addEventListener('click', () => {
  if (!window.confirm('Se borrará la bóveda cifrada de ESTE dispositivo (no la de OneDrive ni la del PC). ¿Continuar?')) return;
  localStorage.removeItem(DB_KEY); localStorage.removeItem(LAST_SYNC_KEY); signOut(); lock(); toast('Bóveda quitada de este dispositivo.');
});
$('searchInput').addEventListener('input', renderEntries);
$('addButton').addEventListener('click', () => { if (isReadOnly()) toast(readOnlyMessage(), 6000); else openEntry(null); });
$('entryForm').addEventListener('submit', saveEntry);
$('entryType').addEventListener('change', event => setEntryType(event.target.value));
$('closeEntry').addEventListener('click', () => $('entryDialog').close());
$('entryDialog').addEventListener('close', () => { $('entryPassword').value = ''; $('entryPassword').type = 'password'; });
$('deleteEntry').addEventListener('click', deleteEntry);
$('revealPassword').addEventListener('click', () => { const show = $('entryPassword').type === 'password'; $('entryPassword').type = show ? 'text' : 'password'; $('revealPassword').textContent = show ? 'Ocultar' : 'Ver'; });
$('copyPassword').addEventListener('click', () => copySensitive($('entryPassword').value, 'Copiado'));
$('copyUsername').addEventListener('click', () => copySensitive($('entryUsername').value, 'Usuario copiado'));
$('generateButton').addEventListener('click', generatePassword);
$('copyGenerated').addEventListener('click', () => { const v = $('generatedPassword').textContent; if (v && v !== 'Pulsa generar') copySensitive(v, 'Contraseña copiada'); });
document.querySelectorAll('#bottomNav button').forEach(b => b.addEventListener('click', () => navigate(b.dataset.view)));
for (const type of ['pointerdown', 'keydown', 'input']) document.addEventListener(type, scheduleAutoLock, { passive: true });
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden' && vaultKey && !filePickerOpen && !syncing) lock();
});
window.addEventListener('focus', () => { setTimeout(() => { filePickerOpen = false; }, 1000); });
setInterval(renderLicense, 60 * 60 * 1000);

// ---------- arranque ----------
async function start() {
  if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
  await renderLicense();
  try { pendingAction = await handleRedirect(); }
  catch (error) { toast(error.message, 8000); }
  if (pendingAction === 'download' && !localStorage.getItem(DB_KEY)) showUnlock('download');
  else showUnlock(localStorage.getItem(DB_KEY) ? 'open' : 'choose');
  if (pendingAction === 'sync') toast('OneDrive conectado. Abre la bóveda para sincronizar.');
  else if (pendingAction === 'connected') toast('OneDrive conectado.');
}
start();
