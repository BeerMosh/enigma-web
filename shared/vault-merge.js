// Combinación de dos versiones de la bóveda (escritorio y cliente web/móvil).
// Gana la versión más reciente por id; los borrados se respetan si son posteriores a la última edición;
// dos ediciones distintas con la misma marca de tiempo conservan ambas ("copia en conflicto").
export function mergeVaultData(localData, remoteData) {
  const merged = { ...localData, entries: [], deleted: { ...(localData.deleted || {}) } };
  for (const [id, stamp] of Object.entries(remoteData.deleted || {})) {
    if (!merged.deleted[id] || stamp > merged.deleted[id]) merged.deleted[id] = stamp;
  }
  const byId = new Map();
  for (const entry of [...(localData.entries || []), ...(remoteData.entries || [])]) {
    const previous = byId.get(entry.id);
    if (!previous || (entry.updatedAt || '') > (previous.updatedAt || '')) byId.set(entry.id, entry);
    else if ((entry.updatedAt || '') === (previous.updatedAt || '') && JSON.stringify(entry) !== JSON.stringify(previous)) {
      const duplicateId = crypto.randomUUID();
      byId.set(duplicateId, { ...entry, id: duplicateId, name: `${entry.name} (copia en conflicto)`, notes: `${entry.notes || ''}${entry.notes ? '\n' : ''}Copia conservada al combinar versiones sincronizadas.` });
    }
  }
  for (const [id, entry] of byId) {
    if (!merged.deleted[id] || merged.deleted[id] < (entry.updatedAt || '')) merged.entries.push(entry);
  }
  merged.entries.sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''));
  return merged;
}
