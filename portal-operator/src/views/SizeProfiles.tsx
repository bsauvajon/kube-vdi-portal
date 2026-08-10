import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, operatorFetch } from '../lib/api';

interface SizeProfileRow {
  name: string;
  displayName: string;
  description?: string;
  cpu: string;
  ram: string;
  gpu?: string;
  order?: number;
  estimatedCostPerHour?: string;
  co2GramsPerHour?: string;
}

interface SizeProfileForm {
  name: string;
  displayName: string;
  description: string;
  cpu: string;
  ram: string;
  gpu: string;
  order: string;
  estimatedCostPerHour: string;
  co2GramsPerHour: string;
}

const EMPTY_FORM: SizeProfileForm = {
  name: '',
  displayName: '',
  description: '',
  cpu: '',
  ram: '',
  gpu: '',
  order: '',
  estimatedCostPerHour: '',
  co2GramsPerHour: '',
};

function toForm(row: SizeProfileRow): SizeProfileForm {
  return {
    name: row.name,
    displayName: row.displayName,
    description: row.description ?? '',
    cpu: row.cpu,
    ram: row.ram,
    gpu: row.gpu ?? '',
    order: row.order != null ? String(row.order) : '',
    estimatedCostPerHour: row.estimatedCostPerHour ?? '',
    co2GramsPerHour: row.co2GramsPerHour ?? '',
  };
}

const FIELD_LABELS: Record<keyof SizeProfileForm, string> = {
  name: 'Nom (identifiant)',
  displayName: 'Nom affiché',
  description: 'Description',
  cpu: 'CPU',
  ram: 'RAM',
  gpu: 'GPU',
  order: 'Ordre d’affichage',
  estimatedCostPerHour: 'Coût estimé / heure (€)',
  co2GramsPerHour: 'CO₂ / heure (g)',
};

// Input fields that hold a raw spec value and should be rendered as monospace.
const MONO_FIELDS: (keyof SizeProfileForm)[] = ['name', 'cpu', 'ram', 'gpu', 'order'];

// Hints for fields whose empty value has a non-obvious meaning.
const FIELD_HINTS: Partial<Record<keyof SizeProfileForm, string>> = {
  order: 'Vide (ou 0) place le profil en dernier, après ceux qui ont un ordre.',
};

export default function SizeProfiles() {
  const [rows, setRows] = useState<SizeProfileRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // editing is null (none), 'new' (create), or an existing profile name.
  const [editing, setEditing] = useState<string | null>(null);
  const [form, setForm] = useState<SizeProfileForm>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  // Delete confirmation modal.
  const [deleting, setDeleting] = useState<SizeProfileRow | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deletingBusy, setDeletingBusy] = useState(false);
  // deletingBusy only re-renders on the next tick, so two clicks landing in the
  // same batch would both pass the guard and fire two DELETEs. The ref closes
  // that window synchronously.
  const deleteInFlightRef = useRef(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await operatorFetch<SizeProfileRow[]>('/api/v1/operator/size-profiles');
      setRows(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Impossible de charger les profils de taille.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const setField = (field: keyof SizeProfileForm, value: string) =>
    setForm((f) => ({ ...f, [field]: value }));

  const startCreate = () => {
    setForm(EMPTY_FORM);
    setFormError(null);
    setEditing('new');
  };

  const startEdit = (row: SizeProfileRow) => {
    setForm(toForm(row));
    setFormError(null);
    setEditing(row.name);
  };

  const cancelEdit = () => {
    setEditing(null);
    setFormError(null);
  };

  const handleSave = async () => {
    if (!editing) return;
    setSaving(true);
    setFormError(null);
    if (form.order.trim() !== '') {
      // Number() accepts '1e30', '0x10' and ' 12 ' — all of which either
      // overflow the CRD's int32 or are not what the operator typed. Only a
      // plain decimal integer within int32 is a valid display order.
      const raw = form.order.trim();
      const orderNum = Number(raw);
      if (!/^[0-9]+$/.test(raw) || orderNum > 2147483647) {
        setFormError('Le champ « ordre » doit être un entier entre 0 et 2147483647, ou vide.');
        setSaving(false);
        return;
      }
    }
    const payload = {
      displayName: form.displayName,
      description: form.description,
      cpu: form.cpu,
      ram: form.ram,
      gpu: form.gpu,
      order: form.order.trim() === '' ? 0 : Number(form.order),
      estimatedCostPerHour: form.estimatedCostPerHour,
      co2GramsPerHour: form.co2GramsPerHour,
    };
    try {
      if (editing === 'new') {
        await operatorFetch('/api/v1/operator/size-profiles', {
          method: 'POST',
          body: JSON.stringify({ name: form.name, ...payload }),
        });
      } else {
        await operatorFetch(`/api/v1/operator/size-profiles/${encodeURIComponent(editing)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
      }
      setEditing(null);
      await loadData();
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : 'Échec de l’enregistrement du profil.');
    } finally {
      setSaving(false);
    }
  };

  const confirmDelete = (row: SizeProfileRow) => {
    setDeleteError(null);
    setDeleting(row);
  };

  const handleDelete = async () => {
    if (!deleting || deleteInFlightRef.current) return;
    deleteInFlightRef.current = true;
    setDeletingBusy(true);
    setDeleteError(null);
    try {
      await operatorFetch(`/api/v1/operator/size-profiles/${encodeURIComponent(deleting.name)}`, {
        method: 'DELETE',
      });
      setDeleting(null);
      await loadData();
    } catch (err) {
      if (err instanceof ApiError) {
        setDeleteError(err.message);
      } else {
        setDeleteError('Impossible de supprimer le profil de taille.');
      }
    } finally {
      deleteInFlightRef.current = false;
      setDeletingBusy(false);
    }
  };

  const renderField = (field: keyof SizeProfileForm) => (
    <label
      key={field}
      style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', fontSize: '0.8rem', color: 'var(--text-muted)' }}
    >
      {FIELD_LABELS[field]}
      <input
        type="text"
        value={form[field]}
        onChange={(e) => setField(field, e.target.value)}
        style={{
          padding: '0.4rem 0.6rem',
          borderRadius: 'var(--radius-sm)',
          border: '1px solid var(--border)',
          background: 'var(--bg-input, transparent)',
          color: 'inherit',
          fontFamily: MONO_FIELDS.includes(field) ? 'var(--font-mono)' : 'inherit',
          fontSize: '0.85rem',
        }}
      />
      {FIELD_HINTS[field] && (
        <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{FIELD_HINTS[field]}</span>
      )}
    </label>
  );

  return (
    <div className="card-panel" id="view-size-profiles">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '0.5rem' }}>
        <h2 className="panel-title" style={{ margin: 0 }}>Profils de taille</h2>
        <div style={{ display: 'flex', gap: '0.5rem' }}>
          <button type="button" className="btn-secondary" onClick={loadData} disabled={loading}>
            Actualiser
          </button>
          <button type="button" className="btn-primary" onClick={startCreate} disabled={loading}>
            Nouveau profil
          </button>
        </div>
      </div>

      {error && (
        <p role="alert" style={{ color: 'var(--error)', fontSize: '0.9rem', marginBottom: '1rem' }}>{error}</p>
      )}

      <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem', lineHeight: 1.5, marginBottom: '1rem' }}>
        CPURAM / GPU des profils de taille (T-shirt). Les modifications s'appliquent
        immédiatement aux prochaines sessions créées ; les sessions déjà en cours sont
        inchangées jusqu'à leur redémarrage ou changement de catégorie.
      </p>

      {loading && <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>Chargement…</p>}

      {!loading && rows.length === 0 && !error && (
        <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>Aucun profil de taille défini.</p>
      )}

      {!loading && rows.length > 0 && (
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.85rem' }}>
            <thead>
              <tr style={{ textAlign: 'left', color: 'var(--text-muted)', borderBottom: '1px solid var(--border)' }}>
                <th style={{ padding: '0.5rem' }}>Nom</th>
                <th style={{ padding: '0.5rem' }}>Affichage</th>
                <th style={{ padding: '0.5rem' }}>Description</th>
                <th style={{ padding: '0.5rem' }}>CPU</th>
                <th style={{ padding: '0.5rem' }}>RAM</th>
                <th style={{ padding: '0.5rem' }}>GPU</th>
                <th style={{ padding: '0.5rem' }}>Ordre</th>
                <th style={{ padding: '0.5rem' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) =>
                editing === row.name ? (
                  <tr key={row.name} style={{ borderTop: '1px solid var(--border)' }}>
                    <td colSpan={8} style={{ padding: '1rem' }}>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))', gap: '0.75rem' }}>
                        {renderField('displayName')}
                        {renderField('description')}
                        {renderField('cpu')}
                        {renderField('ram')}
                        {renderField('gpu')}
                        {renderField('order')}
                        {renderField('estimatedCostPerHour')}
                        {renderField('co2GramsPerHour')}
                      </div>
                      {formError && (
                        <p role="alert" style={{ color: 'var(--error)', fontSize: '0.85rem', marginTop: '0.5rem' }}>{formError}</p>
                      )}
                      <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.75rem' }}>
                        <button type="button" className="btn-primary" onClick={handleSave} disabled={saving}>
                          Sauvegarder
                        </button>
                        <button type="button" className="btn-secondary" onClick={cancelEdit} disabled={saving}>
                          Annuler
                        </button>
                      </div>
                    </td>
                  </tr>
                ) : (
                  <tr key={row.name} style={{ borderTop: '1px solid var(--border)' }}>
                    <td style={{ padding: '0.5rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{row.name}</td>
                    <td style={{ padding: '0.5rem' }}>{row.displayName}</td>
                    <td style={{ padding: '0.5rem', color: 'var(--text-muted)' }}>{row.description || '—'}</td>
                    <td style={{ padding: '0.5rem' }}>{row.cpu}</td>
                    <td style={{ padding: '0.5rem' }}>{row.ram}</td>
                    <td style={{ padding: '0.5rem' }}>{row.gpu || '—'}</td>
                    <td style={{ padding: '0.5rem' }}>{row.order ?? '—'}</td>
                    <td style={{ padding: '0.5rem', whiteSpace: 'nowrap' }}>
                      <button type="button" className="btn-secondary" style={{ marginRight: '0.4rem' }} onClick={() => startEdit(row)}>
                        Modifier
                      </button>
                      <button type="button" className="btn-danger" onClick={() => confirmDelete(row)}>
                        Supprimer
                      </button>
                    </td>
                  </tr>
                )
              )}
            </tbody>
          </table>
        </div>
      )}

      {editing === 'new' && (
        <div style={{ marginTop: '1rem', borderTop: '1px solid var(--border)', paddingTop: '1rem' }}>
          <h3 style={{ margin: '0 0 0.75rem', fontSize: '1rem' }}>Nouveau profil</h3>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(180px, 1fr))', gap: '0.75rem' }}>
            {renderField('name')}
            {renderField('displayName')}
            {renderField('description')}
            {renderField('cpu')}
            {renderField('ram')}
            {renderField('gpu')}
            {renderField('order')}
            {renderField('estimatedCostPerHour')}
            {renderField('co2GramsPerHour')}
          </div>
          {formError && (
            <p role="alert" style={{ color: 'var(--error)', fontSize: '0.85rem', marginTop: '0.5rem' }}>{formError}</p>
          )}
          <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.75rem' }}>
            <button type="button" className="btn-primary" onClick={handleSave} disabled={saving}>
              Sauvegarder
            </button>
            <button type="button" className="btn-secondary" onClick={cancelEdit} disabled={saving}>
              Annuler
            </button>
          </div>
        </div>
      )}

      {deleting && (
        <div className="modal-backdrop" onClick={() => { if (!deletingBusy) setDeleting(null); }}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">Supprimer le profil « {deleting.displayName} »</div>
            <div className="modal-body">
              Supprimer ce profil de taille est irréversible. Les sessions déjà créées avec
              cette catégorie resteront telles quelles, mais aucune nouvelle session ne pourra
              plus utiliser « {deleting.name} ».
              {deleteError && (
                <p role="alert" style={{ color: 'var(--error)', marginTop: '0.5rem', marginBottom: 0 }}>{deleteError}</p>
              )}
            </div>
            <div className="modal-actions">
              <button type="button" className="btn-secondary" onClick={() => setDeleting(null)} disabled={deletingBusy}>
                Annuler
              </button>
              <button type="button" className="btn-danger" onClick={handleDelete} disabled={deletingBusy}>
                {deletingBusy ? 'Suppression…' : 'Supprimer'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
