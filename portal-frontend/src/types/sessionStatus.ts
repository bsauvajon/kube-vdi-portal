// Mirrors the VdiSessionStatus* constants in
// portal-backend/pkg/apis/vdi/v1alpha1/types.go. Hand-written (unlike
// shared.ts) since the Go->TS generator only converts struct types, not
// consts — keep the string values in sync with the backend by hand.
export const VdiSessionStatusPending = 'Pending';
export const VdiSessionStatusBuilding = 'EN COURS DE COMPILATION';
export const VdiSessionStatusRunning = 'DÉMARRÉE';
export const VdiSessionStatusStopped = 'ARRÊTÉE';
export const VdiSessionStatusError = 'Error';
