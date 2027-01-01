package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ResourceAllocation defines CPU, RAM, and GPU settings.
type ResourceAllocation struct {
	CPU string `json:"cpu"`
	RAM string `json:"ram"`
	GPU string `json:"gpu,omitempty"`
}

// ==========================================
// 1. VdiProfile (Cluster-scoped)
// ==========================================

type VdiProfileSpec struct {
	Image            string             `json:"image"`
	DisplayName      string             `json:"displayName"`
	Description      string             `json:"description"`
	DefaultResources ResourceAllocation `json:"defaultResources"`
	HomeMountPath    string             `json:"homeMountPath,omitempty"`

	// AutoApproveMaxSizeBytes is the operator-configured (GPO) threshold under
	// which a clean file transfer auto-approves without review. Zero/unset
	// falls back to DefaultAutoApproveMaxSizeBytes.
	AutoApproveMaxSizeBytes int64 `json:"autoApproveMaxSizeBytes,omitempty"`
	// SensitiveFilePatterns are shell filename-glob patterns (e.g. "*.go",
	// "*.sql") that force a transfer to ATTENTE VALIDATION regardless of size.
	SensitiveFilePatterns []string `json:"sensitiveFilePatterns,omitempty"`
	// ClipboardEnabled is the operator-configured (GPO) policy served to the
	// guest agent's heartbeat poll (Story 2.6, AC1): whether clipboard
	// sharing is permitted for VMs on this profile. Unset (nil)
	// resolves to enabled - callers must check for nil to distinguish
	// "not configured" from an explicit false.
	ClipboardEnabled *bool `json:"clipboardEnabled,omitempty"`
	// PrintingEnabled, MicrophoneEnabled, WebcamEnabled and AudioEnabled are
	// the operator-configured (GPO) Selkies session options served on the
	// heartbeat response. Same *bool semantics as ClipboardEnabled: nil
	// falls through to the next link in the resolution chain (built-in
	// default false).
	PrintingEnabled   *bool `json:"printingEnabled,omitempty"`
	MicrophoneEnabled *bool `json:"microphoneEnabled,omitempty"`
	WebcamEnabled     *bool `json:"webcamEnabled,omitempty"`
	AudioEnabled      *bool `json:"audioEnabled,omitempty"`
	// RecordingEnabled drives the Selkies session recorder on the guest agent
	// (chantier 3). Same *bool semantics as above: nil falls through to the
	// next link in the resolution chain, whose built-in default is true.
	// KasmVNC has no recorder, so the field is a no-op on that stack.
	RecordingEnabled *bool `json:"recordingEnabled,omitempty"`
}

type VdiProfile struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiProfileSpec `json:"spec"`
}

type VdiProfileList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiProfile `json:"items"`
}

// ==========================================
// 2. VdiSnippet (Cluster-scoped)
// ==========================================

type VdiSnippetSpec struct {
	DisplayName string `json:"displayName"`
	Type        string `json:"type"` // "apt" | "pip" | "env"
	Description string `json:"description"`
	Script      string `json:"script"`
}

type VdiSnippet struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiSnippetSpec `json:"spec"`
}

type VdiSnippetList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiSnippet `json:"items"`
}

// ==========================================
// 3. VdiCustomImage (Namespace-scoped)
// ==========================================

type VdiCustomImageSpec struct {
	User         string            `json:"user"`
	ProfileName  string            `json:"profileName"`
	BaseImage    string            `json:"baseImage"`
	AptPackages  []string          `json:"aptPackages"`
	PipPackages  []string          `json:"pipPackages"`
	EnvVariables map[string]string `json:"envVariables"`
}

type CustomImageStatus struct {
	BuiltImage    string `json:"builtImage,omitempty"`
	Status        string `json:"status"` // "Pending" | "Building" | "Built" | "Failed"
	LastBuiltTime string `json:"lastBuiltTime,omitempty"`
	ConfigHash    string `json:"configHash,omitempty"`
}

type VdiCustomImage struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiCustomImageSpec `json:"spec"`
	Status            CustomImageStatus  `json:"status,omitempty"`
}

type VdiCustomImageList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiCustomImage `json:"items"`
}

// ==========================================
// 4. VdiBuildJob (Namespace-scoped)
// ==========================================

type VdiBuildJobSpec struct {
	CustomImageName string `json:"customImageName"`
	User            string `json:"user"`
}

type BuildJobStatus struct {
	Status     string `json:"status"` // "Pending" | "Running" | "Completed" | "Failed"
	Progress   int    `json:"progress"`
	LogSummary string `json:"logSummary,omitempty"`
	BuildTime  string `json:"buildTime,omitempty"`
}

type VdiBuildJob struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiBuildJobSpec `json:"spec"`
	Status            BuildJobStatus  `json:"status,omitempty"`
}

type VdiBuildJobList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiBuildJob `json:"items"`
}

// ==========================================
// 5. VdiSession (Namespace-scoped)
// ==========================================

type VdiSessionSpec struct {
	User string `json:"user"`
	// Username is the sanitized, filesystem-safe login name (Claims.Username())
	// the guest account is created under. spec.user is the opaque OIDC sub
	// claim and is never usable as a POSIX login/path segment - same split as
	// VdiBatchJobSpec.
	Username                 string             `json:"username,omitempty"`
	DisplayName              string             `json:"displayName"`
	ProfileName              string             `json:"profileName"`
	CustomImageName          string             `json:"customImageName,omitempty"`
	Resources                ResourceAllocation `json:"resources"`
	Running                  bool               `json:"running"`
	ResourceTier             string             `json:"resourceTier,omitempty"`
	InactivityTimeoutMinutes int                `json:"inactivityTimeoutMinutes,omitempty"`
	PosixUID                 *int64             `json:"posixUid,omitempty"`
	PosixGID                 *int64             `json:"posixGid,omitempty"`
}

// Session status values for SessionStatus.Status. A closed set kept as named
// constants (instead of scattered string literals across internal/api,
// internal/controllers, and internal/proxy) so state comparisons can't drift
// from what this CRD's status field actually reports.
const (
	VdiSessionStatusPending  = "Pending"
	VdiSessionStatusBuilding = "EN COURS DE COMPILATION"
	VdiSessionStatusRunning  = "DÉMARRÉE"
	VdiSessionStatusStopped  = "ARRÊTÉE"
	VdiSessionStatusError    = "Error"
)

// ImagePullFallbackWarningMessage is the exact French banner text set on
// SessionStatus.WarningMessage when a custom-image VMI fails to boot and the
// controller falls back to the base profile image (see internal/controllers'
// image-pull-failure detection).
const ImagePullFallbackWarningMessage = "Votre environnement personnalisé a rencontré un problème. Nous vous connectons à une session de secours sécurisée. Vos fichiers dans `/home` restent accessibles."

type SessionStatus struct {
	Status                  string `json:"status"` // "ARRÊTÉE" | "EN COURS DE COMPILATION" | "DÉMARRÉE" | "Pending" | "Error"
	IP                      string `json:"ip,omitempty"`
	VncPort                 int    `json:"vncPort,omitempty"`
	VncToken                string `json:"vncToken,omitempty"`
	NodeName                string `json:"nodeName,omitempty"`
	ResourceTier            string `json:"resourceTier,omitempty"`
	LastActiveTime          string `json:"lastActiveTime,omitempty"`
	ImagePullFallbackActive bool   `json:"imagePullFallbackActive,omitempty"`
	WarningMessage          string `json:"warningMessage,omitempty"`
	PreemptionWarningTime   string `json:"preemptionWarningTime,omitempty"`
	PreemptionDeadline      string `json:"preemptionDeadline,omitempty"`
	InactivityWarningTime   string `json:"inactivityWarningTime,omitempty"`
	InactivityDeadline      string `json:"inactivityDeadline,omitempty"`
	AppliedPolicyHash       string `json:"appliedPolicyHash,omitempty"`
	PolicySyncedAt          string `json:"policySyncedAt,omitempty"`
	// FirstAgentHeartbeatTime is the RFC3339 timestamp of the current boot's
	// first successful guest-agent heartbeat (Chantier 4, KPI boot latency).
	// Cleared on every stop so the next start measures a fresh boot.
	FirstAgentHeartbeatTime string `json:"firstAgentHeartbeatTime,omitempty"`
	// StopReason records why the session was last stopped automatically (e.g.
	// "inactivity"). Set only by the sweeper; absent for a manual stop.
	StopReason string `json:"stopReason,omitempty"`
	// DesktopStack identifie la pile de bureau invité de la session
	// ("kasmvnc" ou "selkies") ; le proxy et l'API l'utilisent pour choisir
	// le protocole de console (Task 8/9).
	DesktopStack string `json:"desktopStack,omitempty"`
}

type VdiSession struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiSessionSpec `json:"spec"`
	Status            SessionStatus  `json:"status,omitempty"`
}

type VdiSessionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiSession `json:"items"`
}

// ==========================================
// 6. VdiBatchJob (Namespace-scoped)
// ==========================================

type VdiBatchJobSpec struct {
	User string `json:"user"`
	// Username is the sanitized, filesystem-safe name (Claims.Username()) used
	// for the NFS home export path. spec.user is the opaque OIDC sub claim and
	// is never usable as a path segment - same split as VdiSessionSpec.
	Username        string `json:"username,omitempty"`
	DisplayName     string `json:"displayName"`
	CustomImageName string `json:"customImageName"`
	// ProfileName selects the base VdiProfile whose spec.image boots when no
	// custom image is set (AD-3: the batch VMI boots the same disk artifact as
	// the interactive session).
	ProfileName string             `json:"profileName,omitempty"`
	Command     string             `json:"command"`
	Resources   ResourceAllocation `json:"resources"`
	PosixUID    *int64             `json:"posixUid,omitempty"`
	PosixGID    *int64             `json:"posixGid,omitempty"`
	ScheduledAt *metav1.Time       `json:"scheduledAt,omitempty"`
}

const BatchJobStatusScheduled = "Scheduled"

type BatchJobStatus struct {
	Status         string `json:"status"`                // "Pending" | "Scheduled" | "Running" | "Completed" | "Failed"
	ExecutionID    string `json:"executionId,omitempty"` // VMI UID
	IP             string `json:"ip,omitempty"`
	StartTime      string `json:"startTime,omitempty"`
	CompletionTime string `json:"completionTime,omitempty"`
	LogSummary     string `json:"logSummary,omitempty"`
	// ExitCode is the batch command's exit status, read back from the guest's
	// sentinel file in the NFS home (the guest is the only party that knows it;
	// a VMI phase only reports whether the domain shut down cleanly).
	ExitCode *int64 `json:"exitCode,omitempty"`
}

type VdiBatchJob struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiBatchJobSpec `json:"spec"`
	Status            BatchJobStatus  `json:"status,omitempty"`
}

type VdiBatchJobList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiBatchJob `json:"items"`
}

// ==========================================
// 7. VdiWorkloadCluster (Cluster-scoped)
// ==========================================

type VdiWorkloadClusterSpec struct {
	KubeconfigSecret string `json:"kubeconfigSecret"`
	// BackendURL is the full scheme+host+port at which the portal-backend is
	// reachable from guest agents running in this workload cluster (e.g.
	// "https://portal.example.com:8443"). Admin-set once at creation; never
	// rewritten by any controller. Empty means same-cluster default.
	BackendURL string `json:"backendURL,omitempty"`
}

type WorkloadClusterStatus struct {
	Status        string `json:"status"` // "Connected" | "Disconnected" | "Error"
	NodeCount     int    `json:"nodeCount"`
	LastConnected string `json:"lastConnected,omitempty"`
}

type VdiWorkloadCluster struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiWorkloadClusterSpec `json:"spec"`
	Status            WorkloadClusterStatus  `json:"status,omitempty"`
}

type VdiWorkloadClusterList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiWorkloadCluster `json:"items"`
}

// ==========================================
// 8. VdiSizeProfile (Cluster-scoped)
// ==========================================
//
// VdiSizeProfile is the *sizing* template for a T-shirt tier (CPU/RAM/GPU).
// It is deliberately distinct from VdiProfile, the *image* template: do not
// merge the two, and do not add GPO fields here (they belong to Story 7.5).
// Tiers are resolved server-side through ResolveTier (internal/api/size_profile.go)
// so the user portal never hard-codes a resource table.

type VdiSizeProfileSpec struct {
	DisplayName string `json:"displayName"`
	Description string `json:"description,omitempty"`
	// CPU is a Kubernetes quantity, e.g. "2" or "500m".
	CPU string `json:"cpu"`
	// RAM is a Kubernetes quantity, e.g. "4Gi".
	RAM string `json:"ram"`
	// GPU is a count as a string; "" or absent means none (matches
	// spec.resources.gpu today).
	GPU string `json:"gpu,omitempty"`
	// Order is the display order in the picker.
	Order int `json:"order,omitempty"`
	// EstimatedCostPerHour / CO2GramsPerHour are reserved for FR-20 (the
	// eco-budget nudge). Stored here but read only by the operator manager.
	EstimatedCostPerHour string `json:"estimatedCostPerHour,omitempty"`
	CO2GramsPerHour      string `json:"co2GramsPerHour,omitempty"`
}

type VdiSizeProfile struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiSizeProfileSpec `json:"spec"`
}

type VdiSizeProfileList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiSizeProfile `json:"items"`
}

// ==========================================
// 9. VdiTransferCase (Namespace-scoped)
// ==========================================

type VdiTransferCaseSpec struct {
	User      string `json:"user"`
	Direction string `json:"direction"` // "UPLOAD" | "DOWNLOAD"
	FileName  string `json:"fileName"`
	SubPath   string `json:"subPath"`
}

// TransferCaseStatus.State mirrors the exact French AC wording in
// epics.md#Story-5.4 so the ledger UI badges can match on it directly. Note:
// epics.md#Story-7.2 refers to the same pending-review concept as
// "PENDING_REVIEW"; Story 7.2 resolved that mismatch in favour of the French
// literals already baked into the CRD enum and stored resources, so
// "PENDING_REVIEW" is only ever planning-artifact wording, never a value.
type TransferCaseStatus struct {
	State         string `json:"state"` // "ANALYSE EN COURS" | "APPROUVÉ" | "ATTENTE VALIDATION" | "REJETÉ"
	SizeBytes     int64  `json:"sizeBytes,omitempty"`
	ScanSignature string `json:"scanSignature,omitempty"`
	// ReviewReason says *why the case was gated* for manual review - "size"
	// (above the profile's autoApproveMaxSizeBytes) or "pattern" (matched a
	// sensitive file-name pattern). It is set by the transfer pipeline, never
	// by an operator. Do not confuse it with ReviewDecisionReason below.
	ReviewReason string `json:"reviewReason,omitempty"`
	Message      string `json:"message,omitempty"`
	StartedAt    string `json:"startedAt,omitempty"`
	CompletedAt  string `json:"completedAt,omitempty"`
	// ReviewedBy / ReviewDecisionReason / ReviewedAt record the operator's
	// manual decision (Story 7.2). ReviewDecisionReason is the operator's own
	// free-text justification, mandatory on a rejection - the counterpart of
	// ReviewReason above, which is the machine-set gating cause.
	ReviewedBy           string `json:"reviewedBy,omitempty"`
	ReviewDecisionReason string `json:"reviewDecisionReason,omitempty"`
	ReviewedAt           string `json:"reviewedAt,omitempty"` // RFC3339
}

type VdiTransferCase struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              VdiTransferCaseSpec `json:"spec"`
	Status            TransferCaseStatus  `json:"status,omitempty"`
}

type VdiTransferCaseList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VdiTransferCase `json:"items"`
}
