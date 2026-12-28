package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/retry"

	"kube-vdi/backend/internal/controllers"
	"kube-vdi/backend/internal/desktop"
	"kube-vdi/backend/internal/metrics"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/gvr"
)

// agentCredentialSecretSuffix mirrors controllers.AgentCredentialSecretSuffix
// (the two packages intentionally don't share this as an import to avoid
// coupling the controller's reconcile-loop internals to the HTTP layer;
// SessionController.ensureAgentCredentialSecret is the source of truth for
// the actual Secret object, this constant just has to agree on its name).
const agentCredentialSecretSuffix = controllers.AgentCredentialSecretSuffix

// selkiesMasterSecretSuffix mirrors controllers.SelkiesMasterSecretSuffix
// (same rationale as agentCredentialSecretSuffix above): the controller owns
// the Secret object shape, this constant only has to agree on its name.
const selkiesMasterSecretSuffix = controllers.SelkiesMasterSecretSuffix

// agentTokenTTL is the lifetime of tokens minted by both the heartbeat
// endpoint's rotation and the recovery endpoint, chosen to comfortably cover
// a couple of missed 30s polls (Story 2.6, Task 3) before the guest agent
// must fall back to re-authenticating with its raw per-VM secret.
const agentTokenTTL = 100 * time.Second

var agentSecretGVR = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "secrets"}

// resolveAgentSecret returns the per-VM agent credential for the given
// session, dual-mode like every other handler in this package: the live
// Secret object (Story 2.6 Task 1) when DynamicClient is set, or the mock
// store's agentSecrets map otherwise.
func resolveAgentSecret(ctx context.Context, namespace, name string) (string, error) {
	if DynamicClient != nil {
		secret, err := DynamicClient.Resource(agentSecretGVR).Namespace(namespace).Get(ctx, name+agentCredentialSecretSuffix, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return "", errAgentSecretNotFound
			}
			return "", err
		}
		return controllers.SecretValue(*secret), nil
	}

	store.mu.RLock()
	defer store.mu.RUnlock()
	v, ok := store.agentSecrets[namespace+"/"+name]
	if !ok {
		return "", errAgentSecretNotFound
	}
	return v, nil
}

var errAgentSecretNotFound = &agentError{"agent credential secret not found"}

// resolveSelkiesMasterToken lit le secret maître de la session (live : Secret
// <name>-selkies-master ; mock : store.sessions[key]["selkiesMasterToken"]).
// Headless batch VMIs have no VdiSession master secret and get an empty
// token without error, mirroring resolveKasmConfig's batch fallback.
func resolveSelkiesMasterToken(ctx context.Context, namespace, name string) (string, error) {
	if DynamicClient != nil {
		secret, err := DynamicClient.Resource(agentSecretGVR).Namespace(namespace).Get(ctx, name+selkiesMasterSecretSuffix, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				if isBatchJob(ctx, namespace, name) {
					return "", nil
				}
				return "", errAgentSecretNotFound
			}
			return "", err
		}
		return controllers.SecretValue(*secret), nil
	}

	store.mu.RLock()
	sess, ok := store.sessions[namespace+"/"+name]
	var token string
	if ok {
		token, _ = sess["selkiesMasterToken"].(string)
	}
	store.mu.RUnlock()
	if !ok {
		if isBatchJob(ctx, namespace, name) {
			return "", nil
		}
		return "", errAgentSecretNotFound
	}
	return token, nil
}

// defaultKasmResolution is the only resolution VdiSession currently supports
// (session_controller.go's ReconcileSession hardcodes the same value before
// this story - AD-4 only changes how it reaches the guest, not its source).
const defaultKasmResolution = "1920x1080"

// KasmConfig is the desired KasmVNC identity/credential state delivered to
// the guest agent over the heartbeat leg (AD-4, Story 9.3): the agent applies
// it continuously instead of relying on a one-shot cloud-init runcmd.
type KasmConfig struct {
	PosixUID    int64  `json:"posixUid"`
	PosixGID    int64  `json:"posixGid"`
	VncPassword string `json:"vncPassword"`
	Resolution  string `json:"resolution"`
}

// isBatchJob reports whether namespace/name identifies a VdiBatchJob rather
// than a VdiSession. Headless batch VMIs run the same kube-vdi-agent binary
// and heartbeat leg as desktop sessions (AD-2), but have no VdiSession to
// poll: without this check, resolveSessionPolicy/resolveKasmConfig's
// session Get 404s on every one of the agent's 30s polls for the job's
// entire runtime.
func isBatchJob(ctx context.Context, namespace, name string) bool {
	if DynamicClient != nil {
		_, err := DynamicClient.Resource(controllers.BatchJobGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		return err == nil
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	_, ok := store.batchJobs[namespace+"/"+name]
	return ok
}

// resolveKasmConfig resolves the desired KasmVNC config (Story 9.3, AC3) for
// the session, mirroring resolveSessionPolicy's dual-mode shape. UID/GID
// default to 1000 when unset, matching session_controller.go's own default
// (ReconcileSession, spec.posixUid/posixGid).
func resolveKasmConfig(ctx context.Context, namespace, name string) (KasmConfig, error) {
	if DynamicClient != nil {
		session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) && isBatchJob(ctx, namespace, name) {
				// Headless batch VMIs have no KasmVNC to configure and never
				// wire ApplyKasmConfig (cmd/kube-vdi-agent/main.go) - this
				// default is never actually applied on the guest, it just
				// keeps the heartbeat from failing.
				return KasmConfig{PosixUID: 1000, PosixGID: 1000, Resolution: defaultKasmResolution}, nil
			}
			return KasmConfig{}, err
		}
		uid, foundUID, _ := unstructured.NestedInt64(session.Object, "spec", "posixUid")
		if !foundUID {
			uid = 1000
		}
		gid, foundGID, _ := unstructured.NestedInt64(session.Object, "spec", "posixGid")
		if !foundGID {
			gid = 1000
		}
		vncToken, _, _ := unstructured.NestedString(session.Object, "status", "vncToken")
		return KasmConfig{PosixUID: uid, PosixGID: gid, VncPassword: vncToken, Resolution: defaultKasmResolution}, nil
	}

	store.mu.RLock()
	sess, ok := store.sessions[namespace+"/"+name]
	store.mu.RUnlock()
	if !ok {
		if isBatchJob(ctx, namespace, name) {
			return KasmConfig{PosixUID: 1000, PosixGID: 1000, Resolution: defaultKasmResolution}, nil
		}
		return KasmConfig{}, errAgentSecretNotFound
	}
	uid := int64(1000)
	if v, ok := sess["posixUid"].(int64); ok {
		uid = v
	}
	gid := int64(1000)
	if v, ok := sess["posixGid"].(int64); ok {
		gid = v
	}
	vncToken, _ := sess["vncToken"].(string)
	return KasmConfig{PosixUID: uid, PosixGID: gid, VncPassword: vncToken, Resolution: defaultKasmResolution}, nil
}

// recordFirstAgentHeartbeat is a best-effort observation of the KPI SPEC
// boot-latency signal (Chantier 4): the elapsed time between the VMI's
// creation and the guest agent's first successful heartbeat. It must never
// fail the heartbeat itself, so every error here is swallowed.
//
// The guard on status.firstAgentHeartbeatTime being unset ensures the metric
// is observed exactly once per boot - session_controller.go's ReconcileSession
// clears the field on every stop, so the next start gets a fresh guard.
//
// In mock mode (DynamicClient == nil) there is no VMI object to read a
// creation timestamp from, so the field is written without an observation.
func recordFirstAgentHeartbeat(ctx context.Context, namespace, name string) {
	now := time.Now().UTC()

	if DynamicClient == nil {
		// The mock store is a flat map per session - status is a plain
		// string value, never a nested map - so the marker lives as its
		// own top-level key, mirroring recordAppliedPolicyHash below.
		store.mu.Lock()
		defer store.mu.Unlock()
		sess, ok := store.sessions[namespace+"/"+name]
		if !ok {
			return
		}
		if existing, _ := sess["firstAgentHeartbeatTime"].(string); existing != "" {
			return
		}
		sess["firstAgentHeartbeatTime"] = now.Format(time.RFC3339)
		return
	}

	// wroteField distinguishes "this call recorded the boot" from "the boot
	// was already recorded (by a previous call or the other replica)":
	// RetryOnConflict re-runs the closure on a stale resourceVersion, and
	// observing inside it would multiply samples per conflict.
	wroteField := false
	var profile string
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		profile, _, _ = unstructured.NestedString(session.Object, "spec", "profileName")
		existing, _, _ := unstructured.NestedString(session.Object, "status", "firstAgentHeartbeatTime")
		if existing != "" {
			return nil
		}
		if err := unstructured.SetNestedField(session.Object, now.Format(time.RFC3339), "status", "firstAgentHeartbeatTime"); err != nil {
			return err
		}
		_, err = DynamicClient.Resource(gvr.Session).Namespace(namespace).UpdateStatus(ctx, session, metav1.UpdateOptions{})
		if err == nil {
			wroteField = true
		}
		return err
	})
	if err != nil {
		slog.Warn("Failed to record first agent heartbeat (boot latency KPI)", "namespace", namespace, "name", name, "error", err)
		return
	}
	if !wroteField {
		// Already recorded - a duplicate write would have conflicted, and
		// re-observing here would double-count the same boot.
		return
	}

	// Observe only after the status write succeeded. The VMI's creation
	// timestamp is read in a fresh Get: it is outside the retried closure,
	// so a conflict retry can never re-observe the latency.
	if vmi, vmiErr := DynamicClient.Resource(gvr.Vmi).Namespace(namespace).Get(ctx, name, metav1.GetOptions{}); vmiErr == nil {
		if created := vmi.GetCreationTimestamp(); !created.IsZero() {
			metrics.ObserveSessionBootLatency(profile, now.Sub(created.Time).Seconds())
		}
	}
}

type agentError struct{ msg string }

func (e *agentError) Error() string { return e.msg }

// resolveSessionPolicy resolves the operator-configured (GPO) policy for the
// session's profile (Story 2.6 AC1; Story 7.5 AC2's image -> global -> default
// chain), alongside the policy's stable content hash (Story 7.5 AC3 - the
// value HandleAgentHeartbeat pushes to the agent). A single resolution feeds
// every session option and the policy hash.
func resolveSessionPolicy(ctx context.Context, namespace, name string) (EffectivePolicy, string, error) {
	var profileName string

	if DynamicClient != nil {
		session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) || !isBatchJob(ctx, namespace, name) {
				return EffectivePolicy{}, "", err
			}
			// Headless batch VMIs have no VdiSession and thus no
			// profile-specific override to look up - ResolveEffectivePolicy
			// below still resolves the global default with an empty
			// profileName.
		} else {
			profileName, _, _ = unstructured.NestedString(session.Object, "spec", "profileName")
		}
	} else {
		store.mu.RLock()
		sess, ok := store.sessions[namespace+"/"+name]
		store.mu.RUnlock()
		if !ok {
			if !isBatchJob(ctx, namespace, name) {
				return EffectivePolicy{}, "", errAgentSecretNotFound
			}
		} else {
			profileName, _ = sess["profileName"].(string)
		}
	}

	policy, hash, err := ResolveEffectivePolicy(ctx, profileName)
	if err != nil {
		return EffectivePolicy{}, "", err
	}
	return policy, hash, nil
}

// appliedPolicyHashPattern matches hashPolicy's SHA-256 hex digest shape.
// The reported hash comes from a heartbeat request body sent by a guest VM,
// which is not a trusted principal (Story 7.5, Task 3) - anything not
// shaped like a hash we produced ourselves is discarded rather than stored.
var appliedPolicyHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// recordAppliedPolicyHash persists the agent-reported "policy applied"
// acknowledgement onto VdiSession.status (Story 7.5 AC3/AC4), but only when
// it actually changed - with 30s polling per VM this is the difference
// between zero and thousands of etcd writes per hour. An invalid shape, an
// empty report, or a report matching what is already stored is a silent
// no-op: this must never fail the heartbeat itself (AC3).
func recordAppliedPolicyHash(ctx context.Context, namespace, name, reportedHash string) {
	if !appliedPolicyHashPattern.MatchString(reportedHash) {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)

	if DynamicClient != nil {
		_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
			session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			current, _, _ := unstructured.NestedString(session.Object, "status", "appliedPolicyHash")
			if current == reportedHash {
				return nil
			}
			if err := unstructured.SetNestedField(session.Object, reportedHash, "status", "appliedPolicyHash"); err != nil {
				return err
			}
			if err := unstructured.SetNestedField(session.Object, now, "status", "policySyncedAt"); err != nil {
				return err
			}
			_, err = DynamicClient.Resource(gvr.Session).Namespace(namespace).UpdateStatus(ctx, session, metav1.UpdateOptions{})
			return err
		})
		return
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	sess, ok := store.sessions[namespace+"/"+name]
	if !ok {
		return
	}
	current, _ := sess["appliedPolicyHash"].(string)
	if current == reportedHash {
		return
	}
	sess["appliedPolicyHash"] = reportedHash
	sess["policySyncedAt"] = now
}

func bearerToken(c *gin.Context) (string, bool) {
	header := c.GetHeader("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return "", false
	}
	token := strings.TrimPrefix(header, prefix)
	if token == "" {
		return "", false
	}
	return token, true
}

func unauthorizedAgent(c *gin.Context) {
	c.JSON(http.StatusUnauthorized, gin.H{
		"error": gin.H{
			"code":    "AGENT_UNAUTHORIZED",
			"message": "Invalid or expired agent credential.",
		},
	})
}

// HandleAgentHeartbeat handles POST /api/v1/internal/agent/heartbeat: the
// per-VM kube-vdi-agent's outbound poll (Story 2.6, AC1/AC2/AC3). Unlike the
// neighboring internal/tunnel/* routes (trusted by network position because
// only the one-per-cluster workload-agent calls them), this endpoint is
// called by mutually-untrusted guest VMs and so requires the caller to prove
// possession of that specific VM's own agent credential.
func HandleAgentHeartbeat(c *gin.Context) {
	token, ok := bearerToken(c)
	if !ok {
		unauthorizedAgent(c)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	namespace, name, secret, err := security.ValidateAgentToken(token, func(ns, sessionName string) (string, error) {
		return resolveAgentSecret(ctx, ns, sessionName)
	})
	if err != nil {
		unauthorizedAgent(c)
		return
	}

	recordFirstAgentHeartbeat(ctx, namespace, name)

	policy, policyHash, err := resolveSessionPolicy(ctx, namespace, name)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "INTERNAL_ERROR",
				"message": "Failed to resolve session policy: " + err.Error(),
			},
		})
		return
	}
	clipboardEnabled := policy.ClipboardEnabled

	// The agent reports the hash of the policy it last successfully applied
	// in an optional request body (Story 7.5 AC3), plus best-effort in-VM
	// trace events (SNDS §7 phase 2, issue #23). Older agents send no body
	// at all, and a malformed or unknown-field body must never fail the
	// heartbeat - an agent that cannot heartbeat loses its token and falls
	// into recovery - so decode errors are silently ignored here. The 64KiB
	// cap bounds memory/CPU per heartbeat, NOT a full batch: 100 forged
	// events with 512-char text fields exceed it (~360KiB worst case), so an
	// over-long body fails json.Unmarshal and the whole body — including
	// appliedPolicyHash — is ignored. Guest agents must keep batches within
	// the documented limits (see docs/audit-in-vm.md); the cap only
	// guarantees the backend never buffers unbounded input.
	var reportedPolicy struct {
		AppliedPolicyHash string          `json:"appliedPolicyHash"`
		Events            json.RawMessage `json:"events"`
	}
	if c.Request.Body != nil {
		if raw, readErr := io.ReadAll(io.LimitReader(c.Request.Body, 65536)); readErr == nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, &reportedPolicy)
		}
	}
	if reportedPolicy.AppliedPolicyHash != "" {
		recordAppliedPolicyHash(ctx, namespace, name, reportedPolicy.AppliedPolicyHash)
	}

	// In-VM traces are untrusted guest input: validate strictly, log what
	// survives, and never let them affect the heartbeat outcome.
	// resolveAgentUserID costs a VdiSession GET per heartbeat, so it is only
	// resolved when the agent actually sent candidate events — the empty
	// heartbeat (the quasi-systematic case: clipboard/exec are sporadic)
	// skips both lookup and validation with identical observable behavior
	// (ValidateInVmEvents on empty input returns no events, no drops).
	if hasCandidateInVmEvents(reportedPolicy.Events) {
		valid, dropped := ValidateInVmEvents(reportedPolicy.Events, namespace, name, resolveAgentUserID(ctx, namespace, name), time.Now())
		if dropped > 0 {
			slog.Warn("in_vm_event: dropped invalid guest events", "namespace", namespace, "name", name, "dropped", dropped)
		}
		for _, v := range valid {
			logInVmEvent(v)
		}
	}

	kasmConfig, err := resolveKasmConfig(ctx, namespace, name)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "INTERNAL_ERROR",
				"message": "Failed to resolve KasmVNC config: " + err.Error(),
			},
		})
		return
	}

	// The Selkies master token is delivered only over this agent-authenticated
	// heartbeat channel; never log it, never expose it in status or any
	// frontend-facing response. Empty for kasmvnc and batch jobs.
	selkiesMasterToken := ""
	if desktop.Current() == desktop.StackSelkies {
		selkiesMasterToken, err = resolveSelkiesMasterToken(ctx, namespace, name)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{
					"code":    "INTERNAL_ERROR",
					"message": "Failed to resolve Selkies master token.",
				},
			})
			return
		}
	}

	rotated, err := security.IssueAgentToken(namespace, name, secret, agentTokenTTL)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "AGENT_TOKEN_ISSUE_FAILED",
				"message": "Failed to rotate agent credential.",
			},
		})
		return
	}
	c.Header("X-Agent-Token", rotated)

	// CAP-25: gitAccess is always present, active:false when there is no
	// live grant (never granted, revoked, or expired) - this is what lets
	// the guest agent tell "nothing to do" apart from "erase the cached
	// credential" (internal/agent/gitcred). The token here is the only
	// secret this handler adds to a response that already carries
	// vncPassword over the same per-VM-authenticated channel.
	// Cache-Control: no-store unconditionally (review fix): the response
	// carries vncPassword even when no grant is active, and a conditional
	// header's mere presence would otherwise signal grant existence.
	c.Header("Cache-Control", "no-store")
	gitAccess := gin.H{"active": false}
	if grant, ok := security.GitCredentials.Deliver(namespace, name); ok {
		gitAccess = gin.H{
			"active":    true,
			"username":  grant.Username,
			"token":     grant.Token(),
			"expiresAt": grant.ExpiresAt.UTC().Format(time.RFC3339),
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"clipboardEnabled": clipboardEnabled,
			"sessionOptions": gin.H{
				"printingEnabled":   policy.PrintingEnabled,
				"microphoneEnabled": policy.MicrophoneEnabled,
				"webcamEnabled":     policy.WebcamEnabled,
				"audioEnabled":      policy.AudioEnabled,
				"recordingEnabled":  policy.RecordingEnabled,
			},
			"posixUid":           kasmConfig.PosixUID,
			"posixGid":           kasmConfig.PosixGID,
			"vncPassword":        kasmConfig.VncPassword,
			"resolution":         kasmConfig.Resolution,
			"policyHash":         policyHash,
			"gitAccess":          gitAccess,
			"desktopStack":       desktop.Current(),
			"selkiesMasterToken": selkiesMasterToken,
		},
	})
}

// AgentTokenRequest is the recovery-path payload for POST
// /api/v1/internal/agent/token: the guest agent presents its raw per-VM
// secret (not a JWT) after missing enough heartbeats that its last-issued
// token expired.
type AgentTokenRequest struct {
	Namespace string `json:"namespace" binding:"required"`
	Name      string `json:"name" binding:"required"`
	Secret    string `json:"secret" binding:"required"`
}

// HandleAgentToken handles POST /api/v1/internal/agent/token (Story 2.6,
// AC3 recovery path). Compares the presented secret against the session's
// stored agent credential in constant time and, on a match, mints a fresh
// short-lived JWT identical in shape to the ones HandleAgentHeartbeat
// rotates. On mismatch, returns a generic 401 (mirrors ErrInvalidTunnelToken's
// non-leaking error handling) so callers can't distinguish "wrong secret"
// from "unknown session".
func HandleAgentToken(c *gin.Context) {
	var req AgentTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": gin.H{
				"code":    "INVALID_REQUEST",
				"message": "namespace, name, and secret are required.",
			},
		})
		return
	}

	if !isValidK8sName(req.Namespace) || !isValidK8sName(req.Name) {
		unauthorizedAgent(c)
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	stored, err := resolveAgentSecret(ctx, req.Namespace, req.Name)

	storedVal := stored
	if err != nil || storedVal == "" {
		storedVal = "dummy-dummy-dummy-dummy-dummy-du"
	}

	hStored := sha256.Sum256([]byte(storedVal))
	hPresented := sha256.Sum256([]byte(req.Secret))

	matched := subtle.ConstantTimeCompare(hStored[:], hPresented[:]) == 1

	if err != nil || stored == "" || req.Secret == "" || !matched {
		unauthorizedAgent(c)
		return
	}

	token, err := security.IssueAgentToken(req.Namespace, req.Name, stored, agentTokenTTL)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{
				"code":    "AGENT_TOKEN_ISSUE_FAILED",
				"message": "Failed to issue agent credential.",
			},
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"token": token,
		},
	})
}

// agentBinaryServePath is where the Dockerfile copies the compiled
// cmd/kube-vdi-agent binary into the portal-backend runtime image. Serving it
// from the backend itself avoids standing up a dedicated download service and
// its own NetworkPolicy: the per-namespace zero-trust policy already allows
// guest VM egress to portal-backend (k8s.go's EnsureNamespace).
const agentBinaryServePath = "/agent-binaries/kube-vdi-agent"

// HandleAgentBinaryDownload serves the kube-vdi-agent binary fetched by
// cloud-init's runcmd (session_controller.go's buildCloudInitUserData) on
// first VM boot. Deliberately unauthenticated: the guest has no per-VM
// credential yet at this point in the boot sequence (Task 3's token exchange
// happens after the agent starts), unlike the heartbeat/token routes above.
func HandleAgentBinaryDownload(c *gin.Context) {
	c.FileAttachment(agentBinaryServePath, "kube-vdi-agent")
}
