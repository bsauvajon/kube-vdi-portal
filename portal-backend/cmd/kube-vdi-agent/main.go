// kube-vdi-agent is the per-VM guest daemon specified by Story 2.6 and
// packaged by Story 9.1. Its first leg is an outbound-only heartbeat/GPO
// poll against the portal backend, authenticated with the per-VM secret
// cloud-init projects into /etc/vdi/agent.env (the unit's EnvironmentFile).
// It makes no Kubernetes API calls
// and holds no inbound listener for this leg.
//
// Story 9.2 adds a second, independent leg: a passive stdout/stderr log
// listener for headless batch VMIs (internal/agent/logstream), started as
// its own goroutine and gated on batch mode — it is never multiplexed with
// the heartbeat leg (AD-2).
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"kube-vdi/backend/internal/agent/activity"
	"kube-vdi/backend/internal/agent/audit"
	"kube-vdi/backend/internal/agent/clipboard"
	"kube-vdi/backend/internal/agent/gitcred"
	"kube-vdi/backend/internal/agent/heartbeat"
	"kube-vdi/backend/internal/agent/kasmconfig"
	"kube-vdi/backend/internal/agent/logstream"
	"kube-vdi/backend/internal/agent/selkiesconfig"
	"kube-vdi/backend/internal/desktop"
	"kube-vdi/backend/internal/desktop/selkies"
)

// defaultAPIBase is the fallback when cloud-init did not project VDI_API_BASE.
// The agent runs inside a guest VM in a vdi-<hash> namespace, whose DNS search
// list never contains the backend's namespace, so the bare Service name would
// not resolve - this has to be the full FQDN. Kept in sync with
// internal/controllers/session_controller.go's constant of the same name.
const defaultAPIBase = "http://portal-backend.kube-vdi.svc.cluster.local:8080"

// defaultBatchLogPath is where the headless batch entrypoint (Story 4.1) is
// expected to redirect the batch process's combined stdout/stderr.
const defaultBatchLogPath = "/var/log/vdi-batch/output.log"
const defaultKasmResolution = "1920x1080"

// applySelkiesConfig is the seam over selkiesconfig.Apply, so a test can
// observe the Config the binary actually hands to the Selkies leg (chantier 1
// review M2) without touching /etc or a real getent.
var applySelkiesConfig = selkiesconfig.Apply

// Config is the agent's full runtime configuration: the heartbeat leg (always
// on), the activity-tracking leg (desktop VMIs only, Story 6.1), plus the
// optional log-listener leg (batch/headless VMIs only).
type Config struct {
	Heartbeat           heartbeat.Config
	Activity            activity.Config
	BootstrapKasmConfig *heartbeat.KasmConfig

	BatchMode bool
	Stack     string
	LogAddr   string
	LogPath   string

	// AuditReceiver is the Selkies audit webhook receiver, wired only on the
	// selkies desktop stack. Started as its own goroutine in run().
	AuditReceiver *selkiesconfig.Receiver
}

// posixIdentity is a minimal mutex-guarded (uid, gid) pair holder: the
// heartbeat loop is sequential, but ownership of the git-credential file
// must never be observed torn across the ApplyKasmConfig/ApplyGitAccess
// hand-off (CAP-25 review fix). Falls back to (1000, 1000) - the same
// bootstrap default as every other identity in this file - until the first
// successful apply.
type posixIdentity struct {
	mu  sync.Mutex
	uid int64
	gid int64
}

func (a *posixIdentity) Store(uid, gid int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.uid, a.gid = uid, gid
}

func (a *posixIdentity) Load() (int64, int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.uid == 0 || a.gid == 0 {
		return 1000, 1000
	}
	return a.uid, a.gid
}

func main() {
	// CAP-25: git invokes this same binary as its credential helper
	// (git-credential-vdi, a 3-line wrapper dropped by cloud-init - see
	// session_controller.go's buildCloudInitUserData), never the heartbeat
	// loop below. This dispatch must run before loadConfig/signal setup:
	// git expects a short-lived process that answers on stdout and exits,
	// not a long-running daemon.
	if len(os.Args) > 1 && os.Args[1] == "git-credential" {
		os.Exit(runGitCredentialHelper(os.Args[2:], os.Stdin, os.Stdout))
	}

	cfg, err := loadConfig()
	if err != nil {
		slog.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	run(ctx, cfg)
}

// runGitCredentialHelper implements git's credential-helper protocol
// (git-credential(1)) via internal/agent/gitcred: "get" prints
// username=/password= from the cached tmpfs credential, "erase" deletes it,
// "store" is a no-op. A missing verb is a silent success (exit 0, no
// output) - git invokes helpers speculatively and a nonzero exit here would
// abort the git operation entirely, not just fall through to the next
// configured helper.
func runGitCredentialHelper(args []string, in io.Reader, out io.Writer) int {
	if len(args) < 1 {
		return 0
	}
	if err := gitcred.Helper(args[0], gitcred.DefaultDir, in, out); err != nil {
		slog.Error("git-credential helper failed", "verb", args[0], "error", err)
		return 1
	}
	return 0
}

// run starts every leg of the agent and blocks until ctx is cancelled.
func run(ctx context.Context, cfg Config) {
	// Selkies bootstrap carries no secret (the master token only arrives on a
	// successful heartbeat): the first config application happens then, so
	// the cloud-init-time bootstrap apply is skipped for that stack.
	if cfg.Stack != desktop.StackSelkies && cfg.BootstrapKasmConfig != nil && cfg.Heartbeat.ApplyKasmConfig != nil {
		if err := cfg.Heartbeat.ApplyKasmConfig(*cfg.BootstrapKasmConfig); err != nil {
			slog.Error("failed to apply initial KasmVNC config", "error", err)
		}
	}

	// POC Selkies: once the first heartbeat has delivered the master token
	// and ApplyKasmConfig succeeded, supervise the session recording with a
	// single goroutine for the lifetime of run (cancelled on SIGTERM →
	// StopRecording). The master token is used only by the HTTP client and
	// never logged.
	var recorderWG sync.WaitGroup
	if !cfg.BatchMode && cfg.Stack == desktop.StackSelkies && cfg.Heartbeat.ApplyKasmConfig != nil {
		baseApply := cfg.Heartbeat.ApplyKasmConfig
		name := cfg.Heartbeat.Name
		subfolder := "/api/v1/vdi-sessions/" + name + "/vnc"
		var recorderOnce sync.Once
		cfg.Heartbeat.ApplyKasmConfig = func(kc heartbeat.KasmConfig) error {
			// Avant un restart de Selkies déclenché par un changement de config,
			// demander l'arrêt de l'enregistrement via l'API : Selkies n'émet
			// recording.stop que sur DELETE /api/recording, pas sur SIGTERM.
			selkiesconfig.StopRecordingBeforeRestart = func(sc selkiesconfig.Config) error {
				c := &selkies.Client{
					Origin:      "https://127.0.0.1:6901",
					Subfolder:   sc.Subfolder,
					MasterToken: sc.MasterToken,
					HTTP: &http.Client{
						Timeout:   5 * time.Second,
						Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // loopback Selkies self-signed cert
					},
				}
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				return c.StopRecording(ctx)
			}
			if err := baseApply(kc); err != nil {
				return err
			}
			recorderOnce.Do(func() {
				rc := &selkiesconfig.Recorder{
					Client: &selkies.Client{
						Origin:      "https://127.0.0.1:6901",
						Subfolder:   subfolder,
						MasterToken: kc.SelkiesMasterToken,
						HTTP: &http.Client{
							Timeout:   10 * time.Second,
							Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // loopback Selkies self-signed cert
						},
					},
					Dir:     "/var/lib/vdi/recordings",
					Session: name,
				}
				recorderWG.Add(1)
				go func() {
					defer recorderWG.Done()
					_ = rc.Run(ctx)
				}()
			})
			return nil
		}
	}

	if cfg.BatchMode {
		go func() {
			if err := logstream.Serve(ctx, logstream.Config{Addr: cfg.LogAddr, LogPath: cfg.LogPath}); err != nil && ctx.Err() == nil {
				slog.Error("logstream listener failed", "error", err)
			}
		}()
	} else {
		// Story 6.1 AC1: the activity-tracking leg runs on desktop VMIs only;
		// headless batch VMIs have no interactive user and must not emit
		// idle-tracking heartbeats.
		go activity.Run(ctx, cfg.Activity)
	}

	// Selkies audit webhook receiver: a separate loopback-only leg feeding
	// the heartbeat's EventsSource buffer (desktop selkies stack only).
	if cfg.AuditReceiver != nil {
		go func() {
			if err := cfg.AuditReceiver.Serve(ctx); err != nil && ctx.Err() == nil {
				slog.Error("selkies audit receiver failed", "error", err)
			}
		}()
	}

	heartbeat.Run(ctx, cfg.Heartbeat)
	// Wait for the recorder's best-effort StopRecording (5s timeout) to finish
	// before main exits, so a SIGTERM does not cut the final DELETE short.
	recorderWG.Wait()
}

// loadConfig reads the identity/credential cloud-init projects into
// /etc/vdi/agent.env (session_controller.go's buildCloudInitUserData), loaded
// via the systemd unit's EnvironmentFile=/etc/vdi/agent.env, plus the backend
// base URL and, for headless batch VMIs, the log-listener leg's settings.
func loadConfig() (Config, error) {
	namespace := os.Getenv("VDI_SESSION_NAMESPACE")
	name := os.Getenv("VDI_SESSION_NAME")
	secret := os.Getenv("AGENT_SECRET")
	userID := os.Getenv("VDI_USER_ID")
	batchMode := os.Getenv("VDI_BATCH_MODE") == "true"
	// Desktop stack selection: Selkies is the default, only an exact
	// "kasmvnc" selects the KasmVNC rollback stack.
	stack := desktop.Current()
	// VDI_USERNAME is the sanitized, filesystem-safe name (session_controller.
	// go's Username()-derived value) the guest account is created under.
	// Chantier 1: on the Selkies stack it is mandatory - the account is named
	// <username> and there is no fallback. The kasm-user fallback is reserved
	// for the KasmVNC path (the account the kasmconfig leg remaps) and legacy
	// sessions whose cloud-init predates this field.
	//
	// Chantier 1 re-review (C7): on the KasmVNC stack the backend creates NO
	// named account (buildCloudInitUserData gates it on the Selkies stack so
	// kasmconfig's ensure-account/remap never collides with it), yet
	// VDI_USERNAME is still projected. It is therefore the HOME identity
	// there (kasm-user is remapped to /home/<username>), never the account to
	// run things as - see detectAccount below.
	username := os.Getenv("VDI_USERNAME")
	if username == "" && stack != desktop.StackSelkies {
		username = "kasm-user"
	}
	// detectAccount is the account the desktop actually runs as, i.e. the one
	// the activity detectors must `sudo -u` (and whose processes they look
	// at). Selkies: the named guest account (vdi-desktop.service is
	// User=<username>). KasmVNC: kasm-user, because kasmvnc.service is
	// User=kasm-user and no <username> account exists on the guest at all -
	// probing VDI_USERNAME there would silently disable the terminal signal.
	detectAccount := username
	if stack != desktop.StackSelkies {
		detectAccount = "kasm-user"
	}
	// VDI_VNC_TOKEN is status.vncToken (session_controller.go), the value the
	// backend's VNC reverse-proxy always sends as Basic Auth. Without it, the
	// bootstrap KasmVNC password below would be AGENT_SECRET (a different,
	// heartbeat-only credential) until the first successful heartbeat
	// overwrites it, causing a 401 race window on every fresh session.
	// Falls back to AGENT_SECRET for sessions whose cloud-init predates this
	// field.
	vncToken := os.Getenv("VDI_VNC_TOKEN")
	if vncToken == "" {
		vncToken = secret
	}

	var missing []string
	if namespace == "" {
		missing = append(missing, "VDI_SESSION_NAMESPACE")
	}
	if name == "" {
		missing = append(missing, "VDI_SESSION_NAME")
	}
	if secret == "" {
		missing = append(missing, "AGENT_SECRET")
	}
	// Story 6.1 AC4: the activity leg needs the raw userId for X-User-Id, so
	// require it on desktop VMIs. Batch VMIs run no activity leg and don't
	// need it.
	if userID == "" && !batchMode {
		missing = append(missing, "VDI_USER_ID")
	}
	// Chantier 1: the Selkies stack needs VDI_USERNAME to name the guest
	// account and verify its identity - a legacy session without the account
	// must fail explicitly rather than fall back to kasm-user.
	if username == "" && !batchMode && stack == desktop.StackSelkies {
		missing = append(missing, "VDI_USERNAME")
	}
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("required environment variables are missing: %s", strings.Join(missing, ", "))
	}

	apiBase := os.Getenv("VDI_API_BASE")
	if apiBase == "" {
		apiBase = defaultAPIBase
	}

	// CAP-25 review fix: the git-credential helper only answers for these
	// forge hosts (plus protocol=https, enforced unconditionally). Empty by
	// default = fail-closed: git always falls through to its other helpers.
	// Comma-separated, compared case-insensitively.
	if raw := os.Getenv("VDI_GIT_CREDENTIAL_HOSTS"); raw != "" {
		for _, h := range strings.Split(raw, ",") {
			if h = strings.TrimSpace(h); h != "" {
				gitcred.AllowedGitHosts = append(gitcred.AllowedGitHosts, strings.ToLower(h))
			}
		}
	}

	// VDI_INSECURE_TLS opts out of certificate verification against apiBase.
	// It exists for self-signed-cert dev/sandbox deployments (session_
	// controller.go only sets it when the operator's AGENT_INSECURE_TLS env
	// var is on); real deployments leave it unset and get the default,
	// verifying client.
	var httpClient *http.Client
	if os.Getenv("VDI_INSECURE_TLS") == "true" {
		httpClient = &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
	}

	cfg := Config{
		Heartbeat: heartbeat.Config{
			APIBase:   apiBase,
			Namespace: namespace,
			Name:      name,
			Secret:    secret,
			Client:    httpClient,
		},
		Activity: activity.Config{
			APIBase:     apiBase,
			UserID:      userID,
			Name:        name,
			Username:    username,
			SudoAccount: detectAccount,
			Client:      httpClient,
		},
		Stack: stack,
	}

	// Story 9.1 AC4/Story 6.1: the KasmVNC leg only makes sense on a desktop
	// VMI - a headless batch VMI has no KasmVNC to configure. HomeDir is
	// derived from VDI_USERNAME rather than carried on the heartbeat payload,
	// matching session_controller.go's own "/home/<username>" construction
	// (AD-4, Story 9.3).
	if !batchMode {
		homeDir := "/home/" + username
		bootstrapKasmConfig := heartbeat.KasmConfig{
			PosixUID:    1000,
			PosixGID:    1000,
			Resolution:  defaultKasmResolution,
			VncPassword: vncToken,
		}
		// appliedPosixIdentity remembers the UID/GID actually applied by the
		// most recent ApplyKasmConfig (CAP-25 review fix): ApplyGitAccess
		// fires during the SAME poll cycle and needs the same identity for
		// /run/vdi ownership, but heartbeat.GitAccess carries no posix
		// identity of its own. Race-free against tests regardless of the
		// sequential heartbeat loop.
		appliedPosixIdentity := &posixIdentity{}
		if stack == desktop.StackSelkies {
			subfolder := "/api/v1/vdi-sessions/" + name + "/vnc"
			// La politique clipboard passe par ApplyKasmConfig (hash unique).
			cfg.Heartbeat.ApplyClipboard = nil
			cfg.Heartbeat.ApplyKasmConfig = func(kc heartbeat.KasmConfig) error {
				if kc.PosixUID == 0 {
					kc.PosixUID = bootstrapKasmConfig.PosixUID
				}
				if kc.PosixGID == 0 {
					kc.PosixGID = bootstrapKasmConfig.PosixGID
				}
				if strings.TrimSpace(kc.Resolution) == "" {
					kc.Resolution = bootstrapKasmConfig.Resolution
				}
				// Aucun apply tant que le heartbeat n'a pas livré le master
				// token (bootstrap cloud-init sans secret).
				if strings.TrimSpace(kc.SelkiesMasterToken) == "" {
					return fmt.Errorf("selkies: waiting for master token from heartbeat")
				}
				appliedPosixIdentity.Store(kc.PosixUID, kc.PosixGID)
				return applySelkiesConfig(selkiesconfig.Config{
					PosixUID:          kc.PosixUID,
					PosixGID:          kc.PosixGID,
					Username:          username,
					Resolution:        kc.Resolution,
					MasterToken:       kc.SelkiesMasterToken,
					ClipboardEnabled:  kc.ClipboardEnabled,
					PrintingEnabled:   kc.PrintingEnabled,
					MicrophoneEnabled: kc.MicrophoneEnabled,
					WebcamEnabled:     kc.WebcamEnabled,
					AudioEnabled:      kc.AudioEnabled,
					Subfolder:         subfolder,
					HomeDir:           homeDir,
					SessionName:       name,
				})
			}
		} else {
			cfg.Heartbeat.ApplyKasmConfig = func(kc heartbeat.KasmConfig) error {
				if kc.PosixUID == 0 {
					kc.PosixUID = bootstrapKasmConfig.PosixUID
				}
				if kc.PosixGID == 0 {
					kc.PosixGID = bootstrapKasmConfig.PosixGID
				}
				if strings.TrimSpace(kc.Resolution) == "" {
					kc.Resolution = bootstrapKasmConfig.Resolution
				}
				if kc.VncPassword == "" {
					kc.VncPassword = bootstrapKasmConfig.VncPassword
				}
				appliedPosixIdentity.Store(kc.PosixUID, kc.PosixGID)
				return kasmconfig.Apply(kasmconfig.Config{
					PosixUID:    kc.PosixUID,
					PosixGID:    kc.PosixGID,
					VncPassword: kc.VncPassword,
					Resolution:  kc.Resolution,
					HomeDir:     homeDir,
				})
			}
			cfg.Heartbeat.ApplyClipboard = func(enabled bool, uid, gid int64) error {
				if uid == 0 {
					uid = bootstrapKasmConfig.PosixUID
				}
				if gid == 0 {
					gid = bootstrapKasmConfig.PosixGID
				}
				return clipboard.Apply(clipboard.Config{
					Enabled:  enabled,
					PosixUID: uid,
					PosixGID: gid,
				})
			}
		}
		// CAP-25: only a desktop VMI has a git-credential-vdi helper for the
		// interactive user to invoke - a headless batch VMI never wires this
		// (VDI_BATCH_MODE branch below never touches ApplyGitAccess).
		// PosixUID/PosixGID (review fix): use the identity ACTUALLY applied
		// by the same heartbeat's ApplyKasmConfig (per-heartbeat
		// kasmConfig.PosixUID/GID, from the session spec's OIDC POSIX
		// claims), not bootstrapKasmConfig's 1000/1000 fallback - on an IdP
		// publishing real UIDs the desktop user could not read /run/vdi
		// (0700) and git would silently re-prompt.
		cfg.Heartbeat.ApplyGitAccess = func(ga heartbeat.GitAccess) error {
			uid, gid := appliedPosixIdentity.Load()
			return gitcred.Apply(gitcred.Config{
				Dir:           gitcred.DefaultDir,
				PosixUID:      uid,
				PosixGID:      gid,
				HomeMountPath: os.Getenv("HOME_MOUNT_PATH"),
			}, ga.Active, gitcred.Access{
				Username:  ga.Username,
				Token:     ga.Token,
				ExpiresAt: ga.ExpiresAt,
			})
		}
		// SNDS §7 phase 2: best-effort in-VM traces (clipboard metadata,
		// execve audit, shell fallback) drained into the heartbeat body.
		// Desktop VMIs only — batch VMIs already stream via logstream.
		traceBuffer := &audit.Buffer{}
		traceCollector := &audit.Collector{HomeDir: homeDir, AuditLogPath: os.Getenv("VDI_AUDIT_LOG_PATH")}
		// Every stack collects auditd execve + shell history. On Selkies the
		// collector's KasmVNC clipboard leg finds no DLP log and returns nil,
		// so clipboard events come from the webhook receiver into the same
		// buffer without double-counting.
		cfg.Heartbeat.EventsSource = func() []audit.InVmEvent {
			for _, e := range traceCollector.Collect(time.Now()) {
				traceBuffer.Add(e)
			}
			return traceBuffer.Drain()
		}
		if stack == desktop.StackSelkies {
			// POC Selkies: the webhook receiver feeds clipboard/recording
			// events into the same trace buffer.
			cfg.AuditReceiver = &selkiesconfig.Receiver{
				Addr: selkiesconfig.DefaultAddr,
				TokenSource: func() string {
					master := selkiesconfig.CurrentMasterToken()
					if master == "" {
						return ""
					}
					return selkiesconfig.AuditToken(master)
				},
				Buffer: traceBuffer,
			}
		}
		if stack == desktop.StackSelkies {
			// Bootstrap sans secret : le master token n'arrive que par le
			// heartbeat (run() saute l'apply bootstrap pour cette pile).
			cfg.BootstrapKasmConfig = &heartbeat.KasmConfig{PosixUID: 1000, PosixGID: 1000, Resolution: defaultKasmResolution}
		} else {
			cfg.BootstrapKasmConfig = &bootstrapKasmConfig
		}
	}

	if batchMode {
		cfg.BatchMode = true

		port := logstream.DefaultPort
		if raw := os.Getenv("VDI_BATCH_LOG_PORT"); raw != "" {
			p, err := strconv.Atoi(raw)
			if err != nil {
				return Config{}, fmt.Errorf("invalid VDI_BATCH_LOG_PORT %q: %w", raw, err)
			}
			if p < 1 || p > 65535 {
				return Config{}, fmt.Errorf("invalid VDI_BATCH_LOG_PORT %d: must be between 1 and 65535", p)
			}
			port = p
		}
		cfg.LogAddr = fmt.Sprintf(":%d", port)

		cfg.LogPath = os.Getenv("VDI_BATCH_LOG_PATH")
		if cfg.LogPath == "" {
			cfg.LogPath = defaultBatchLogPath
		}
	}

	return cfg, nil
}
