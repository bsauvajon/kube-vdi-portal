package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"kube-vdi/backend/internal/api"
	"kube-vdi/backend/internal/controllers"
	"kube-vdi/backend/internal/proxy"
	"kube-vdi/backend/internal/scanner"
	"kube-vdi/backend/internal/security"
)

// tunnelCredentialTTL is the rotation interval for the workload-agent's
// tunnel credential (Task 3 / AD-5): a story-level detail, not pinned by
// any AC, chosen short enough to bound the blast radius of a leaked token
// without forcing overly frequent re-fetches from the agent.
const tunnelCredentialTTL = 15 * time.Minute

const shutdownTimeout = 10 * time.Second

func main() {
	log.Println("Starting Kube-VDI Portal API Backend...")

	// 1. Initialize Kubernetes Client (dynamic clientset)
	api.InitK8sClient()

	// 1.5. Configure and start Session Controller
	nfsPath := os.Getenv("NFS_MOUNT_PATH")
	if nfsPath == "" {
		nfsPath = "/mnt/nfs"
	}
	api.NfsMountPath = nfsPath
	nfsServerAddr := os.Getenv("NFS_SERVER_ADDR")
	api.NfsServerAddr = nfsServerAddr
	api.ScannerClient = scanner.NewTCPClientFromEnv()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// Chantier 3: recordings object storage (S3-compatible) + 180-day SNDS
	// retention purge. A missing/incomplete configuration disables uploads
	// (503) and logs, it never blocks startup: recording on the VM disk keeps
	// working.
	api.InitRecordingsStore(ctx)

	quarantineInterval := api.QuarantineSweepInterval()
	go api.StartMockQuarantineSweeper(ctx, quarantineInterval)
	log.Println("Mock Quarantine Sweeper started.")

	if api.CrossClusterModeEnabled() {
		proxy.SetCrossClusterMode(true)

		issuer, err := security.NewTunnelCredentialIssuer(tunnelCredentialTTL)
		if err != nil {
			log.Fatalf("Failed to initialize tunnel credential issuer: %v", err)
		}
		proxy.SetTunnelCredentialIssuer(issuer)
		log.Println("Cross-cluster VNC tunnel enabled; credential issuer started.")
	}

	if api.DynamicClient != nil {
		ctrl := controllers.NewSessionController(api.DynamicClient, nfsPath, nfsServerAddr)
		go ctrl.Start(ctx)
		log.Println("Session Controller started.")

		kanikoSA := os.Getenv("KANIKO_SERVICE_ACCOUNT")
		if kanikoSA == "" {
			kanikoSA = "kaniko-builder"
		}
		imgCtrl := controllers.NewImageController(api.DynamicClient, kanikoSA)
		go imgCtrl.Start(ctx)
		log.Println("Image Controller started.")

		batchCtrl := controllers.NewBatchController(api.DynamicClient, nfsPath, nfsServerAddr)
		go batchCtrl.Start(ctx)
		log.Println("Batch Controller started.")

		schedCtrl := controllers.NewSchedulingController(api.DynamicClient)
		go schedCtrl.Start(ctx)
		log.Println("Scheduling Controller started.")

		sweepCtrl := controllers.NewSweepingController(api.DynamicClient)
		go sweepCtrl.Start(ctx)
		log.Println("Sweeping Controller started.")

		go api.StartLiveQuarantineSweeper(ctx, api.DynamicClient, quarantineInterval)
		log.Println("Live Quarantine Sweeper started.")

		if os.Getenv("DEV_MODE") == "true" {
			go controllers.StartMockImageController(ctx, api.DynamicClient)
			log.Println("Mock Image Controller started.")

			go controllers.StartMockBatchController(ctx, api.DynamicClient)
			log.Println("Mock Batch Controller started.")
		}
	}

	// 2. Setup REST API Router
	r := api.SetupRouter()
	defer api.CloseAuditWriter()
	defer api.CloseExportWriter()

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           r,
		ReadHeaderTimeout: 3 * time.Second,
	}

	go func() {
		log.Println("Server listening on :8080")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("Failed to run API server: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("Shutdown signal received, draining connections...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("Graceful shutdown failed: %v", err)
	}
	log.Println("Server shut down cleanly.")
}
