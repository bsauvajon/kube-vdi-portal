package controllers

import (
	"strings"
	"testing"
)

func TestBuildBatchCloudInitUserData_RequiresNfsServerAddr(t *testing.T) {
	_, err := buildBatchCloudInitUserData(batchCloudInitOptions{
		JobName:       "train-job",
		HomeMountPath: "/home/brice",
		NfsExportPath: "/users/brice",
		Command:       "echo hi",
		UID:           1000,
		GID:           1000,
		LogPath:       DefaultBatchLogPath,
	})
	if err == nil {
		t.Fatal("expected an error when NfsServerAddr is empty, got nil")
	}
}

func TestBuildBatchCloudInitUserData_CommandIsVerbatim(t *testing.T) {
	command := "echo 'a'; rm -rf /"
	userData, err := buildBatchCloudInitUserData(batchCloudInitOptions{
		JobName:       "train-job",
		HomeMountPath: "/home/brice",
		NfsServerAddr: "10.0.0.10",
		NfsExportPath: "/users/brice",
		Command:       command,
		UID:           1000,
		GID:           1000,
		LogPath:       DefaultBatchLogPath,
	})
	if err != nil {
		t.Fatalf("buildBatchCloudInitUserData failed: %v", err)
	}
	if !strings.Contains(userData, command) {
		t.Errorf("expected the command to appear verbatim in the rendered userData, got:\n%s", userData)
	}
	// D5: the command must land only inside batch-command.sh's write_files
	// content, never spliced into a shell -c invocation anywhere else.
	for _, unwanted := range []string{"sh -c", "bash -c"} {
		if strings.Contains(userData, unwanted) {
			t.Errorf("command must never be shell-interpolated via %q, got:\n%s", unwanted, userData)
		}
	}
}

func TestBuildBatchCloudInitUserData_IsHeadless(t *testing.T) {
	envLines := []string{
		`AGENT_SECRET="s3cr3t"`,
		`VDI_BATCH_MODE="true"`,
		`VDI_BATCH_LOG_PATH="` + DefaultBatchLogPath + `"`,
	}
	userData, err := buildBatchCloudInitUserData(batchCloudInitOptions{
		JobName:       "train-job",
		HomeMountPath: "/home/brice",
		NfsServerAddr: "10.0.0.10",
		NfsExportPath: "/users/brice",
		Command:       "python train.py",
		UID:           1500,
		GID:           1600,
		LogPath:       DefaultBatchLogPath,
		EnvLines:      envLines,
	})
	if err != nil {
		t.Fatalf("buildBatchCloudInitUserData failed: %v", err)
	}

	for _, want := range []string{
		`AGENT_SECRET="s3cr3t"`,
		`VDI_BATCH_MODE="true"`,
		"VDI_BATCH_LOG_PATH",
		"jobs/train-job",
		"nfs4",
		"User=1500",
		"Group=1600",
	} {
		if !strings.Contains(userData, want) {
			t.Errorf("expected rendered userData to contain %q, got:\n%s", want, userData)
		}
	}

	for _, unwanted := range []string{"VDI_VNC_TOKEN", "XAUTHORITY"} {
		if strings.Contains(userData, unwanted) {
			t.Errorf("did not expect desktop-only marker %q in headless userData", unwanted)
		}
	}
}
