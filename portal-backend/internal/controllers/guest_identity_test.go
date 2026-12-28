package controllers

import (
	"context"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	sigyaml "sigs.k8s.io/yaml"

	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

// TestReconcileSession_ReservedIdentitySetsError covers the chantier-1
// defense-in-depth check: a CRD edited out-of-band with a reserved username
// must never create a VMI, and the session moves to Error with an explicit
// warningMessage.
func TestReconcileSession_ReservedIdentitySetsError(t *testing.T) {
	scheme := runtime.NewScheme()
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, "root", "spec", "username")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata":   map[string]interface{}{"name": "golang-dev-standard"},
			"spec":       map[string]interface{}{"image": "kasmweb/ubuntu-sharing-desktop:1.14.0"},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	controller := NewSessionController(client, t.TempDir(), "192.168.122.24")
	ctx := context.Background()

	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	_, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("Expected no VMI to be created for a reserved username, got err=%v", err)
	}

	updated, err := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Failed to get updated session: %v", err)
	}
	status, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if status != v1alpha1.VdiSessionStatusError {
		t.Errorf("Expected status %q for reserved username, got %q", v1alpha1.VdiSessionStatusError, status)
	}
	warning, _, _ := unstructured.NestedString(updated.Object, "status", "warningMessage")
	if !strings.Contains(warning, "Identité invalide") {
		t.Errorf("Expected an explicit identity warningMessage, got %q", warning)
	}
}

// TestReconcileSession_ReservedUIDRejected covers uid/gid reserved values
// (1500 = vdi-selkies, 1600 = debian) at the controller level.
func TestReconcileSession_ReservedUIDRejected(t *testing.T) {
	scheme := runtime.NewScheme()
	sess := newUnstructuredSession("vdi-brice", "session-test", "brice", "golang-dev-standard")
	_ = unstructured.SetNestedField(sess.Object, int64(1500), "spec", "posixUid")

	profile := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "vdi.corp.internal/v1alpha1",
			"kind":       "VdiProfile",
			"metadata":   map[string]interface{}{"name": "golang-dev-standard"},
			"spec":       map[string]interface{}{"image": "kasmweb/ubuntu-sharing-desktop:1.14.0"},
		},
	}

	client := newTestFakeClient(scheme, sess, profile)
	controller := NewSessionController(client, t.TempDir(), "192.168.122.24")
	ctx := context.Background()

	if err := controller.ReconcileSession(ctx, "vdi-brice", "session-test"); err != nil {
		t.Fatalf("ReconcileSession failed: %v", err)
	}

	_, err := client.Resource(gvr.Vmi).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("Expected no VMI for reserved uid 1500, got err=%v", err)
	}
	updated, _ := client.Resource(gvr.Session).Namespace("vdi-brice").Get(ctx, "session-test", metav1.GetOptions{})
	status, _, _ := unstructured.NestedString(updated.Object, "status", "status")
	if status != v1alpha1.VdiSessionStatusError {
		t.Errorf("Expected Error status for reserved uid, got %q", status)
	}
}

// TestBuildCloudInitUserData_CreatesGuestAccountAndSplitsFiles covers the
// chantier-1 desktop cloud-init contract: the bootcmd stage creates the
// <username> group with its explicit gid, the users module creates the account
// (uid/home/shell, primary group linked by name), and the bootstrap files
// split into /etc/vdi/agent.env (root:root) and /etc/vdi-env
// (<username>:<username>), with no kasm-user reference anywhere.
//
// The shape asserted here is the one cloud-init actually accepts (chantier 1
// review C1/C2/C3): no `gid` key in groups/users, and an owner whose group
// half is a NAME. TestCloudInitUserData_IsSchemaValid re-validates the real
// emitted payload against `cloud-init schema`.
func TestBuildCloudInitUserData_CreatesGuestAccountAndSplitsFiles(t *testing.T) {
	agentEnvLines := []string{
		`AGENT_SECRET="s3cr3t"`,
		`VDI_VNC_TOKEN="tok"`,
		`VDI_SESSION_NAMESPACE="vdi-brice"`,
		`VDI_SESSION_NAME="s1"`,
		`VDI_API_BASE="http://api"`,
		`VDI_USER_ID="brice"`,
		`VDI_USERNAME="brice"`,
		`VDI_DESKTOP_STACK="selkies"`,
	}
	userEnvLines := []string{`API_TOKEN="secret-token"`}
	files := []cloudInitFile{{path: "/run/secrets/git-ssh-key", content: "ssh-rsa data"}}

	userData, err := buildCloudInitUserData(
		"/home/brice", "10.0.0.10", "/users/brice", "brice", 1001, 1001,
		agentEnvLines, userEnvLines, files,
	)
	if err != nil {
		t.Fatalf("buildCloudInitUserData failed: %v", err)
	}

	var parsed struct {
		BootCmd    []string             `json:"bootcmd"`
		Users      []CloudInitUser      `json:"users"`
		WriteFiles []CloudInitWriteFile `json:"write_files"`
		RunCmd     []string             `json:"runcmd"`
	}
	if err := sigyaml.Unmarshal([]byte(userData), &parsed); err != nil {
		t.Fatalf("generated userData is not valid YAML: %v\n%s", err, userData)
	}

	// The group is created with its explicit gid at the init stage, before
	// cloud-init's users_groups module runs (cloud-init's own groups module
	// cannot pin a gid: it shells out to a bare `groupadd <name>`).
	boot := strings.Join(parsed.BootCmd, "\n")
	if !strings.Contains(boot, "getent group brice >/dev/null || groupadd --gid 1001 brice") {
		t.Errorf("bootcmd must create the primary group with its explicit gid, got:\n%s", boot)
	}

	if len(parsed.Users) != 1 {
		t.Fatalf("users = %+v, want exactly one", parsed.Users)
	}
	u := parsed.Users[0]
	if u.Name != "brice" || u.UID != 1001 || u.PrimaryGroup != "brice" || u.HomeDir != "/home/brice" ||
		u.Shell != "/bin/bash" || !u.LockPasswd || !u.NoCreateHome {
		t.Errorf("user = %+v, want name=brice uid=1001 primary_group=brice home=/home/brice shell=/bin/bash lock_passwd no_create_home", u)
	}

	var agentEnv, vdiEnv, secretFile *CloudInitWriteFile
	for i := range parsed.WriteFiles {
		switch parsed.WriteFiles[i].Path {
		case "/etc/vdi/agent.env":
			agentEnv = &parsed.WriteFiles[i]
		case "/etc/vdi-env":
			vdiEnv = &parsed.WriteFiles[i]
		case "/run/secrets/git-ssh-key":
			secretFile = &parsed.WriteFiles[i]
		}
	}

	if agentEnv == nil {
		t.Fatalf("missing /etc/vdi/agent.env write_files entry:\n%s", userData)
	}
	if agentEnv.Owner != "root:root" || agentEnv.Permissions != "0600" {
		t.Errorf("agent.env owner/perms = %q/%q, want root:root/0600", agentEnv.Owner, agentEnv.Permissions)
	}
	if !strings.Contains(agentEnv.Content, `AGENT_SECRET="s3cr3t"`) || !strings.Contains(agentEnv.Content, "HOME_MOUNT_PATH=") {
		t.Errorf("agent.env missing agent secrets/HOME_MOUNT_PATH:\n%s", agentEnv.Content)
	}

	if vdiEnv == nil {
		t.Fatalf("missing /etc/vdi-env write_files entry:\n%s", userData)
	}
	// Owner group half must be the group NAME: cloud-init resolves it with
	// grp.getgrnam, so a numeric gid fails the whole write_files module.
	if vdiEnv.Owner != "brice:brice" || vdiEnv.Permissions != "0600" || !vdiEnv.Defer {
		t.Errorf("vdi-env owner/perms/defer = %q/%q/%v, want brice:brice/0600/true", vdiEnv.Owner, vdiEnv.Permissions, vdiEnv.Defer)
	}
	if !strings.Contains(vdiEnv.Content, `VDI_USERNAME="brice"`) || !strings.Contains(vdiEnv.Content, `API_TOKEN="secret-token"`) {
		t.Errorf("vdi-env missing user variables:\n%s", vdiEnv.Content)
	}
	if strings.Contains(vdiEnv.Content, "AGENT_SECRET") {
		t.Errorf("AGENT_SECRET must not leak into /etc/vdi-env:\n%s", vdiEnv.Content)
	}

	if secretFile == nil || secretFile.Owner != "brice:brice" || secretFile.Permissions != "0400" || !secretFile.Defer {
		t.Errorf("secret file entry = %+v, want owner brice:brice perms 0400 defer true", secretFile)
	}

	// No kasm-user reference anywhere (chantier 1).
	if strings.Contains(userData, "kasm-user") {
		t.Errorf("expected no kasm-user reference in desktop cloud-init, got:\n%s", userData)
	}
	// runcmd no longer chowns kasm-user.
	for _, rc := range parsed.RunCmd {
		if strings.Contains(rc, "chown kasm-user") {
			t.Errorf("runcmd must not chown kasm-user, got %q", rc)
		}
	}
}
