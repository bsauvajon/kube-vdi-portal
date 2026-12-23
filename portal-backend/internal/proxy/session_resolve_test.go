package proxy

import (
	"context"
	"errors"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"

	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

func newFakeSessionClient(objects ...*unstructured.Unstructured) *fake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{gvr.Session: "VdiSessionList"}
	objs := make([]runtime.Object, len(objects))
	for i, o := range objects {
		objs[i] = o
	}
	return fake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objs...)
}

func newFakeSession(namespace, name, user, status, ip string, vncPort int64, vncToken string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "vdi.corp.internal/v1alpha1",
		"kind":       "VdiSession",
		"metadata": map[string]interface{}{
			"name":      name,
			"namespace": namespace,
		},
		"spec": map[string]interface{}{"user": user},
		"status": map[string]interface{}{
			"status":   status,
			"ip":       ip,
			"vncPort":  vncPort,
			"vncToken": vncToken,
		},
	}}
}

func TestResolveSessionTarget_Live(t *testing.T) {
	userID := "brice"
	namespace := security.HashUserNamespace(userID)

	tests := []struct {
		name    string
		session *unstructured.Unstructured
		wantErr error
	}{
		{
			name:    "not found",
			session: newFakeSession(namespace, "other-session", userID, v1alpha1.VdiSessionStatusRunning, "10.0.0.1", 8443, "tok"),
			wantErr: errSessionNotFound,
		},
		{
			name:    "wrong owner",
			session: newFakeSession(namespace, "test-session", "someone-else", v1alpha1.VdiSessionStatusRunning, "10.0.0.1", 8443, "tok"),
			wantErr: errSessionForbidden,
		},
		{
			name:    "not running",
			session: newFakeSession(namespace, "test-session", userID, "Stopped", "10.0.0.1", 8443, "tok"),
			wantErr: errSessionNotRunning,
		},
		{
			name:    "no ip",
			session: newFakeSession(namespace, "test-session", userID, v1alpha1.VdiSessionStatusRunning, "", 8443, "tok"),
			wantErr: errSessionNoIP,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newFakeSessionClient(tt.session)
			SetDynamicClient(client)
			defer SetDynamicClient(nil)

			_, err := resolveSessionTarget(context.Background(), userID, "test-session")
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("expected error %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestResolveSessionTarget_Live_OK(t *testing.T) {
	userID := "brice"
	namespace := security.HashUserNamespace(userID)
	sess := newFakeSession(namespace, "test-session", userID, v1alpha1.VdiSessionStatusRunning, "10.0.0.5", 8888, "vnctok")
	client := newFakeSessionClient(sess)
	SetDynamicClient(client)
	defer SetDynamicClient(nil)

	target, err := resolveSessionTarget(context.Background(), userID, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if target.IP != "10.0.0.5" {
		t.Errorf("expected IP 10.0.0.5, got %q", target.IP)
	}
	if target.VncPort != 8888 {
		t.Errorf("expected port 8888, got %d", target.VncPort)
	}
	if target.VncToken != "vnctok" {
		t.Errorf("expected token vnctok, got %q", target.VncToken)
	}
	if target.Namespace != namespace {
		t.Errorf("expected namespace %q, got %q", namespace, target.Namespace)
	}
}

func TestResolveSessionTarget_Mock(t *testing.T) {
	userID := "alice"
	namespace := security.HashUserNamespace(userID)
	SetDynamicClient(nil)

	tests := []struct {
		name    string
		sess    map[string]interface{}
		exists  bool
		wantErr error
	}{
		{
			name:    "not found",
			exists:  false,
			wantErr: errSessionNotFound,
		},
		{
			name: "wrong owner",
			sess: map[string]interface{}{
				"user":   "bob",
				"status": v1alpha1.VdiSessionStatusRunning,
				"ip":     "127.0.0.1",
			},
			exists:  true,
			wantErr: errSessionForbidden,
		},
		{
			name: "not running",
			sess: map[string]interface{}{
				"user":   userID,
				"status": "Stopped",
				"ip":     "127.0.0.1",
			},
			exists:  true,
			wantErr: errSessionNotRunning,
		},
		{
			name: "no ip",
			sess: map[string]interface{}{
				"user":   userID,
				"status": v1alpha1.VdiSessionStatusRunning,
				"ip":     "",
			},
			exists:  true,
			wantErr: errSessionNoIP,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			SetGetMockSession(func(ns, name string) (map[string]interface{}, bool) {
				if ns != namespace || name != "test-session" {
					return nil, false
				}
				return tt.sess, tt.exists
			})
			defer SetGetMockSession(nil)

			_, err := resolveSessionTarget(context.Background(), userID, "test-session")
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("expected error %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestResolveSessionTarget_Mock_OK(t *testing.T) {
	userID := "alice"
	namespace := security.HashUserNamespace(userID)
	SetDynamicClient(nil)
	SetGetMockSession(func(ns, name string) (map[string]interface{}, bool) {
		if ns != namespace || name != "test-session" {
			return nil, false
		}
		return map[string]interface{}{
			"user":     userID,
			"status":   v1alpha1.VdiSessionStatusRunning,
			"ip":       "127.0.0.1",
			"vncPort":  int64(8080),
			"vncToken": "tok",
		}, true
	})
	defer SetGetMockSession(nil)

	target, err := resolveSessionTarget(context.Background(), userID, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if target.IP != "127.0.0.1" || target.VncPort != 8080 || target.VncToken != "tok" {
		t.Errorf("unexpected target: %+v", target)
	}
}

func TestResolveSessionTarget_Mock_StoreMissing(t *testing.T) {
	SetDynamicClient(nil)
	SetGetMockSession(nil)

	_, err := resolveSessionTarget(context.Background(), "alice", "test-session")
	if !errors.Is(err, errMockStoreMissing) {
		t.Fatalf("expected errMockStoreMissing, got %v", err)
	}
}

func TestResolveSessionTarget_DesktopStackLive(t *testing.T) {
	userID := "brice"
	namespace := security.HashUserNamespace(userID)

	t.Run("selkies", func(t *testing.T) {
		sess := newFakeSession(namespace, "test-session", userID, v1alpha1.VdiSessionStatusRunning, "10.0.0.5", 8888, "")
		_ = unstructured.SetNestedField(sess.Object, "selkies", "status", "desktopStack")
		SetDynamicClient(newFakeSessionClient(sess))
		defer SetDynamicClient(nil)

		target, err := resolveSessionTarget(context.Background(), userID, "test-session")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if target.DesktopStack != "selkies" {
			t.Errorf("desktopStack = %q, want %q", target.DesktopStack, "selkies")
		}
	})

	t.Run("default kasmvnc when absent", func(t *testing.T) {
		sess := newFakeSession(namespace, "test-session", userID, v1alpha1.VdiSessionStatusRunning, "10.0.0.5", 8888, "tok")
		SetDynamicClient(newFakeSessionClient(sess))
		defer SetDynamicClient(nil)

		target, err := resolveSessionTarget(context.Background(), userID, "test-session")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if target.DesktopStack != "kasmvnc" {
			t.Errorf("desktopStack = %q, want %q", target.DesktopStack, "kasmvnc")
		}
	})
}

func TestResolveSessionTarget_DesktopStackMock(t *testing.T) {
	userID := "alice"
	SetDynamicClient(nil)

	t.Run("selkies", func(t *testing.T) {
		SetGetMockSession(func(ns, name string) (map[string]interface{}, bool) {
			return map[string]interface{}{
				"user":         userID,
				"status":       v1alpha1.VdiSessionStatusRunning,
				"ip":           "127.0.0.1",
				"vncPort":      int64(8080),
				"desktopStack": "selkies",
			}, true
		})
		defer SetGetMockSession(nil)

		target, err := resolveSessionTarget(context.Background(), userID, "test-session")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if target.DesktopStack != "selkies" {
			t.Errorf("desktopStack = %q, want %q", target.DesktopStack, "selkies")
		}
	})

	t.Run("default kasmvnc when absent", func(t *testing.T) {
		SetGetMockSession(func(ns, name string) (map[string]interface{}, bool) {
			return map[string]interface{}{
				"user":    userID,
				"status":  v1alpha1.VdiSessionStatusRunning,
				"ip":      "127.0.0.1",
				"vncPort": int64(8080),
			}, true
		})
		defer SetGetMockSession(nil)

		target, err := resolveSessionTarget(context.Background(), userID, "test-session")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if target.DesktopStack != "kasmvnc" {
			t.Errorf("desktopStack = %q, want %q", target.DesktopStack, "kasmvnc")
		}
	})
}

func TestResolveSessionTarget_Mock_VncPortIntFallback(t *testing.T) {
	userID := "alice"
	SetDynamicClient(nil)
	SetGetMockSession(func(ns, name string) (map[string]interface{}, bool) {
		return map[string]interface{}{
			"user":    userID,
			"status":  v1alpha1.VdiSessionStatusRunning,
			"ip":      "127.0.0.1",
			"vncPort": 9000, // plain int, not int64
		}, true
	})
	defer SetGetMockSession(nil)

	target, err := resolveSessionTarget(context.Background(), userID, "test-session")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if target.VncPort != 9000 {
		t.Errorf("expected port 9000, got %d", target.VncPort)
	}
}
