package proxy

import (
	"context"
	"errors"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"kube-vdi/backend/internal/desktop"
	"kube-vdi/backend/internal/security"
	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
	"kube-vdi/backend/pkg/gvr"
)

// sessionTarget is the resolved, ownership-checked view of a VdiSession
// needed to dial into its VM.
type sessionTarget struct {
	Namespace    string
	Name         string
	IP           string
	VncPort      int64
	VncToken     string
	DesktopStack string
}

var (
	errSessionNotFound   = errors.New("proxy: session not found")
	errSessionForbidden  = errors.New("proxy: session belongs to another user")
	errSessionNotRunning = errors.New("proxy: session is not running")
	errSessionNoIP       = errors.New("proxy: session has no resolved IP")
	errMockStoreMissing  = errors.New("proxy: mock store callback is not initialized")
	errKubernetesAPI     = errors.New("proxy: kubernetes API error")
)

// resolveSessionTarget looks the VdiSession up in the caller's OWN namespace
// (security.HashUserNamespace(userID)) and verifies spec.user == userID,
// status == Running and status.ip != "". Works in both live and mock mode.
// The namespace is ALWAYS derived from the authenticated identity, never
// from request-controlled input - this is the inter-user isolation invariant.
//
// VncToken is returned as-is, possibly empty: requiring a non-empty VNC
// token is a VNC-specific rule, enforced by HijackVncConnection, not by this
// shared resolver (the application-port proxy has no such requirement).
func resolveSessionTarget(ctx context.Context, userID, name string) (sessionTarget, error) {
	namespace := security.HashUserNamespace(userID)
	target := sessionTarget{Namespace: namespace, Name: name, VncPort: 8443, DesktopStack: desktop.StackKasmVNC}

	liveClient := getDynamicClient()
	if liveClient != nil {
		session, err := liveClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return sessionTarget{}, errSessionNotFound
			}
			return sessionTarget{}, errKubernetesAPI
		}

		specUser, found, _ := unstructured.NestedString(session.Object, "spec", "user")
		if !found || specUser != userID {
			return sessionTarget{}, errSessionForbidden
		}

		statusStr, found, _ := unstructured.NestedString(session.Object, "status", "status")
		if !found || statusStr != v1alpha1.VdiSessionStatusRunning {
			return sessionTarget{}, errSessionNotRunning
		}

		ip, found, _ := unstructured.NestedString(session.Object, "status", "ip")
		if !found || ip == "" {
			return sessionTarget{}, errSessionNoIP
		}
		target.IP = ip

		if port, found, _ := unstructured.NestedInt64(session.Object, "status", "vncPort"); found && port != 0 {
			target.VncPort = port
		}

		vncToken, _, _ := unstructured.NestedString(session.Object, "status", "vncToken")
		target.VncToken = vncToken

		if stack, found, _ := unstructured.NestedString(session.Object, "status", "desktopStack"); found && stack != "" {
			target.DesktopStack = stack
		}
		return target, nil
	}

	mockSessionFunc := getMockSessionFunc()
	if mockSessionFunc == nil {
		return sessionTarget{}, errMockStoreMissing
	}

	sess, exists := mockSessionFunc(namespace, name)
	if !exists {
		return sessionTarget{}, errSessionNotFound
	}

	sessUser, _ := sess["user"].(string)
	if sessUser != userID {
		return sessionTarget{}, errSessionForbidden
	}

	statusStr, _ := sess["status"].(string)
	if statusStr != v1alpha1.VdiSessionStatusRunning {
		return sessionTarget{}, errSessionNotRunning
	}

	ip, _ := sess["ip"].(string)
	if ip == "" {
		return sessionTarget{}, errSessionNoIP
	}
	target.IP = ip

	if port, ok := sess["vncPort"].(int64); ok && port != 0 {
		target.VncPort = port
	} else if portInt, ok := sess["vncPort"].(int); ok && portInt != 0 {
		target.VncPort = int64(portInt)
	}

	vncToken, _ := sess["vncToken"].(string)
	target.VncToken = vncToken

	if stack, ok := sess["desktopStack"].(string); ok && stack != "" {
		target.DesktopStack = stack
	}
	return target, nil
}
