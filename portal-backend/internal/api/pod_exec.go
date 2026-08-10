package api

import (
	"bytes"
	"context"
	"fmt"
	"io"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/remotecommand"
)

// ExecInPod runs command inside the given container of the given pod and
// returns its combined stdout. It runs under the pod's own securityContext,
// so — unlike a direct read from the backend process — it is subject to
// whatever POSIX permissions the impersonated user actually has.
func ExecInPod(ctx context.Context, namespace, podName, container string, command []string) (string, error) {
	if Clientset == nil || RestConfig == nil {
		return "", fmt.Errorf("kubernetes client not initialized")
	}

	req := Clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Namespace(namespace).
		Name(podName).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   command,
			Stdin:     false,
			Stdout:    true,
			Stderr:    true,
			TTY:       false,
		}, scheme.ParameterCodec)

	executor, err := remotecommand.NewSPDYExecutor(RestConfig, "POST", req.URL())
	if err != nil {
		return "", fmt.Errorf("failed to create exec executor: %w", err)
	}

	var stdout, stderr bytes.Buffer
	err = executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil {
		return stdout.String(), fmt.Errorf("exec failed: %w (stderr: %s)", err, stderr.String())
	}

	return stdout.String(), nil
}

// ExecInPodStdin runs command inside the given container of the given pod,
// streaming stdin from the caller-supplied io.Reader and stdout to the
// caller-supplied io.Writer. Unlike ExecInPod, neither stdin nor stdout is
// buffered in full in backend memory — both are piped through as the exec
// session runs, which is required for large file transfers (uploads,
// downloads, and reads back out of quarantine for scanning).
func ExecInPodStdin(ctx context.Context, namespace, podName, container string, command []string, stdin io.Reader, stdout io.Writer) error {
	if Clientset == nil || RestConfig == nil {
		return fmt.Errorf("kubernetes client not initialized")
	}

	req := Clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Namespace(namespace).
		Name(podName).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   command,
			Stdin:     stdin != nil,
			Stdout:    true,
			Stderr:    true,
			TTY:       false,
		}, scheme.ParameterCodec)

	executor, err := remotecommand.NewSPDYExecutor(RestConfig, "POST", req.URL())
	if err != nil {
		return fmt.Errorf("failed to create exec executor: %w", err)
	}

	var stderr bytes.Buffer
	err = executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: &stderr,
	})
	if err != nil {
		return fmt.Errorf("exec failed: %w (stderr: %s)", err, stderr.String())
	}

	return nil
}
