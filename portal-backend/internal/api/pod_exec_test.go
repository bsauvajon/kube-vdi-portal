package api

import (
	"context"
	"testing"
)

func TestExecInPod_ErrorsWhenClientNotInitialized(t *testing.T) {
	savedClientset := Clientset
	savedRestConfig := RestConfig
	defer func() {
		Clientset = savedClientset
		RestConfig = savedRestConfig
	}()

	Clientset = nil
	RestConfig = nil

	_, err := ExecInPod(context.Background(), "ns", "pod", "container", []string{"ls"})
	if err == nil {
		t.Fatal("expected error when Clientset/RestConfig are not initialized")
	}
}
