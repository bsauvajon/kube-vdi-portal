package desktop

import (
	"os"
	"testing"
)

func TestCurrent_DefaultsToSelkies(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "")
	if got := Current(); got != StackSelkies {
		t.Fatalf("Current() = %q, want %q", got, StackSelkies)
	}
}

func TestCurrent_UnsetDefaultsToSelkies(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "")
	if err := os.Unsetenv("VDI_DESKTOP_STACK"); err != nil {
		t.Fatalf("Unsetenv: %v", err)
	}
	if got := Current(); got != StackSelkies {
		t.Fatalf("Current() = %q, want %q", got, StackSelkies)
	}
}

func TestCurrent_UnknownValueFallsBackToSelkies(t *testing.T) {
	for _, value := range []string{"selkiez", "KASMVNC", "kasmvnc ", "selkies"} {
		t.Setenv("VDI_DESKTOP_STACK", value)
		if got := Current(); got != StackSelkies {
			t.Errorf("Current() with %q = %q, want %q", value, got, StackSelkies)
		}
	}
}

func TestCurrent_KasmVNCRollback(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "kasmvnc")
	if got := Current(); got != StackKasmVNC {
		t.Fatalf("Current() = %q, want %q", got, StackKasmVNC)
	}
}
