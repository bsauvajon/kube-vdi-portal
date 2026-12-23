package desktop

import "testing"

func TestCurrent_DefaultsToKasmVNC(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "")
	if got := Current(); got != StackKasmVNC {
		t.Fatalf("Current() = %q, want %q", got, StackKasmVNC)
	}
}

func TestCurrent_UnknownValueFallsBackToKasmVNC(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "selkiez")
	if got := Current(); got != StackKasmVNC {
		t.Fatalf("Current() = %q, want %q", got, StackKasmVNC)
	}
}

func TestCurrent_Selkies(t *testing.T) {
	t.Setenv("VDI_DESKTOP_STACK", "selkies")
	if got := Current(); got != StackSelkies {
		t.Fatalf("Current() = %q, want %q", got, StackSelkies)
	}
}
