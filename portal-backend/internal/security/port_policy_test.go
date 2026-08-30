package security

import (
	"os"
	"reflect"
	"testing"
)

func TestNewPortPolicyFromEnv_Default(t *testing.T) {
	t.Setenv("PORT_PROXY_ALLOWED_PORTS", "")
	p := NewPortPolicyFromEnv()
	got := p.List()
	want := []int{3000, 8000, 8080, 8888}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("List() = %v, want %v", got, want)
	}
}

func TestNewPortPolicyFromEnv_Unset(t *testing.T) {
	// Unset the variable for the duration of the test only (review fix: a
	// bare os.Unsetenv leaks to the whole package and makes tests order-
	// sensitive): snapshot and restore via t.Cleanup.
	old, had := os.LookupEnv("PORT_PROXY_ALLOWED_PORTS")
	os.Unsetenv("PORT_PROXY_ALLOWED_PORTS")
	t.Cleanup(func() {
		if had {
			os.Setenv("PORT_PROXY_ALLOWED_PORTS", old)
		}
	})
	p := NewPortPolicyFromEnv()
	got := p.List()
	want := []int{3000, 8000, 8080, 8888}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("List() = %v, want %v", got, want)
	}
}

func TestNewPortPolicyFromEnv_CustomList(t *testing.T) {
	t.Setenv("PORT_PROXY_ALLOWED_PORTS", "9999, 3000 , 5000")
	p := NewPortPolicyFromEnv()
	got := p.List()
	want := []int{3000, 5000, 9999}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("List() = %v, want %v", got, want)
	}
}

func TestNewPortPolicyFromEnv_InvalidEntriesSkipped(t *testing.T) {
	t.Setenv("PORT_PROXY_ALLOWED_PORTS", "abc,3000,,70000,-1,0,8080")
	p := NewPortPolicyFromEnv()
	got := p.List()
	want := []int{3000, 8080}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("List() = %v, want %v", got, want)
	}
}

func TestNewPortPolicyFromEnv_22AlwaysDenied(t *testing.T) {
	t.Setenv("PORT_PROXY_ALLOWED_PORTS", "22,3000")
	p := NewPortPolicyFromEnv()
	if p.IsAllowed(22) {
		t.Error("port 22 must never be allowed, even if explicitly listed")
	}
	if !p.IsAllowed(3000) {
		t.Error("port 3000 should be allowed")
	}
}

func TestNewPortPolicy_22AlwaysDenied(t *testing.T) {
	p := NewPortPolicy([]int{22, 80})
	if p.IsAllowed(22) {
		t.Error("port 22 must never be allowed")
	}
	if !p.IsAllowed(80) {
		t.Error("port 80 should be allowed")
	}
}

func TestPortPolicy_IsAllowed(t *testing.T) {
	p := NewPortPolicy([]int{3000, 8080})
	if !p.IsAllowed(3000) {
		t.Error("expected 3000 to be allowed")
	}
	if p.IsAllowed(9999) {
		t.Error("expected 9999 to not be allowed")
	}
}

func TestPortPolicy_ListIsSortedCopy(t *testing.T) {
	p := NewPortPolicy([]int{8080, 3000, 8888})
	list1 := p.List()
	want := []int{3000, 8080, 8888}
	if !reflect.DeepEqual(list1, want) {
		t.Fatalf("List() = %v, want %v", list1, want)
	}
	// Mutating the returned slice must not affect the policy.
	list1[0] = 1
	list2 := p.List()
	if !reflect.DeepEqual(list2, want) {
		t.Errorf("List() after external mutation = %v, want %v (internal state leaked)", list2, want)
	}
}
