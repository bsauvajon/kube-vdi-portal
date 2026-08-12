package security

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestNewOperatorConfigFromEnv(t *testing.T) {
	t.Setenv("OIDC_OPERATOR_GROUP", "  vdi-operators ")
	t.Setenv("OPERATOR_EMAILS", " dev@vdi.local , ,ops@corp.internal ")
	t.Setenv("OPERATOR_SUBJECTS", "")

	cfg := NewOperatorConfigFromEnv()

	if cfg.Group != "vdi-operators" {
		t.Fatalf("expected trimmed group, got %q", cfg.Group)
	}
	if len(cfg.Emails) != 2 || cfg.Emails[0] != "dev@vdi.local" || cfg.Emails[1] != "ops@corp.internal" {
		t.Fatalf("expected two trimmed emails, got %#v", cfg.Emails)
	}
	if len(cfg.Subjects) != 0 {
		t.Fatalf("expected no subjects, got %#v", cfg.Subjects)
	}
}

// Claims is unmarshalled on the shared authentication path, so an unexpected
// "groups" shape must degrade to "no groups" — never fail the token and 401
// every route in the portal.
func TestGroupClaimTolerance(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
	}{
		{"array of strings", `{"groups":["a","b"]}`, []string{"a", "b"}},
		{"single string", `{"groups":"a"}`, []string{"a"}},
		{"empty array", `{"groups":[]}`, []string{}},
		{"null", `{"groups":null}`, nil},
		{"array of objects", `{"groups":[{"name":"a"}]}`, nil},
		{"number", `{"groups":42}`, nil},
		{"object", `{"groups":{"a":true}}`, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var claims Claims
			if err := json.Unmarshal([]byte(tc.raw), &claims); err != nil {
				t.Fatalf("unmarshalling %s must never fail, got %v", tc.raw, err)
			}
			if len(claims.Groups) != len(tc.want) {
				t.Fatalf("expected %#v, got %#v", tc.want, []string(claims.Groups))
			}
			for i := range tc.want {
				if claims.Groups[i] != tc.want[i] {
					t.Fatalf("expected %#v, got %#v", tc.want, []string(claims.Groups))
				}
			}
		})
	}
}

func TestClaimsIsEmailVerified(t *testing.T) {
	yes, no := true, false
	if (&Claims{}).IsEmailVerified() {
		t.Error("a missing email_verified claim must count as unverified")
	}
	if (&Claims{EmailVerified: &no}).IsEmailVerified() {
		t.Error("email_verified:false must count as unverified")
	}
	if !(&Claims{EmailVerified: &yes}).IsEmailVerified() {
		t.Error("email_verified:true must count as verified")
	}
}

func TestClaimsDisplayName(t *testing.T) {
	name := "Alice Martin"
	blank := "   "

	str := func(s string) *string { return &s }
	username := func(s string) *string { return &s }

	tests := []struct {
		name   string
		claims Claims
		want   string
	}{
		{"prefers the name claim as-is", Claims{Name: str(name), PreferredUsername: username("alice")}, "Alice Martin"},
		{"trims the name claim", Claims{Name: str("  Alice Martin  "), PreferredUsername: username("alice")}, "Alice Martin"},
		{"ignores a blank name claim", Claims{Name: str(blank), PreferredUsername: username("alice")}, "alice"},
		{"falls back to preferred_username", Claims{PreferredUsername: username("alice")}, "alice"},
		{"falls back to the sanitized subject", Claims{}, "user"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.claims.DisplayName(); got != tc.want {
				t.Fatalf("expected DisplayName() %q, got %q", tc.want, got)
			}
		})
	}
}

func TestOperatorConfigIsOperator(t *testing.T) {
	tests := []struct {
		name    string
		cfg     OperatorConfig
		subject string
		email   string
		groups  []string
		want    bool
	}{
		{
			name:    "empty config is fail-closed",
			cfg:     OperatorConfig{},
			subject: "alice",
			email:   "alice@corp.internal",
			groups:  []string{"vdi-operators"},
			want:    false,
		},
		{
			name:   "group match",
			cfg:    OperatorConfig{Group: "vdi-operators"},
			groups: []string{"users", "vdi-operators"},
			want:   true,
		},
		{
			name:   "group mismatch",
			cfg:    OperatorConfig{Group: "vdi-operators"},
			groups: []string{"users"},
			want:   false,
		},
		{
			name:  "email match is case-insensitive",
			cfg:   OperatorConfig{Emails: []string{"Dev@VDI.local"}},
			email: "dev@vdi.LOCAL",
			want:  true,
		},
		{
			name:    "subject match is exact",
			cfg:     OperatorConfig{Subjects: []string{"alice"}},
			subject: "alice",
			want:    true,
		},
		{
			name:    "subject mismatch on case",
			cfg:     OperatorConfig{Subjects: []string{"alice"}},
			subject: "Alice",
			want:    false,
		},
		{
			name: "empty identity never matches a configured allowlist",
			cfg:  OperatorConfig{Emails: []string{""}, Subjects: []string{""}},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.IsOperator(tc.subject, tc.email, tc.groups); got != tc.want {
				t.Fatalf("IsOperator() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestOperatorAuthMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	newRouter := func(cfg OperatorConfig, seed gin.HandlerFunc) *gin.Engine {
		v := NewJWTVerifier("", "", "", true)
		r := gin.New()
		r.GET("/probe", seed, v.OperatorAuthMiddleware(cfg), func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"data": gin.H{"isOperator": c.GetBool("isOperator")}})
		})
		return r
	}

	t.Run("rejects with the AC2 error envelope", func(t *testing.T) {
		r := newRouter(OperatorConfig{Group: "vdi-operators"}, func(c *gin.Context) {
			c.Set(AuthSourceKey, AuthSourceToken)
			c.Set("userId", "alice")
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe", nil))

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", w.Code)
		}
		var resp map[string]map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("bad JSON body: %v", err)
		}
		if resp["error"]["code"] != "FORBIDDEN" {
			t.Fatalf("expected FORBIDDEN, got %q", resp["error"]["code"])
		}
		if resp["error"]["message"] != "Accès réservé aux opérateurs." {
			t.Fatalf("unexpected message %q", resp["error"]["message"])
		}
	})

	t.Run("accepts a group match and marks the context", func(t *testing.T) {
		r := newRouter(OperatorConfig{Group: "vdi-operators"}, func(c *gin.Context) {
			c.Set(AuthSourceKey, AuthSourceToken)
			c.Set("userId", "alice")
			c.Set("groups", []string{"vdi-operators"})
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe", nil))

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
		}
		var resp map[string]map[string]bool
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("bad JSON body: %v", err)
		}
		if !resp["data"]["isOperator"] {
			t.Fatal("expected isOperator true on the context")
		}
	})

	t.Run("rejects the client-controlled local-mode fallback identity", func(t *testing.T) {
		r := newRouter(OperatorConfig{Subjects: []string{"alice"}}, func(c *gin.Context) {
			c.Set(AuthSourceKey, AuthSourceLocalFallback)
			c.Set("userId", "alice")
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe", nil))

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for an X-User-Id-derived identity, got %d", w.Code)
		}
	})

	t.Run("rejects a VNC visual-token identity", func(t *testing.T) {
		r := newRouter(OperatorConfig{Subjects: []string{"alice"}}, func(c *gin.Context) {
			c.Set(AuthSourceKey, AuthSourceVisualToken)
			c.Set("userId", "alice")
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe", nil))

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for a visual-token identity, got %d", w.Code)
		}
	})

	t.Run("rejects an unverified-signature token identity", func(t *testing.T) {
		r := newRouter(OperatorConfig{Group: "vdi-operators"}, func(c *gin.Context) {
			c.Set(AuthSourceKey, AuthSourceUnverifiedToken)
			c.Set("userId", "mallory")
			c.Set("groups", []string{"vdi-operators"})
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe", nil))

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for claims from an unsigned token, got %d", w.Code)
		}
	})

	t.Run("rejects an email match when the IdP did not verify the address", func(t *testing.T) {
		for _, verified := range []bool{false} {
			r := newRouter(OperatorConfig{Emails: []string{"ops@corp.internal"}}, func(c *gin.Context) {
				c.Set(AuthSourceKey, AuthSourceToken)
				c.Set("userId", "mallory")
				c.Set("email", "ops@corp.internal")
				c.Set("emailVerified", verified)
			})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe", nil))

			if w.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for an unverified email, got %d", w.Code)
			}
		}
	})

	t.Run("accepts an email match when the IdP verified the address", func(t *testing.T) {
		r := newRouter(OperatorConfig{Emails: []string{"ops@corp.internal"}}, func(c *gin.Context) {
			c.Set(AuthSourceKey, AuthSourceToken)
			c.Set("userId", "ops")
			c.Set("email", "ops@corp.internal")
			c.Set("emailVerified", true)
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe", nil))

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for a verified email match, got %d (%s)", w.Code, w.Body.String())
		}
	})

	t.Run("ignores a non-slice groups value", func(t *testing.T) {
		r := newRouter(OperatorConfig{Group: "vdi-operators"}, func(c *gin.Context) {
			c.Set(AuthSourceKey, AuthSourceToken)
			c.Set("userId", "alice")
			c.Set("groups", "vdi-operators")
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe", nil))

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for a malformed groups value, got %d", w.Code)
		}
	})
}
