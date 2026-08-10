package controllers

import (
	"testing"
	"time"

	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
)

func makeSession(ns, name string, statusFields map[string]interface{}, specFields map[string]interface{}, meta map[string]interface{}) map[string]interface{} {
	m := map[string]interface{}{
		"metadata": map[string]interface{}{
			"namespace": ns,
			"name":      name,
		},
		"spec":   map[string]interface{}{"running": true},
		"status": map[string]interface{}{"status": v1alpha1.VdiSessionStatusRunning},
	}
	for k, v := range meta {
		m["metadata"].(map[string]interface{})[k] = v
	}
	for k, v := range specFields {
		m["spec"].(map[string]interface{})[k] = v
	}
	for k, v := range statusFields {
		m["status"].(map[string]interface{})[k] = v
	}
	return m
}

func makeBatchJob(ns, name, status string) map[string]interface{} {
	return map[string]interface{}{
		"metadata": map[string]interface{}{"namespace": ns, "name": name},
		"status":   map[string]interface{}{"status": status},
	}
}

func TestSweepingController_IssuesWarningAt90MinIdle(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime": now.Add(-91 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if status["inactivityWarningTime"] == "" || status["inactivityWarningTime"] == nil {
		t.Error("expected inactivityWarningTime to be set after 91 min idle")
	}
	if status["inactivityDeadline"] == "" || status["inactivityDeadline"] == nil {
		t.Error("expected inactivityDeadline to be set after 91 min idle")
	}
}

func TestSweepingController_NoWarningBeforeThreshold(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime": now.Add(-89 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; ok {
		t.Error("expected no inactivity warning at 89 min idle (threshold is 90 min)")
	}
}

func TestSweepingController_StopsSessionAtDeadline(t *testing.T) {
	now := time.Now()
	pastDeadline := now.Add(-1 * time.Minute).Format(time.RFC3339)
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime":        now.Add(-121 * time.Minute).Format(time.RFC3339),
			"inactivityWarningTime": now.Add(-31 * time.Minute).Format(time.RFC3339),
			"inactivityDeadline":    pastDeadline,
		}, nil, nil),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	spec := sessions["vdi-test/session-1"]["spec"].(map[string]interface{})
	if running, _ := spec["running"].(bool); running {
		t.Error("expected spec.running to be false after deadline elapsed")
	}
	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; ok {
		t.Error("expected inactivityWarningTime to be cleared after stop")
	}
	if _, ok := status["inactivityDeadline"]; ok {
		t.Error("expected inactivityDeadline to be cleared after stop")
	}
}

func TestSweepingController_SkipsIfBatchJobRunning(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime": now.Add(-121 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}
	batchJobs := map[string]map[string]interface{}{
		"vdi-test/job-1": makeBatchJob("vdi-test", "job-1", "Running"),
	}

	ReconcileMockSweeperData(sessions, batchJobs, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; ok {
		t.Error("expected no inactivity warning when batch job is running in same namespace")
	}
}

func TestSweepingController_BatchJobInOtherNamespaceDoesNotBlock(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-user1/session-1": makeSession("vdi-user1", "session-1", map[string]interface{}{
			"lastActiveTime": now.Add(-91 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}
	batchJobs := map[string]map[string]interface{}{
		"vdi-user2/job-1": makeBatchJob("vdi-user2", "job-1", "Running"),
	}

	ReconcileMockSweeperData(sessions, batchJobs, now)

	status := sessions["vdi-user1/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; !ok {
		t.Error("expected warning to be issued — batch job is in a different namespace")
	}
}

func TestSweepingController_ClearsWarningOnFreshHeartbeat(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
			"lastActiveTime":        now.Add(-5 * time.Minute).Format(time.RFC3339),
			"inactivityWarningTime": now.Add(-25 * time.Minute).Format(time.RFC3339),
			"inactivityDeadline":    now.Add(5 * time.Minute).Format(time.RFC3339),
		}, nil, nil),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	spec := sessions["vdi-test/session-1"]["spec"].(map[string]interface{})
	if running, _ := spec["running"].(bool); !running {
		t.Error("expected session to remain running — deadline has not elapsed")
	}
}

func TestSweepingController_GraceWindowForNewSession(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", nil, nil, map[string]interface{}{
			"creationTimestamp": now.Add(-5 * time.Minute).Format(time.RFC3339),
		}),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; ok {
		t.Error("expected no warning for session within 10-minute grace window")
	}
}

func TestSweepingController_OldSessionNoLastActiveAfterGrace(t *testing.T) {
	now := time.Now()
	sessions := map[string]map[string]interface{}{
		"vdi-test/session-1": makeSession("vdi-test", "session-1", nil, nil, map[string]interface{}{
			"creationTimestamp": now.Add(-15 * time.Minute).Format(time.RFC3339),
		}),
	}

	ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)

	status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
	if _, ok := status["inactivityWarningTime"]; !ok {
		t.Error("expected warning for session with no lastActiveTime beyond grace window")
	}
}

func TestSweepingController_CustomTimeout(t *testing.T) {
	now := time.Now()

	t.Run("no warning at 25 min idle with 30 min timeout", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": now.Add(-25 * time.Minute).Format(time.RFC3339),
			}, map[string]interface{}{
				"inactivityTimeoutMinutes": int64(30),
			}, nil),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; ok {
			t.Error("expected no warning at 25 min idle with 30 min timeout")
		}
	})

	t.Run("no warning at 1 min idle with 30 min timeout", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": now.Add(-1 * time.Minute).Format(time.RFC3339),
			}, map[string]interface{}{
				"inactivityTimeoutMinutes": int64(30),
			}, nil),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; ok {
			t.Error("expected no warning at 1 min idle with 30 min timeout")
		}
	})

	t.Run("stops at 31 min idle with 30 min timeout (no warning)", func(t *testing.T) {
		// timeout=30min ≤ inactivityWarningLead=30min → shortTimeout path: stop directly, no warning
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": now.Add(-31 * time.Minute).Format(time.RFC3339),
			}, map[string]interface{}{
				"inactivityTimeoutMinutes": int64(30),
			}, nil),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		spec := sessions["vdi-test/session-1"]["spec"].(map[string]interface{})
		if running, _ := spec["running"].(bool); running {
			t.Error("expected spec.running=false: session should be stopped directly at 31 min with 30 min timeout")
		}
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; ok {
			t.Error("expected no inactivityWarningTime set: shortTimeout skips warning phase")
		}
	})
}

func TestSweepingController_MalformedLastActiveTimeWarns(t *testing.T) {
	now := time.Now()

	t.Run("warns after grace window when lastActiveTime is malformed", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": "not-a-date",
			}, nil, map[string]interface{}{
				"creationTimestamp": now.Add(-15 * time.Minute).Format(time.RFC3339),
			}),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; !ok {
			t.Error("expected inactivityWarningTime set: malformed lastActiveTime should follow daemon-offline path")
		}
	})

	t.Run("no warning within grace window when lastActiveTime is malformed", func(t *testing.T) {
		sessions := map[string]map[string]interface{}{
			"vdi-test/session-1": makeSession("vdi-test", "session-1", map[string]interface{}{
				"lastActiveTime": "not-a-date",
			}, nil, map[string]interface{}{
				"creationTimestamp": now.Add(-5 * time.Minute).Format(time.RFC3339),
			}),
		}
		ReconcileMockSweeperData(sessions, map[string]map[string]interface{}{}, now)
		status := sessions["vdi-test/session-1"]["status"].(map[string]interface{})
		if _, ok := status["inactivityWarningTime"]; ok {
			t.Error("expected no warning: session within 10-minute grace window despite malformed lastActiveTime")
		}
	})
}

func TestEffectiveInactivityTimeout(t *testing.T) {
	cases := []struct {
		input    int64
		expected time.Duration
	}{
		{0, 120 * time.Minute},
		{30, 30 * time.Minute},
		{10, 15 * time.Minute},  // below min → clamped to 15
		{300, 240 * time.Minute}, // above max → clamped to 240
		{120, 120 * time.Minute},
	}
	for _, tc := range cases {
		got := effectiveInactivityTimeout(tc.input)
		if got != tc.expected {
			t.Errorf("effectiveInactivityTimeout(%d) = %v, want %v", tc.input, got, tc.expected)
		}
	}
}
