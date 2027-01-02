package controllers

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"kube-vdi/backend/pkg/apis/vdi/v1alpha1"
)

// TestVdiSessionCRDDeclaresAllStatusFields guards against a structural CRD
// schema silently pruning a backend-written status field on a real API server.
// Every field SessionStatus can persist (including desktopStack) must be
// declared under spec.versions[0].schema.openAPIV3Schema.properties.status.
// properties.
func TestVdiSessionCRDDeclaresAllStatusFields(t *testing.T) {
	crdPath := filepath.Join("..", "..", "..", "deploy", "crds", "vdisessions.yaml")
	raw, err := os.ReadFile(crdPath)
	if err != nil {
		t.Fatalf("read VdiSession CRD at %s: %v", crdPath, err)
	}

	var doc map[string]interface{}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse CRD YAML: %v", err)
	}

	spec, ok := doc["spec"].(map[string]interface{})
	if !ok {
		t.Fatal("CRD has no spec object")
	}
	versions, ok := spec["versions"].([]interface{})
	if !ok || len(versions) == 0 {
		t.Fatal("CRD has no spec.versions")
	}
	v0, ok := versions[0].(map[string]interface{})
	if !ok {
		t.Fatal("CRD spec.versions[0] is not an object")
	}
	schema, ok := v0["schema"].(map[string]interface{})
	if !ok {
		t.Fatal("CRD spec.versions[0].schema is missing")
	}
	oapi, ok := schema["openAPIV3Schema"].(map[string]interface{})
	if !ok {
		t.Fatal("CRD openAPIV3Schema is missing")
	}
	props, ok := oapi["properties"].(map[string]interface{})
	if !ok {
		t.Fatal("openAPIV3Schema.properties is missing")
	}
	statusSchema, ok := props["status"].(map[string]interface{})
	if !ok {
		t.Fatal("openAPIV3Schema.properties.status is missing")
	}
	statusProps, ok := statusSchema["properties"].(map[string]interface{})
	if !ok {
		t.Fatal("status.properties is missing")
	}

	// Every JSON status field of SessionStatus is written by the backend
	// (controller, agent heartbeat, sweeper, API) and must survive CRD
	// structural-schema pruning.
	statusType := reflect.TypeOf(v1alpha1.SessionStatus{})
	for i := 0; i < statusType.NumField(); i++ {
		field := statusType.Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			continue
		}
		entry, ok := statusProps[name].(map[string]interface{})
		if !ok {
			t.Errorf("status field %q is not declared in %s status.properties; the API server will prune it", name, crdPath)
			continue
		}
		if typ, _ := entry["type"].(string); typ == "" {
			t.Errorf("status field %q in %s has no schema type", name, crdPath)
		}
	}
}
