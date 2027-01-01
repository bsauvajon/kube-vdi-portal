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

// TestVdiProfileCRDDeclaresAllSpecFields mirrors
// TestVdiSessionCRDDeclaresAllStatusFields for the GPO carrier: every field of
// VdiProfileSpec the backend can write (operator GPO PUT, session controller)
// must be declared in deploy/crds/vdiprofiles.yaml, otherwise the API server
// silently prunes it and the resolved policy falls back to the built-in
// default. Chantier 3's recordingEnabled is the field this guards first.
func TestVdiProfileCRDDeclaresAllSpecFields(t *testing.T) {
	crdPath := filepath.Join("..", "..", "..", "deploy", "crds", "vdiprofiles.yaml")
	raw, err := os.ReadFile(crdPath)
	if err != nil {
		t.Fatalf("read VdiProfile CRD at %s: %v", crdPath, err)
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
	specSchema, ok := props["spec"].(map[string]interface{})
	if !ok {
		t.Fatal("openAPIV3Schema.properties.spec is missing")
	}
	specProps, ok := specSchema["properties"].(map[string]interface{})
	if !ok {
		t.Fatal("spec.properties is missing")
	}

	specType := reflect.TypeOf(v1alpha1.VdiProfileSpec{})
	for i := 0; i < specType.NumField(); i++ {
		field := specType.Field(i)
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			continue
		}
		entry, ok := specProps[name].(map[string]interface{})
		if !ok {
			t.Errorf("spec field %q is not declared in %s spec.properties; the API server will prune it", name, crdPath)
			continue
		}
		if typ, _ := entry["type"].(string); typ == "" {
			t.Errorf("spec field %q in %s has no schema type", name, crdPath)
		}
	}
}
