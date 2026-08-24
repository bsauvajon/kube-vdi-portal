package controllers

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func testOwnerRef() metav1.OwnerReference {
	return metav1.OwnerReference{
		APIVersion:         "vdi.corp.internal/v1alpha1",
		Kind:               "VdiBatchJob",
		Name:               "train-job",
		UID:                "test-uid-123",
		Controller:         func(b bool) *bool { return &b }(true),
		BlockOwnerDeletion: func(b bool) *bool { return &b }(true),
	}
}

func TestBuildVMI_WithGPU(t *testing.T) {
	vmi := buildVMI(vmiOptions{
		Name: "train-job", Namespace: "vdi-brice", Image: "img:latest",
		CPU: "4", RAM: "16Gi", GPU: "1",
		OwnerRef:            testOwnerRef(),
		CloudInitSecretName: "train-job-cloudinit",
	})

	devices, found, _ := unstructured.NestedMap(vmi.Object, "spec", "domain", "devices")
	if !found {
		t.Fatal("expected spec.domain.devices to be set")
	}
	if _, hasGPUs := devices["gpus"]; !hasGPUs {
		t.Error("expected devices.gpus to be present when GPU is requested")
	}

	limits, _, _ := unstructured.NestedMap(vmi.Object, "spec", "domain", "resources", "limits")
	requests, _, _ := unstructured.NestedMap(vmi.Object, "spec", "domain", "resources", "requests")
	if _, ok := limits["nvidia.com/gpu"]; !ok {
		t.Error("expected resources.limits to include nvidia.com/gpu")
	}
	if _, ok := requests["nvidia.com/gpu"]; !ok {
		t.Error("expected resources.requests to include nvidia.com/gpu")
	}
}

func TestBuildVMI_WithoutGPU(t *testing.T) {
	vmi := buildVMI(vmiOptions{
		Name: "train-job", Namespace: "vdi-brice", Image: "img:latest",
		CPU: "4", RAM: "16Gi", GPU: "",
		OwnerRef:            testOwnerRef(),
		CloudInitSecretName: "train-job-cloudinit",
	})

	devices, _, _ := unstructured.NestedMap(vmi.Object, "spec", "domain", "devices")
	if _, hasGPUs := devices["gpus"]; hasGPUs {
		t.Error("expected devices.gpus to be absent when no GPU is requested")
	}

	limits, _, _ := unstructured.NestedMap(vmi.Object, "spec", "domain", "resources", "limits")
	requests, _, _ := unstructured.NestedMap(vmi.Object, "spec", "domain", "resources", "requests")
	if _, ok := limits["nvidia.com/gpu"]; ok {
		t.Error("expected resources.limits to not include nvidia.com/gpu")
	}
	if _, ok := requests["nvidia.com/gpu"]; ok {
		t.Error("expected resources.requests to not include nvidia.com/gpu")
	}
}

func TestBuildVMI_PriorityClassOptional(t *testing.T) {
	vmiNoPriority := buildVMI(vmiOptions{
		Name: "s", Namespace: "ns", Image: "img", CPU: "4", RAM: "16Gi",
		OwnerRef: testOwnerRef(), CloudInitSecretName: "s-cloudinit",
	})
	if _, found, _ := unstructured.NestedString(vmiNoPriority.Object, "spec", "priorityClassName"); found {
		t.Error("expected spec.priorityClassName to be unset when PriorityClassName is empty")
	}

	vmiWithPriority := buildVMI(vmiOptions{
		Name: "s", Namespace: "ns", Image: "img", CPU: "4", RAM: "16Gi",
		OwnerRef: testOwnerRef(), CloudInitSecretName: "s-cloudinit",
		PriorityClassName: "vdi-batch-normal",
	})
	pc, found, _ := unstructured.NestedString(vmiWithPriority.Object, "spec", "priorityClassName")
	if !found || pc != "vdi-batch-normal" {
		t.Errorf("expected spec.priorityClassName='vdi-batch-normal', got found=%v value=%q", found, pc)
	}
}
