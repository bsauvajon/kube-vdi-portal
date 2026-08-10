package gvr

import "k8s.io/apimachinery/pkg/runtime/schema"

var Session = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vdisessions",
}

var TransferCase = schema.GroupVersionResource{
	Group:    "vdi.corp.internal",
	Version:  "v1alpha1",
	Resource: "vditransfercases",
}

var Vmi = schema.GroupVersionResource{
	Group:    "kubevirt.io",
	Version:  "v1",
	Resource: "virtualmachineinstances",
}
