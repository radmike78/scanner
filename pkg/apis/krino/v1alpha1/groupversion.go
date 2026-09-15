// Package v1alpha1 is the Krino operator's API.
//
// Six kinds, each matching a thing an operator actually does: run a scan,
// run one on a schedule, say how findings are ranked, run the runtime sensor,
// test a fix, and accept a risk on purpose. Nothing here is a knob for its own
// sake — every field maps to a decision documented elsewhere in this
// repository.
//
// +kubebuilder:object:generate=true
// +groupName=krino.dev
// +versionName=v1alpha1
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	// GroupName is the API group. Secure the domain before publishing CRDs
	// under it: an API group is effectively permanent once clusters store
	// objects in it.
	GroupName = "krino.dev"
	// Version is the API version. It stays v1alpha1 until the shape has
	// survived contact with real clusters.
	Version = "v1alpha1"
)

// GroupVersion is the group-version for this API.
var GroupVersion = schema.GroupVersion{Group: GroupName, Version: Version}

// Resource returns a fully qualified GroupResource.
func Resource(resource string) schema.GroupResource {
	return GroupVersion.WithResource(resource).GroupResource()
}
