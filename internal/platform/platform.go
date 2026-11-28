// Package platform names the namespaces the operator never touches.
// The webhook's match conditions and the admission policies repeat this
// list; test/manifests checks that every copy agrees.
package platform

import (
	"slices"
	"strings"
)

var (
	// NamespacePrefixes are platform namespace prefixes.
	NamespacePrefixes = []string{"openshift", "kube-"}
	// Namespaces are individual platform namespaces.
	Namespaces = []string{"default"}
)

// Protected reports whether ns is a platform namespace.
func Protected(ns string) bool {
	if slices.Contains(Namespaces, ns) {
		return true
	}
	for _, p := range NamespacePrefixes {
		if strings.HasPrefix(ns, p) {
			return true
		}
	}
	return false
}
