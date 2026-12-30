package k8sclient

import (
	"testing"

	coordinationv1 "k8s.io/api/coordination/v1"
)

// The must-gather classic lock creates Leases through this scheme; its tests
// use client-go's global scheme and would not catch a missing registration.
func TestInitSchemeRegistersLease(t *testing.T) {
	scheme, err := initScheme()
	if err != nil {
		t.Fatalf("initScheme: %v", err)
	}
	if _, _, err := scheme.ObjectKinds(&coordinationv1.Lease{}); err != nil {
		t.Errorf("coordination.k8s.io/v1 Lease is not registered: %v", err)
	}
}
