package mustgather

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	amutil "github.com/openshift/configuration-anomaly-detection/pkg/investigations/utils/alertmanager"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// TestInvestigation_Run tests the Run method
func TestInvestigation_Run(t *testing.T) {
	t.Skip("Not tested - Run functions similar to a main function and calls mostly tested subfunctions. Refer to testing/README.md")
}

func TestWaitForMustGatherNamespaceDeletion(t *testing.T) {
	// Use shorter timeouts for tests
	testTimeout := 2 * time.Second
	testPollInterval := 100 * time.Millisecond

	tests := []struct {
		name          string
		namespaces    []*corev1.Namespace
		expectError   bool
		errorContains string
	}{
		{
			name: "no must-gather namespace exists - other namespaces present",
			namespaces: []*corev1.Namespace{
				{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
				{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
				{ObjectMeta: metav1.ObjectMeta{Name: "openshift-monitoring"}},
			},
			expectError: false,
		},
		{
			name: "operator namespace is ignored - should not wait",
			namespaces: []*corev1.Namespace{
				{ObjectMeta: metav1.ObjectMeta{Name: "openshift-must-gather-operator"}},
				{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
			},
			expectError: false,
		},
		{
			name: "must-gather namespace exists and times out",
			namespaces: []*corev1.Namespace{
				{ObjectMeta: metav1.ObjectMeta{Name: "openshift-must-gather-abc123"}},
			},
			expectError:   true,
			errorContains: "timeout waiting for must-gather namespace to be deleted",
		},
		{
			name: "temporary namespace exists with operator namespace - should wait",
			namespaces: []*corev1.Namespace{
				{ObjectMeta: metav1.ObjectMeta{Name: "openshift-must-gather-operator"}},
				{ObjectMeta: metav1.ObjectMeta{Name: "openshift-must-gather-xyz789"}},
			},
			expectError:   true,
			errorContains: "timeout waiting for must-gather namespace to be deleted",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient := newFakeClient(t, tt.namespaces...)

			err := waitForMustGatherNamespaceDeletion(context.Background(), fakeClient, testTimeout, testPollInterval)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error but got none")
					return
				}
				if tt.errorContains != "" && !strings.Contains(err.Error(), tt.errorContains) {
					t.Errorf("expected error containing %q but got: %v", tt.errorContains, err)
				}
			} else if err != nil {
				t.Errorf("expected no error but got: %v", err)
			}
		})
	}
}

func TestWaitForMustGatherNamespaceDeletion_NamespaceDeletedDuringWait(t *testing.T) {
	testTimeout := 5 * time.Second
	testPollInterval := 100 * time.Millisecond

	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "openshift-must-gather-test123"},
	}

	// Create fake client with the namespace
	fakeClient := newFakeClient(t, ns)

	// Start a goroutine that deletes the namespace after a short delay
	go func() {
		time.Sleep(500 * time.Millisecond)
		_ = fakeClient.Delete(context.Background(), ns)
	}()

	// Run the function - should wait and then succeed when namespace is deleted
	err := waitForMustGatherNamespaceDeletion(context.Background(), fakeClient, testTimeout, testPollInterval)
	if err != nil {
		t.Errorf("expected no error after namespace deletion but got: %v", err)
	}
}

func TestGetAcmHcpMustGatherImage(t *testing.T) {
	tests := []struct {
		name     string
		envValue string
		expected string
	}{
		{
			name:     "default image when env var not set",
			envValue: "",
			expected: defaultAcmHcpMustGatherImage,
		},
		{
			name:     "custom image when env var is set",
			envValue: "custom.registry.io/my-image:v1.0",
			expected: "custom.registry.io/my-image:v1.0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Save original env var and restore after test
			originalEnv := os.Getenv("CAD_ACM_HCP_MUST_GATHER_IMAGE")
			defer func() {
				if originalEnv != "" {
					_ = os.Setenv("CAD_ACM_HCP_MUST_GATHER_IMAGE", originalEnv)
				} else {
					_ = os.Unsetenv("CAD_ACM_HCP_MUST_GATHER_IMAGE")
				}
			}()

			// Set env var for test
			if tt.envValue != "" {
				_ = os.Setenv("CAD_ACM_HCP_MUST_GATHER_IMAGE", tt.envValue)
			} else {
				_ = os.Unsetenv("CAD_ACM_HCP_MUST_GATHER_IMAGE")
			}

			// Run test
			got := getAcmHcpMustGatherImage()
			if got != tt.expected {
				t.Errorf("getAcmHcpMustGatherImage() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestFilterRelevantAlerts(t *testing.T) {
	tests := []struct {
		name     string
		input    []amutil.FiringAlert
		expected int
		names    []string
	}{
		{
			name:     "empty input",
			input:    nil,
			expected: 0,
		},
		{
			name: "filters out info, none, alert severities",
			input: []amutil.FiringAlert{
				{Name: "CriticalAlert", Severity: severityCritical},
				{Name: "InfoAlert", Severity: severityInfo},
				{Name: "NoneAlert", Severity: severityNone},
				{Name: "AlertSeverity", Severity: severityAlert},
				{Name: "WarningAlert", Severity: severityWarning},
			},
			expected: 2,
			names:    []string{"CriticalAlert", "WarningAlert"},
		},
		{
			name: "filters out Watchdog and CreateMustGather variants",
			input: []amutil.FiringAlert{
				{Name: "Watchdog", Severity: severityNone},
				{Name: "CreateMustGather", Severity: severityInfo},
				{Name: "CreateMustGatherCritical", Severity: severityInfo},
				{Name: "RealAlert", Severity: severityCritical},
			},
			expected: 1,
			names:    []string{"RealAlert"},
		},
		{
			name: "keeps all relevant alerts",
			input: []amutil.FiringAlert{
				{Name: "HighMemoryUsage", Severity: severityCritical, Summary: "Memory > 90%"},
				{Name: "DiskAlmostFull", Severity: severityWarning, Summary: "Disk > 85%"},
				{Name: "EtcdQuotaLow", Severity: severityCritical, Summary: "etcd quota low"},
			},
			expected: 3,
			names:    []string{"HighMemoryUsage", "DiskAlmostFull", "EtcdQuotaLow"},
		},
		{
			name: "keeps alerts with unknown severity",
			input: []amutil.FiringAlert{
				{Name: "CriticalOne", Severity: severityCritical},
				{Name: "HighAlert", Severity: "high"},
				{Name: "CustomAlert", Severity: "custom"},
			},
			expected: 3,
			names:    []string{"CriticalOne", "HighAlert", "CustomAlert"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := filterRelevantAlerts(tt.input)
			if len(result) != tt.expected {
				t.Errorf("filterRelevantAlerts() returned %d alerts, want %d", len(result), tt.expected)
			}
			for i, name := range tt.names {
				if i < len(result) && result[i].Name != name {
					t.Errorf("alert[%d].Name = %q, want %q", i, result[i].Name, name)
				}
			}
		})
	}
}

// newFakeClient creates a fake Kubernetes client with the given namespaces.
func newFakeClient(t *testing.T, namespaces ...*corev1.Namespace) client.Client {
	t.Helper()
	objs := make([]client.Object, len(namespaces))
	for i, ns := range namespaces {
		objs[i] = ns
	}
	return newFakeClientWithObjects(t, objs...)
}

// newFakeClientWithObjects creates a fake Kubernetes client with arbitrary objects.
func newFakeClientWithObjects(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(objs...).Build()
}
