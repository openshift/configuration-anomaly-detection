package machinehealthcheckunterminatedshortcircuitsre

import (
	"context"
	"strings"
	"testing"
	"time"

	servicelogsv1 "github.com/openshift-online/ocm-sdk-go/servicelogs/v1"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	k8sclient "github.com/openshift/configuration-anomaly-detection/pkg/k8s"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/notewriter"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Real machine-controller output, as documented in the KubeNodeUnschedulableSRE SOP. The first
// line is machine-api's own eviction attempt; the second is the kubectl drain helper it embeds
// reporting the eviction API's refusal.
const (
	logPDBBlocked = `2023-02-07T16:07:25.281879741Z I0207 16:07:25.281837       1 controller.go:709] evicting pod customer/web-0
2023-02-07T16:07:30.303837457Z E0207 16:07:30.303793       1 controller.go:456] error when evicting pods/"web-0" -n "customer" (will retry after 5s): Cannot evict pod as it would violate the pod's disruption budget.`

	// machine-api named the pod, and the refusal line does not repeat it
	logPDBBlockedNoNamespaceOnError = `2023-02-07T16:07:25.281879741Z I0207 16:07:25.281837       1 controller.go:709] evicting pod customer/web-0
2023-02-07T16:07:30.303837457Z E0207 16:07:30.303793       1 controller.go:456] Cannot evict pod as it would violate the pod's disruption budget.`

	// A drain stuck on a pod that will not terminate, which is NOT a PDB problem
	logPodStuckTerminating = `2023-02-07T16:07:25.281879741Z I0207 16:07:25.281837       1 controller.go:709] evicting pod customer/web-0
2023-02-07T16:07:45.303837457Z W0207 16:07:45.303793       1 controller.go:456] drain failed for machine "mycluster-m5-24xl-us-east-1c-bfq9l": error when waiting for pod "web-0" terminating: global timeout reached: 20s`

	logQuiet = `2023-02-07T16:07:25.281879741Z I0207 16:07:25.281837       1 controller.go:201] reconciling machine`
)

// stubDrainLogFetcher returns a canned machine-controller log
type stubDrainLogFetcher struct {
	log string
	err error
}

func (s stubDrainLogFetcher) fetch(_ context.Context, _ k8sclient.Client) (string, error) {
	return s.log, s.err
}

func Test_parseEvictionBlocker(t *testing.T) {
	tests := []struct {
		name          string
		log           string
		wantFound     bool
		wantNamespace string
		wantPod       string
		// wantPDB is whether the blocker should be attributed to a disruption budget
		wantPDB bool
	}{
		{
			name:          "pdb refusal naming pod and namespace",
			log:           logPDBBlocked,
			wantFound:     true,
			wantPDB:       true,
			wantNamespace: "customer",
			wantPod:       "web-0",
		},
		{
			name: "pdb refusal falls back to the preceding evicting-pod line",
			log:  logPDBBlockedNoNamespaceOnError,
			// The refusal itself is not self-describing, so the pod identity has to come from the
			// `evicting pod ns/name` line logged just before it.
			wantFound:     true,
			wantPDB:       true,
			wantNamespace: "customer",
			wantPod:       "web-0",
		},
		{
			name:          "pod stuck terminating is reported as a non-pdb block",
			log:           logPodStuckTerminating,
			wantFound:     true,
			wantPDB:       false,
			wantNamespace: "customer",
			wantPod:       "web-0",
		},
		{
			name:      "quiet log reports nothing",
			log:       logQuiet,
			wantFound: false,
		},
		{
			name:      "empty log reports nothing",
			log:       "",
			wantFound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, found := parseEvictionBlocker(tt.log)
			if found != tt.wantFound {
				t.Fatalf("expected found = %t, got %t (%#v)", tt.wantFound, found, got)
			}
			if !found {
				return
			}
			if got.DisruptionBudget != tt.wantPDB {
				t.Errorf("expected DisruptionBudget = %t, got %t", tt.wantPDB, got.DisruptionBudget)
			}
			if got.Namespace != tt.wantNamespace {
				t.Errorf("expected namespace %q, got %q", tt.wantNamespace, got.Namespace)
			}
			if got.Pod != tt.wantPod {
				t.Errorf("expected pod %q, got %q", tt.wantPod, got.Pod)
			}
			if got.Line == "" {
				t.Error("expected the raw log line to be retained as evidence")
			}
		})
	}
}

// Test_parseEvictionBlocker_takesMostRecent verifies the scan keeps the latest refusal, since the
// log is chronological and older entries may name a pod that has since been evicted.
func Test_parseEvictionBlocker_takesMostRecent(t *testing.T) {
	log := `I0207 16:00:00.0 1 controller.go:456] error when evicting pods/"old-0" -n "stale" (will retry after 5s): Cannot evict pod as it would violate the pod's disruption budget.
I0207 16:07:30.0 1 controller.go:456] error when evicting pods/"web-0" -n "customer" (will retry after 5s): Cannot evict pod as it would violate the pod's disruption budget.`

	got, found := parseEvictionBlocker(log)
	if !found {
		t.Fatal("expected a blocker")
	}
	if got.Namespace != "customer" || got.Pod != "web-0" {
		t.Errorf("expected the most recent refusal (customer/web-0), got %s/%s", got.Namespace, got.Pod)
	}
}

func Test_resolveBlocker(t *testing.T) {
	tests := []struct {
		name           string
		objects        []client.Object
		namespace      string
		pod            string
		wantNamed      bool
		wantErr        bool
		wantName       string
		wantConstraint string
		wantNode       string
		wantPlatform   bool
		// podKind drives a non-PDB blocker (a pod that was evicted but never terminated)
		podKind bool
	}{
		{
			name:      "empty identifiers resolve to nothing",
			namespace: "",
			pod:       "",
			wantNamed: false,
		},
		{
			name:      "missing pod is an error",
			objects:   []client.Object{newBlockingPDB("customer", "web-pdb", minAvailable(2))},
			namespace: "customer",
			pod:       "web-0",
			wantNamed: false,
			wantErr:   true,
		},
		{
			name: "pdb selecting the pod is named",
			objects: []client.Object{
				newBlockingPDB("customer", "web-pdb", minAvailable(2)),
				newPod("customer", "web-0", "stalled", map[string]string{"app": "web"}),
			},
			namespace:      "customer",
			pod:            "web-0",
			wantNamed:      true,
			wantName:       "web-pdb",
			wantConstraint: "minAvailable: 2",
			wantNode:       "stalled",
			wantPlatform:   false,
		},
		{
			name: "platform namespace is classified as platform-managed",
			objects: []client.Object{
				newBlockingPDB("openshift-monitoring", "prom-pdb", maxUnavailable(0)),
				newPod("openshift-monitoring", "prometheus-k8s-0", "stalled", map[string]string{"app": "web"}),
			},
			namespace:      "openshift-monitoring",
			pod:            "prometheus-k8s-0",
			wantNamed:      true,
			wantName:       "prom-pdb",
			wantConstraint: "maxUnavailable: 0",
			wantNode:       "stalled",
			wantPlatform:   true,
		},
		{
			name: "pdb allowing disruptions is not named",
			objects: []client.Object{
				func() client.Object {
					pdb := newBlockingPDB("customer", "web-pdb", minAvailable(2))
					pdb.Status.DisruptionsAllowed = 1
					return pdb
				}(),
				newPod("customer", "web-0", "stalled", map[string]string{"app": "web"}),
			},
			namespace: "customer",
			pod:       "web-0",
			wantNamed: false,
			// The node still resolves, because the pod was read successfully
			wantNode: "stalled",
		},
		{
			name: "pdb not selecting the pod is not named",
			objects: []client.Object{
				newBlockingPDB("customer", "web-pdb", minAvailable(2)),
				newPod("customer", "db-0", "stalled", map[string]string{"app": "db"}),
			},
			namespace: "customer",
			pod:       "db-0",
			wantNamed: false,
			wantNode:  "stalled",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClient, err := newFakeClient(tt.objects...)
			if err != nil {
				t.Fatalf("failed to create fake client: %v", err)
			}

			got, named, err := resolveBlocker(context.TODO(), fakeClient, evictionBlocker{
				Namespace:        tt.namespace,
				Pod:              tt.pod,
				DisruptionBudget: !tt.podKind,
				Line:             "evidence line",
			})
			if (err != nil) != tt.wantErr {
				t.Fatalf("wanted error = %t, got %v", tt.wantErr, err)
			}
			if named != tt.wantNamed {
				t.Fatalf("expected named = %t, got %t (%#v)", tt.wantNamed, named, got)
			}
			if got.Node != tt.wantNode {
				t.Errorf("expected node %q, got %q", tt.wantNode, got.Node)
			}
			if !named {
				return
			}
			if got.Name != tt.wantName {
				t.Errorf("expected PDB name %q, got %q", tt.wantName, got.Name)
			}
			if got.Constraint != tt.wantConstraint {
				t.Errorf("expected constraint %q, got %q", tt.wantConstraint, got.Constraint)
			}
			if got.IsPlatformManaged != tt.wantPlatform {
				t.Errorf("expected IsPlatformManaged = %t, got %t", tt.wantPlatform, got.IsPlatformManaged)
			}
		})
	}
}

func TestInvestigation_recommendStuckDrain(t *testing.T) {
	tests := []struct {
		name            string
		setup           func(i *Investigation)
		node            string
		wantStalled     bool
		wantAction      recommendedAction
		wantNotes       string
		wantQueuedForSL bool
	}{
		{
			name:        "node that is not draining is left to the caller",
			setup:       func(_ *Investigation) {},
			node:        "healthy",
			wantStalled: false,
		},
		{
			name: "stalled drain with no pdb blames something else",
			setup: func(i *Investigation) {
				i.stalledDrains["stalled"] = time.Hour
			},
			node:        "stalled",
			wantStalled: true,
			wantAction:  recommendationInvestigateNode,
			wantNotes:   "machine-controller did not report a failing eviction",
		},
		{
			name: "customer pdb is queued for a service log",
			setup: func(i *Investigation) {
				i.stalledDrains["stalled"] = time.Hour
				i.drainBlockers["stalled"] = []drainBlocker{{
					Kind:           blockerPDB,
					Node:           "stalled",
					Namespace:      "customer",
					Pod:            "web-0",
					Name:           "web-pdb",
					Constraint:     "minAvailable: 2",
					CurrentHealthy: 2,
					ExpectedPods:   2,
					Evidence:       "error when evicting pods/\"web-0\" -n \"customer\"",
				}}
			},
			node:            "stalled",
			wantStalled:     true,
			wantAction:      recommendationCustomerPDBBlockingDrain,
			wantNotes:       "customer/web-pdb",
			wantQueuedForSL: true,
		},
		{
			name: "platform pdb is not queued for a service log",
			setup: func(i *Investigation) {
				i.stalledDrains["stalled"] = time.Hour
				i.drainBlockers["stalled"] = []drainBlocker{{
					Kind:              blockerPDB,
					Node:              "stalled",
					Namespace:         "openshift-monitoring",
					Pod:               "prometheus-k8s-0",
					Name:              "prom-pdb",
					Constraint:        "maxUnavailable: 0",
					IsPlatformManaged: true,
					Evidence:          "Cannot evict pod as it would violate the pod's disruption budget",
				}}
			},
			node:            "stalled",
			wantStalled:     true,
			wantAction:      recommendationPlatformPDBBlockingDrain,
			wantNotes:       "openshift-monitoring/prom-pdb",
			wantQueuedForSL: false,
		},
		{
			name: "unidentified pdb is still reported with its evidence",
			setup: func(i *Investigation) {
				i.stalledDrains["stalled"] = time.Hour
				i.drainBlockers["stalled"] = []drainBlocker{{
					Kind:      blockerPDB,
					Node:      "stalled",
					Namespace: "customer",
					Pod:       "web-0",
					Evidence:  "Cannot evict pod as it would violate the pod's disruption budget",
				}}
			},
			node:            "stalled",
			wantStalled:     true,
			wantAction:      recommendationCustomerPDBBlockingDrain,
			wantNotes:       "could not be identified",
			wantQueuedForSL: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			i, err := newTestInvestigation()
			if err != nil {
				t.Fatalf("failed to create test investigation: %v", err)
			}
			tt.setup(&i)

			got := i.recommendStuckDrain(tt.node)
			if got != tt.wantStalled {
				t.Fatalf("expected stalled = %t, got %t", tt.wantStalled, got)
			}
			if !tt.wantStalled {
				if len(i.recommendations) != 0 {
					t.Errorf("expected no recommendations for a non-draining node, got %#v", i.recommendations)
				}
				return
			}

			recs := i.recommendations[tt.wantAction]
			if len(recs) != 1 {
				t.Fatalf("expected exactly one %q recommendation, got %d", tt.wantAction, len(recs))
			}
			if !strings.Contains(recs[0].notes, tt.wantNotes) {
				t.Errorf("expected note containing %q, got %q", tt.wantNotes, recs[0].notes)
			}

			if tt.wantQueuedForSL && len(i.customerBlockers) != 1 {
				t.Errorf("expected one blocker queued for a service log, got %d", len(i.customerBlockers))
			}
			if !tt.wantQueuedForSL && len(i.customerBlockers) != 0 {
				t.Errorf("expected no blocker queued for a service log, got %d", len(i.customerBlockers))
			}
		})
	}
}

// TestInvestigation_Run_CustomerPDBServiceLog verifies the end-to-end contract: a customer PDB
// blocking the drain of a healthcheck-managed node is always described in the PagerDuty note, with
// the osdctl command the responder can run. The service log itself is only dispatched by CAD once
// CAD_EXPERIMENTAL_ENABLED is set.
func TestInvestigation_Run_CustomerPDBServiceLog(t *testing.T) {
	// A machine that is NOT deleting, to prove the drain check no longer depends on
	// machine.DeletionTimestamp (the `oc scale machineset --replicas=0` scenario).
	machine := newWorkerMachine("scaling-down")
	machine.Status.NodeRef = &corev1.ObjectReference{Kind: "Node", Name: "stalled"}

	objects := []client.Object{
		newFailingMachineHealthCheck(),
		machine,
		newDrainingNode("stalled", time.Hour),
		newBlockingPDB("customer", "web-pdb", minAvailable(2)),
		newPod("customer", "web-0", "stalled", map[string]string{"app": "web"}),
	}

	for _, sendAutomatically := range []bool{false, true} {
		name := "command is offered and nothing is sent"
		if sendAutomatically {
			name = "service log is sent automatically"
		}
		t.Run(name, func(t *testing.T) {
			if sendAutomatically {
				t.Setenv("CAD_EXPERIMENTAL_ENABLED", "true")
			} else {
				t.Setenv("CAD_EXPERIMENTAL_ENABLED", "")
			}

			fakeClient, err := newFakeClient(objects...)
			if err != nil {
				t.Fatalf("failed to create fake client: %v", err)
			}

			notes := notewriter.New("testing", logging.RawLogger)
			rb := &investigation.ResourceBuilderMock{
				Resources: &investigation.Resources{
					Cluster:   newTestCluster("test-cluster"),
					K8sClient: clientImpl{fakeClient},
					Notes:     notes,
				},
			}

			i := &Investigation{drainLogs: stubDrainLogFetcher{log: logPDBBlocked}}
			result, err := i.Run(rb)
			if err != nil {
				t.Fatalf("unexpected error from Run(): %v", err)
			}

			// The blocker itself must always be reported, either way.
			recs := i.recommendations[recommendationCustomerPDBBlockingDrain]
			if len(recs) != 1 {
				t.Fatalf("expected one customer-PDB recommendation, got %d", len(recs))
			}
			for _, want := range []string{"customer/web-pdb", "web-0", "evidence:"} {
				if !strings.Contains(recs[0].notes, want) {
					t.Errorf("expected the recommendation to mention %q, got %q", want, recs[0].notes)
				}
			}

			gotServiceLog := hasActionType(result.Actions, executor.ActionTypeServiceLog)
			if gotServiceLog != sendAutomatically {
				t.Errorf("expected service log action = %t, got %t", sendAutomatically, gotServiceLog)
			}

			noteText := notes.String()
			if sendAutomatically {
				if strings.Contains(noteText, "osdctl servicelog post") {
					t.Errorf("did not expect a manual command once CAD sends the service log itself, got:\n%s", noteText)
				}
			} else {
				// The responder gets a runnable command with every template parameter filled in.
				for _, want := range []string{
					"osdctl servicelog post --cluster-id test-cluster",
					"customer_pdb_preventing_drain.json",
					"-p NODE=stalled",
					"-p POD=web-0",
					"-p NAMESPACE=customer",
				} {
					if !strings.Contains(noteText, want) {
						t.Errorf("expected the note to contain %q, got:\n%s", want, noteText)
					}
				}
			}

			// The investigation stays escalate-only either way: no silencing on a PDB finding.
			if !hasActionType(result.Actions, executor.ActionTypeEscalateIncident) {
				t.Errorf("expected the incident to be escalated")
			}
			if hasActionType(result.Actions, executor.ActionTypeSilenceIncident) {
				t.Errorf("did not expect the incident to be silenced")
			}
		})
	}
}

// TestInvestigation_Run_CustomerPodServiceLog covers the other cause the SOP routes separately: a
// customer pod that was evicted but never terminated gets the customer_pod_preventing_drain
// command, which unlike the PDB template takes no NODE parameter.
func TestInvestigation_Run_CustomerPodServiceLog(t *testing.T) {
	machine := newWorkerMachine("scaling-down")
	machine.Status.NodeRef = &corev1.ObjectReference{Kind: "Node", Name: "stalled"}

	fakeClient, err := newFakeClient(
		newFailingMachineHealthCheck(),
		machine,
		newDrainingNode("stalled", time.Hour),
		newPod("customer", "web-0", "stalled", map[string]string{"app": "web"}),
	)
	if err != nil {
		t.Fatalf("failed to create fake client: %v", err)
	}

	notes := notewriter.New("testing", logging.RawLogger)
	rb := &investigation.ResourceBuilderMock{
		Resources: &investigation.Resources{
			Cluster:   newTestCluster("test-cluster"),
			K8sClient: clientImpl{fakeClient},
			Notes:     notes,
		},
	}

	i := &Investigation{drainLogs: stubDrainLogFetcher{log: logPodStuckTerminating}}
	if _, err := i.Run(rb); err != nil {
		t.Fatalf("unexpected error from Run(): %v", err)
	}

	recs := i.recommendations[recommendationCustomerPodBlockingDrain]
	if len(recs) != 1 {
		t.Fatalf("expected one customer-pod recommendation, got %d", len(recs))
	}
	if !strings.Contains(recs[0].notes, "never terminated") {
		t.Errorf("expected the note to say the pod never terminated, got %q", recs[0].notes)
	}

	noteText := notes.String()
	for _, want := range []string{
		"osdctl servicelog post --cluster-id test-cluster",
		"customer_pod_preventing_drain.json",
		"-p POD=web-0",
		"-p NAMESPACE=customer",
	} {
		if !strings.Contains(noteText, want) {
			t.Errorf("expected the note to contain %q, got:\n%s", want, noteText)
		}
	}
	// The pod template declares no NODE parameter, so passing one would be rejected by osdctl.
	if strings.Contains(noteText, "-p NODE=") {
		t.Errorf("customer_pod_preventing_drain takes no NODE parameter, got:\n%s", noteText)
	}
}

// TestInvestigation_Run_DrainLogUnavailable verifies CAD degrades to a plain stalled-drain report
// rather than failing when the machine-controller log cannot be read - the case the correlation
// approach would have covered and this one cannot.
func TestInvestigation_Run_DrainLogUnavailable(t *testing.T) {
	machine := newWorkerMachine("scaling-down")
	machine.Status.NodeRef = &corev1.ObjectReference{Kind: "Node", Name: "stalled"}

	fakeClient, err := newFakeClient(
		newFailingMachineHealthCheck(),
		machine,
		newDrainingNode("stalled", time.Hour),
	)
	if err != nil {
		t.Fatalf("failed to create fake client: %v", err)
	}

	notes := notewriter.New("testing", logging.RawLogger)
	rb := &investigation.ResourceBuilderMock{
		Resources: &investigation.Resources{
			Cluster:   newTestCluster("test-cluster"),
			K8sClient: clientImpl{fakeClient},
			Notes:     notes,
		},
	}

	i := &Investigation{drainLogs: stubDrainLogFetcher{err: context.DeadlineExceeded}}
	result, err := i.Run(rb)
	if err != nil {
		t.Fatalf("unexpected error from Run(): %v", err)
	}

	if !strings.Contains(notes.String(), "could not read the machine-controller log") {
		t.Errorf("expected the note to say the log could not be read, got:\n%s", notes.String())
	}
	// The stall is still reported, just without a cause.
	recs := i.recommendations[recommendationInvestigateNode]
	if len(recs) != 1 {
		t.Fatalf("expected the stalled node to still be reported, got %d recommendations", len(recs))
	}
	if hasActionType(result.Actions, executor.ActionTypeServiceLog) {
		t.Error("did not expect a service log when the cause is unknown")
	}
}

func Test_drainBlocker_serviceLogCommand(t *testing.T) {
	tests := []struct {
		name    string
		blocker drainBlocker
		want    string
	}{
		{
			name: "a disruption budget uses the pdb template, which takes NODE",
			blocker: drainBlocker{
				Kind:      blockerPDB,
				Node:      "ip-10-0-1-1.ec2.internal",
				Namespace: "default",
				Pod:       "test-cad-7c9f",
				Name:      "test-cad",
			},
			want: "osdctl servicelog post --cluster-id 2abc123 -t " + customerPDBTemplateURL +
				" -p NODE=ip-10-0-1-1.ec2.internal -p POD=test-cad-7c9f -p NAMESPACE=default",
		},
		{
			// customer_pod_preventing_drain declares no NODE parameter, so passing one would fail
			name: "a pod that will not terminate uses the pod template, which does not",
			blocker: drainBlocker{
				Kind:      blockerPod,
				Node:      "ip-10-0-1-1.ec2.internal",
				Namespace: "default",
				Pod:       "test-cad-7c9f",
			},
			want: "osdctl servicelog post --cluster-id 2abc123 -t " + customerPodTemplateURL +
				" -p POD=test-cad-7c9f -p NAMESPACE=default",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.blocker.serviceLogCommand("2abc123"); got != tt.want {
				t.Errorf("unexpected command:\n got: %s\nwant: %s", got, tt.want)
			}
		})
	}
}

func Test_describeConstraint(t *testing.T) {
	tests := []struct {
		name string
		pdb  policyv1.PodDisruptionBudget
		want string
	}{
		{
			name: "minAvailable int",
			pdb:  *newBlockingPDB("ns", "p", minAvailable(3)),
			want: "minAvailable: 3",
		},
		{
			name: "maxUnavailable int",
			pdb:  *newBlockingPDB("ns", "p", maxUnavailable(0)),
			want: "maxUnavailable: 0",
		},
		{
			name: "minAvailable percentage",
			pdb: *newBlockingPDB("ns", "p", func(pdb *policyv1.PodDisruptionBudget) {
				v := intstr.FromString("100%")
				pdb.Spec.MinAvailable = &v
			}),
			want: "minAvailable: 100%",
		},
		{
			name: "neither field set",
			pdb:  *newBlockingPDB("ns", "p"),
			want: "no minAvailable or maxUnavailable set",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describeConstraint(tt.pdb); got != tt.want {
				t.Errorf("expected %q, got %q", tt.want, got)
			}
		})
	}
}

func Test_isPlatformNamespace(t *testing.T) {
	tests := map[string]bool{
		"openshift-monitoring":  true,
		"openshift-machine-api": true,
		"kube-system":           true,
		"openshift":             true,
		// The testing/ fixtures put the customer workload in default, so it must not be platform
		"default":      false,
		"customer-app": false,
		"openshiftish": false,
	}
	for namespace, want := range tests {
		t.Run(namespace, func(t *testing.T) {
			if got := isPlatformNamespace(namespace); got != want {
				t.Errorf("isPlatformNamespace(%q) = %t, want %t", namespace, got, want)
			}
		})
	}
}

func Test_drainBlocker_serviceLog(t *testing.T) {
	sl := drainBlocker{
		Kind:      blockerPDB,
		Node:      "ip-10-0-1-1.ec2.internal",
		Namespace: "customer",
		Pod:       "web-0",
		Name:      "web-pdb",
	}.serviceLog()

	if sl.Severity != servicelogsv1.SeverityImportant {
		t.Errorf("expected severity %q, got %q", servicelogsv1.SeverityImportant, sl.Severity)
	}
	if sl.ServiceName != "SREManualAction" {
		t.Errorf("expected service name SREManualAction, got %q", sl.ServiceName)
	}
	if sl.InternalOnly {
		t.Error("expected a customer-visible service log")
	}
	// The template's NODE, POD and NAMESPACE parameters must all be substituted.
	for _, want := range []string{"ip-10-0-1-1.ec2.internal", "web-0", "customer"} {
		if !strings.Contains(sl.Description, want) {
			t.Errorf("expected description to contain %q, got %q", want, sl.Description)
		}
	}
}

// newBlockingPDB returns a PDB that allows no disruptions and selects pods labelled app=web
func newBlockingPDB(namespace, name string, opts ...func(*policyv1.PodDisruptionBudget)) *policyv1.PodDisruptionBudget {
	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: policyv1.PodDisruptionBudgetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		},
		Status: policyv1.PodDisruptionBudgetStatus{
			DisruptionsAllowed: 0,
			CurrentHealthy:     2,
			ExpectedPods:       2,
		},
	}
	for _, opt := range opts {
		opt(pdb)
	}
	return pdb
}

func minAvailable(n int32) func(*policyv1.PodDisruptionBudget) {
	return func(pdb *policyv1.PodDisruptionBudget) {
		v := intstr.FromInt32(n)
		pdb.Spec.MinAvailable = &v
	}
}

func maxUnavailable(n int32) func(*policyv1.PodDisruptionBudget) {
	return func(pdb *policyv1.PodDisruptionBudget) {
		v := intstr.FromInt32(n)
		pdb.Spec.MaxUnavailable = &v
	}
}

func newPod(namespace, name, nodeName string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels},
		Spec:       corev1.PodSpec{NodeName: nodeName},
	}
}
