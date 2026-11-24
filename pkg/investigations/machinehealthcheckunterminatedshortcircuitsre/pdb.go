/*
machinehealthcheckunterminatedshortcircuitsre defines the investigation logic for the MachineHealthCheckUnterminatedShortCircuitSRE alert
*/
package machinehealthcheckunterminatedshortcircuitsre

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	servicelogsv1 "github.com/openshift-online/ocm-sdk-go/servicelogs/v1"
	"github.com/openshift/configuration-anomaly-detection/pkg/ocm"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	ktypes "k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// drainStallThreshold is how long a node must carry the unschedulable taint before its drain is
	// treated as stalled rather than merely in progress.
	//
	// NOTE: pkg/investigations/pdbblockingnodedrain carries an equivalent constant and a
	// correlation-based (rather than log-based) implementation of the detection below, and
	// clusterhealthcheck.checkRestrictivePDBs carries a third, node-agnostic variant. The three are
	// deliberately kept separate for now; consolidating them is tracked as follow-up work.
	drainStallThreshold = 10 * time.Minute

	// customerPDBTemplateURL is the managed-notifications template the SOP prescribes for a
	// customer-managed PDB blocking a drain
	customerPDBTemplateURL = "https://raw.githubusercontent.com/openshift/managed-notifications/master/osd/customer_pdb_preventing_drain.json"

	// customerPodTemplateURL is the template the SOP prescribes when the drain is blocked by a pod
	// that will not terminate, rather than by a disruption budget
	customerPodTemplateURL = "https://raw.githubusercontent.com/openshift/managed-notifications/master/osd/customer_pod_preventing_drain.json"
)

// blockerKind distinguishes the two causes the SOP routes to different service logs
type blockerKind string

const (
	// blockerPDB means a PodDisruptionBudget refused the eviction
	blockerPDB blockerKind = "pdb"
	// blockerPod means the eviction was accepted but the pod never terminated
	blockerPod blockerKind = "pod"
)

// drainBlocker describes a PodDisruptionBudget preventing a node from completing its drain.
//
// The pod and namespace come from the machine-controller log - that is, from the component actually
// performing the drain. The PDB fields are then filled in by a namespace-scoped lookup, so the note
// can name the object a responder has to edit.
type drainBlocker struct {
	// Kind is why the drain is blocked, which decides the service log the SOP prescribes
	Kind blockerKind
	// Node is the name of the stalled node
	Node string
	// Pod and Namespace identify the workload the eviction was refused for
	Namespace string
	Pod       string
	// Name is the PodDisruptionBudget's name. Empty when the log proved a PDB is blocking but no
	// matching PDB could be resolved.
	Name string
	// Constraint is the human-readable spec field doing the blocking,
	// e.g. "minAvailable: 3" or "maxUnavailable: 0"
	Constraint string
	// CurrentHealthy and ExpectedPods mirror the PDB's .status
	CurrentHealthy int32
	ExpectedPods   int32
	// IsPlatformManaged is true when the PDB lives in a Red Hat-managed namespace, which changes who
	// is expected to remediate it
	IsPlatformManaged bool
	// Evidence is the machine-controller log line the finding rests on
	Evidence string
}

// summarize renders the blocker as a recommendation note, including how long the drain has stalled
func (b drainBlocker) summarize(drainDuration time.Duration) string {
	var cause string
	if b.Kind == blockerPDB {
		pdb := "could not be identified (no PodDisruptionBudget in the namespace selects this pod)"
		if b.Name != "" {
			pdb = fmt.Sprintf("%s/%s (%s, healthy: %d/%d)", b.Namespace, b.Name, b.Constraint, b.CurrentHealthy, b.ExpectedPods)
		}
		cause = fmt.Sprintf("machine-controller cannot evict pod %s/%s because of a PodDisruptionBudget: %s", b.Namespace, b.Pod, pdb)
	} else {
		cause = fmt.Sprintf("machine-controller evicted pod %s/%s but it never terminated", b.Namespace, b.Pod)
	}

	return fmt.Sprintf("drain stalled for %s. %s\n    evidence: %s", drainDuration.Truncate(time.Second), cause, b.Evidence)
}

// stalledDrainDuration reports how long the node has been draining, and whether that exceeds
// drainStallThreshold.
//
// "Draining" is identified by the node.kubernetes.io/unschedulable NoSchedule taint specifically,
// rather than by any NoSchedule taint: a node can legitimately carry unrelated NoSchedule taints
// (dedicated workloads, custom taints set by the customer) without being drained at all, and
// treating those as a drain produces false positives.
func stalledDrainDuration(node corev1.Node) (time.Duration, bool) {
	taint, found := findUnschedulableTaint(node)
	if !found {
		return 0, false
	}
	// Without a TimeAdded we cannot tell how long the drain has been running, so we cannot claim it
	// is stalled. See SREP-1975.
	if taint.TimeAdded == nil {
		return 0, false
	}
	duration := time.Since(taint.TimeAdded.Time)
	if duration <= drainStallThreshold {
		return duration, false
	}
	return duration, true
}

// findUnschedulableTaint returns the node's cordon taint, if present
func findUnschedulableTaint(node corev1.Node) (corev1.Taint, bool) {
	for _, taint := range node.Spec.Taints {
		if taint.Key == corev1.TaintNodeUnschedulable && taint.Effect == corev1.TaintEffectNoSchedule {
			return taint, true
		}
	}
	return corev1.Taint{}, false
}

// resolveBlocker turns what the machine-controller log reported into a finding the responder can
// act on: it attributes the stuck eviction to a node, and - for a disruption budget - names the PDB
// that refused it.
//
// The eviction API's refusal does not say which PDB it enforced, so that is resolved here: fetch
// the pod for its labels, then check only the PDBs in that one namespace. Both calls are
// namespace-scoped, which is why this stays cheap even on large clusters.
//
// Returns false when the blocker is a PDB but no PDB in the namespace both selects the pod and
// currently forbids disruption. The finding is still worth reporting in that case - the log already
// proved an eviction was refused - so the partially-filled blocker is returned regardless.
func resolveBlocker(ctx context.Context, k8scli client.Client, found evictionBlocker) (drainBlocker, bool, error) {
	kind := blockerPod
	if found.DisruptionBudget {
		kind = blockerPDB
	}
	blocker := drainBlocker{
		Kind:              kind,
		Namespace:         found.Namespace,
		Pod:               found.Pod,
		Evidence:          found.Line,
		IsPlatformManaged: isPlatformNamespace(found.Namespace),
	}

	if found.Namespace == "" || found.Pod == "" {
		return blocker, false, nil
	}

	pod := &corev1.Pod{}
	if err := k8scli.Get(ctx, ktypes.NamespacedName{Namespace: found.Namespace, Name: found.Pod}, pod); err != nil {
		return blocker, false, fmt.Errorf("failed to get pod %s/%s: %w", found.Namespace, found.Pod, err)
	}
	// The machine-controller log does not say which node the stuck eviction belongs to, but the pod
	// it named does, so the finding can be attributed exactly rather than guessed.
	blocker.Node = pod.Spec.NodeName

	// Only a disruption budget needs resolving to a named object; a pod that will not terminate is
	// already fully identified.
	if kind != blockerPDB {
		return blocker, true, nil
	}

	pdbList := &policyv1.PodDisruptionBudgetList{}
	if err := k8scli.List(ctx, pdbList, client.InNamespace(found.Namespace)); err != nil {
		return blocker, false, fmt.Errorf("failed to list poddisruptionbudgets in %s: %w", found.Namespace, err)
	}

	// Sorted so that a pod covered by more than one PDB always reports the same one.
	candidates := make([]policyv1.PodDisruptionBudget, 0, len(pdbList.Items))
	for _, pdb := range pdbList.Items {
		if pdb.Status.DisruptionsAllowed != 0 {
			continue
		}
		selector, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
		if err != nil {
			return blocker, false, fmt.Errorf("failed to parse selector for poddisruptionbudget %s/%s: %w", pdb.Namespace, pdb.Name, err)
		}
		if !selector.Matches(labels.Set(pod.Labels)) {
			continue
		}
		candidates = append(candidates, pdb)
	}
	if len(candidates) == 0 {
		return blocker, false, nil
	}
	sort.Slice(candidates, func(a, b int) bool { return candidates[a].Name < candidates[b].Name })

	pdb := candidates[0]
	blocker.Name = pdb.Name
	blocker.Constraint = describeConstraint(pdb)
	blocker.CurrentHealthy = pdb.Status.CurrentHealthy
	blocker.ExpectedPods = pdb.Status.ExpectedPods
	return blocker, true, nil
}

// describeConstraint renders whichever of the mutually exclusive PDB spec fields is set
func describeConstraint(pdb policyv1.PodDisruptionBudget) string {
	switch {
	case pdb.Spec.MinAvailable != nil:
		return fmt.Sprintf("minAvailable: %s", pdb.Spec.MinAvailable.String())
	case pdb.Spec.MaxUnavailable != nil:
		return fmt.Sprintf("maxUnavailable: %s", pdb.Spec.MaxUnavailable.String())
	default:
		return "no minAvailable or maxUnavailable set"
	}
}

// isPlatformNamespace reports whether the namespace is Red Hat-managed. Customer-managed PDBs are
// the customer's to relax (SRE does not delete customer workloads); platform PDBs are SRE's.
func isPlatformNamespace(namespace string) bool {
	return strings.HasPrefix(namespace, "openshift-") ||
		strings.HasPrefix(namespace, "kube-") ||
		namespace == "openshift"
}

// serviceLogCommand renders the osdctl invocation that notifies the customer about the drain their
// workload is blocking.
//
// The note carries the command rather than the rendered servicelog body: it is shorter, and it
// matches how recommendationDeleteMachine already hands the responder a ready-to-run command. The
// parameters differ per template - customer_pod_preventing_drain takes no NODE.
func (b drainBlocker) serviceLogCommand(clusterID string) string {
	if b.Kind == blockerPDB {
		return fmt.Sprintf(
			"osdctl servicelog post --cluster-id %s -t %s -p NODE=%s -p POD=%s -p NAMESPACE=%s",
			clusterID, customerPDBTemplateURL, b.Node, b.Pod, b.Namespace,
		)
	}
	return fmt.Sprintf(
		"osdctl servicelog post --cluster-id %s -t %s -p POD=%s -p NAMESPACE=%s",
		clusterID, customerPodTemplateURL, b.Pod, b.Namespace,
	)
}

// serviceLog renders the managed-notifications template the SOP prescribes for this blocker.
//
// Both templates declare severity Major; Important is used here instead, matching the OSL
// HCC-alignment already applied to scpSL (ROSAENG-59901). Note also that Major was dropped from the
// servicelog severity enum in ocm-api-model v0.0.471.
func (b drainBlocker) serviceLog() ocm.ServiceLog {
	sl := ocm.ServiceLog{
		Severity:     servicelogsv1.SeverityImportant,
		ServiceName:  "SREManualAction",
		InternalOnly: false,
	}

	if b.Kind == blockerPDB {
		sl.Summary = "Action required: Pod Disruption Budget preventing Node Drain"
		sl.Description = fmt.Sprintf(
			"Your cluster is attempting to drain node `%s` but there is a pod disruption budget set that is preventing the drain. The OSD SRE team has identified the pod as `%s` running in the namespace: `%s`. Please re-schedule this pod so that the node can drain. For more information on pod disruption budgets, see https://access.redhat.com/documentation/en-us/red_hat_openshift_service_on_aws/4/html/nodes/working-with-pods#nodes-pods-pod-distruption-about_nodes-pods-configuring#.",
			b.Node, b.Pod, b.Namespace,
		)
		return sl
	}

	sl.Summary = "Action required: Pod(s) preventing Node Drain"
	sl.Description = fmt.Sprintf(
		"Your cluster is attempting to drain a node but there are pod(s) preventing the drain. The SRE team has identified the pod(s) as '%s' running in namespace(s) '%s'. Please re-schedule the impacted pod(s) so that the node can drain.",
		b.Pod, b.Namespace,
	)
	return sl
}
