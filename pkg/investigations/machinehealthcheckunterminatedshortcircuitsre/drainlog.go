/*
machinehealthcheckunterminatedshortcircuitsre defines the investigation logic for the MachineHealthCheckUnterminatedShortCircuitSRE alert
*/
package machinehealthcheckunterminatedshortcircuitsre

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"

	machineutil "github.com/openshift/configuration-anomaly-detection/pkg/investigations/utils/machine"
	k8sclient "github.com/openshift/configuration-anomaly-detection/pkg/k8s"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The constants below mirror the "Check if the node is failing to complete drain" step of the
// KubeNodeUnschedulableSRE SOP, which is the long-standing manual procedure for this:
//
//	oc logs -n openshift-machine-api \
//	  $(oc get po -l k8s-app=controller --no-headers -n openshift-machine-api | awk '{ print $1 }') \
//	  --tail 150 --timestamps -c machine-controller | grep "${MACHINE}\|evicting pod"
//
// https://github.com/openshift/ops-sop/blob/master/v4/alerts/KubeNodeUnschedulableSRE.md
const (
	machineControllerContainer = "machine-controller"
	machineControllerTailLines = 150
)

// machineControllerSelector is the `-l k8s-app=controller` from the SOP command
var machineControllerSelector = client.MatchingLabels{"k8s-app": "controller"}

var (
	// machine-api logs its own eviction attempts as `evicting pod <namespace>/<name>`
	evictingPodPattern = regexp.MustCompile(`evicting pod ([a-z0-9][-a-z0-9.]*)/(\S+)`)

	// the kubectl drain helper machine-api embeds reports failures as
	// `error when evicting pods/"<name>" -n "<namespace>" (will retry after 5s): <reason>`.
	// This format has been stable across kubectl v0.21 through v0.36.
	evictionFailurePattern = regexp.MustCompile(`error when evicting pods?/"([^"]+)" -n "([^"]+)"`)

	// a pod that was accepted for eviction but never terminated, e.g.
	// `drain failed for machine "x": error when waiting for pod "web-0" terminating: global timeout reached: 20s`
	waitingForPodPattern = regexp.MustCompile(`error when waiting for pod "([^"]+)"`)

	// any line indicating the drain is not progressing, whatever the cause
	drainFailurePattern = regexp.MustCompile(`error when evicting pod|error when waiting for pod|drain failed for machine`)
)

// evictionBlocker is what the machine-controller log reports as holding a drain open.
//
// Reading this from the drainer itself is direct evidence, as opposed to inferring a block by
// correlating PodDisruptionBudget status against pod placement.
type evictionBlocker struct {
	// Namespace and Pod identify the workload the drain is stuck on. Either may be empty if the log
	// reported a disruption budget without naming the pod.
	Namespace string
	Pod       string
	// DisruptionBudget is true when the eviction was refused by a PodDisruptionBudget, as opposed to
	// a pod that simply will not terminate
	DisruptionBudget bool
	// Line is the raw log line, quoted in the PagerDuty note as evidence
	Line string
}

// drainLogFetcher retrieves the recent machine-controller log. It exists so tests can supply a
// fixture instead of a live cluster.
type drainLogFetcher interface {
	fetch(ctx context.Context, k8scli k8sclient.Client) (string, error)
}

type defaultDrainLogFetcher struct{}

// fetch reproduces the SOP's `oc logs` command against the machine-controller container
func (defaultDrainLogFetcher) fetch(ctx context.Context, k8scli k8sclient.Client) (string, error) {
	pods := &corev1.PodList{}
	err := k8scli.List(ctx, pods, client.InNamespace(machineutil.MachineNamespace), machineControllerSelector)
	if err != nil {
		return "", fmt.Errorf("failed to list machine-controller pods: %w", err)
	}
	if len(pods.Items) == 0 {
		return "", fmt.Errorf("no pods matching %v found in %s", machineControllerSelector, machineutil.MachineNamespace)
	}

	restConfig, err := k8sclient.GetRestConfig(k8scli)
	if err != nil {
		return "", fmt.Errorf("failed to get REST config: %w", err)
	}
	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return "", fmt.Errorf("failed to create kubernetes clientset: %w", err)
	}

	tail := int64(machineControllerTailLines)
	// Only the leader actually drains, but which replica holds the lease is not worth determining:
	// reading every replica's tail is cheap and the non-leaders are quiet.
	var combined strings.Builder
	var errs []string
	for _, pod := range pods.Items {
		stream, err := clientset.CoreV1().Pods(machineutil.MachineNamespace).GetLogs(pod.Name, &corev1.PodLogOptions{
			Container:  machineControllerContainer,
			TailLines:  &tail,
			Timestamps: true,
		}).Stream(ctx)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", pod.Name, err))
			continue
		}

		_, copyErr := io.Copy(&combined, stream)
		if closeErr := stream.Close(); closeErr != nil {
			logging.Warnf("failed to close log stream for %s: %v", pod.Name, closeErr)
		}
		if copyErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", pod.Name, copyErr))
		}
	}

	if combined.Len() == 0 && len(errs) > 0 {
		return "", fmt.Errorf("failed to read machine-controller logs: %s", strings.Join(errs, "; "))
	}
	return combined.String(), nil
}

// parseEvictionBlocker scans a machine-controller log for the most recent reason the drain is not
// progressing, distinguishing the two causes the SOP treats separately:
//
//   - an eviction refused by a PodDisruptionBudget, which the eviction API reports as "Cannot evict
//     pod as it would violate the pod's disruption budget"
//   - a pod that was accepted for eviction but never terminated
//
// The refusal message does not name the PDB, so only the pod and namespace are recovered here.
// Naming the PDB is a separate, namespace-scoped lookup - see resolveBlocker.
//
// Three log shapes carry the pod identity. The drain helper's eviction failure names pod and
// namespace directly; its termination timeout names only the pod; and machine-api's own
// `evicting pod ns/name` line precedes both, so it is tracked to fill in whatever is missing.
func parseEvictionBlocker(log string) (evictionBlocker, bool) {
	var pdbBlocker, podBlocker evictionBlocker
	var foundPDB, foundPod bool
	var lastEvicting evictionBlocker

	for _, line := range strings.Split(log, "\n") {
		if match := evictingPodPattern.FindStringSubmatch(line); match != nil {
			lastEvicting = evictionBlocker{Namespace: match[1], Pod: match[2]}
		}

		// A disruption budget is conclusive on its own: the eviction API's refusal is sometimes
		// logged without the surrounding "error when evicting pods/..." wrapper.
		disruptionBudget := strings.Contains(strings.ToLower(line), "disruption budget")
		if !disruptionBudget && !drainFailurePattern.MatchString(line) {
			continue
		}

		blocker := evictionBlocker{
			DisruptionBudget: disruptionBudget,
			Line:             strings.TrimSpace(line),
			Namespace:        lastEvicting.Namespace,
			Pod:              lastEvicting.Pod,
		}
		if match := evictionFailurePattern.FindStringSubmatch(line); match != nil {
			blocker.Pod = match[1]
			blocker.Namespace = match[2]
		} else if match := waitingForPodPattern.FindStringSubmatch(line); match != nil {
			// This shape names the pod but not its namespace, so the namespace stays as whatever the
			// preceding `evicting pod ns/name` line reported.
			blocker.Pod = match[1]
		}

		// Keep scanning: the log is chronological, so the last match is the current state.
		if blocker.DisruptionBudget {
			pdbBlocker, foundPDB = blocker, true
			continue
		}
		podBlocker, foundPod = blocker, true
	}

	// A disruption budget is the more specific and more actionable finding, and a termination
	// timeout is often just its downstream symptom, so it wins when both appear.
	if foundPDB {
		return pdbBlocker, true
	}
	return podBlocker, foundPod
}
