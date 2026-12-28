package micro

import (
	sdk "github.com/openshift-online/ocm-sdk-go"
	servicelogsv1 "github.com/openshift-online/ocm-sdk-go/servicelogs/v1"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	k8sclient "github.com/openshift/configuration-anomaly-detection/pkg/k8s"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/notewriter"
	"github.com/openshift/configuration-anomaly-detection/pkg/pullsecret"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

const (
	PullSecretSLSummary     = "Action required: Review your cluster pull secret"
	pullSecretSLDescription = "Red Hat has detected an issue with this cluster's pull secret that may " +
		"prevent upgrades and other cluster operations. The pull secret on the cluster does not match " +
		"the expected configuration in your Red Hat account. Please review and update your pull secret " +
		"following the instructions at https://access.redhat.com/solutions/4844461."
)

// PullSecret validates the cluster's pull secret against OCM.
// Always returns Done: true — both valid and invalid pull secrets are
// terminal findings (valid → escalate, invalid → send SL + silence).
func PullSecret(k8sClient k8sclient.Client, ocmConn *sdk.Connection, userID, ocmEmail string, notes *notewriter.NoteWriter) (Result, error) {
	secret, err := pullsecret.GetPullSecret(k8sClient)
	if err != nil {
		if apierrors.IsNotFound(err) {
			notes.AppendWarning("Pull secret not found on cluster")
			return Result{Done: true, Actions: []types.Action{
				executor.NewServiceLogAction(servicelogsv1.SeverityImportant, PullSecretSLSummary).
					WithDescription(pullSecretSLDescription).Build(),
				executor.Silence("Pull secret not found on cluster - sent service log to customer"),
			}}, nil
		}
		notes.AppendWarning("Failed to read pull secret from cluster: %v", err)
		return Result{Done: true, Actions: []types.Action{
			executor.Escalate("Failed to read pull secret from cluster - review notes for details"),
		}}, nil
	}

	emailValidation := pullsecret.ValidateEmailWithSecret(secret, ocmEmail)

	for _, warning := range emailValidation.Warnings {
		notes.AppendWarning("%s", warning)
	}

	if emailValidation.IsValid && len(emailValidation.Warnings) == 0 {
		notes.AppendSuccess("Pull secret email matches on cluster and in OCM.")
	}

	registryValidation, registryResults := pullsecret.ValidateRegistryCredentials(k8sClient, ocmConn, userID, ocmEmail)

	for _, regResult := range registryResults {
		if regResult.Error != nil {
			logging.Debugf("Registry '%s': error=%v", regResult.Registry, regResult.Error)
		} else {
			logging.Debugf("Registry '%s': emailMatch=%v, tokenMatch=%v", regResult.Registry, regResult.EmailMatch, regResult.TokenMatch)
		}
	}

	for _, warning := range registryValidation.Warnings {
		notes.AppendWarning("%s", warning)
	}

	if emailValidation.IsValid && registryValidation.IsValid {
		return Result{
			Done: true,
			Actions: []types.Action{
				executor.Escalate("Pull secret is valid - investigation complete"),
			},
		}, nil
	}

	confirmedIssue := !emailValidation.IsValid
	if !confirmedIssue {
		for _, rr := range registryResults {
			// Email mismatch is confirmed whenever the check ran (EmailCluster is set),
			// even if a later token decode error also set rr.Error.
			if rr.EmailCluster != "" && !rr.EmailMatch {
				confirmedIssue = true
				break
			}
			if rr.Error == nil && !rr.TokenMatch {
				confirmedIssue = true
				break
			}
		}
	}

	if confirmedIssue {
		return Result{Done: true, Actions: []types.Action{
			executor.NewServiceLogAction(servicelogsv1.SeverityImportant, PullSecretSLSummary).
				WithDescription(pullSecretSLDescription).Build(),
			executor.Silence("Pull secret issue detected - sent service log to customer"),
		}}, nil
	}

	return Result{Done: true, Actions: []types.Action{
		executor.Escalate("Registry credential validation inconclusive - review notes for details"),
	}}, nil
}
