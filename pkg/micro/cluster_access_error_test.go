package micro_test

import (
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	k8sclient "github.com/openshift/configuration-anomaly-detection/pkg/k8s"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/micro"
	"github.com/openshift/configuration-anomaly-detection/pkg/notewriter"
	"github.com/openshift/configuration-anomaly-detection/pkg/testutil"
)

var _ = Describe("ClusterAccessError", func() {
	var notes *notewriter.NoteWriter

	BeforeEach(func() {
		logging.InitLogger("fatal", "", "")
		notes = notewriter.New("test", logging.RawLogger)
	})

	When("error is a K8s client error with API server unavailable", func() {
		It("should return Done, escalate, and note the kube-api failure", func() {
			err := investigation.K8SClientError{Err: k8sclient.ErrAPIServerUnavailable}
			result := micro.ClusterAccessError(err, notes)
			Expect(result.Done).To(BeTrue(), "an unavailable API server should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeEscalateIncident))).
				To(BeTrue(), "an unavailable API server should escalate")
			Expect(notes.String()).To(ContainSubstring("kube-api"), "notes should mention the kube-api failure")
		})
	})

	When("error is a RestConfig error", func() {
		It("should return Done, escalate, and note the credentials failure", func() {
			err := investigation.RestConfigError{Err: fmt.Errorf("backplane failure")}
			result := micro.ClusterAccessError(err, notes)
			Expect(result.Done).To(BeTrue(), "a RestConfig error should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeEscalateIncident))).
				To(BeTrue(), "a RestConfig error should escalate")
			Expect(notes.String()).To(ContainSubstring("credentials"), "notes should mention the credentials failure")
		})
	})

	When("error is not a cluster access error", func() {
		It("should return not Done", func() {
			err := fmt.Errorf("some other error")
			result := micro.ClusterAccessError(err, notes)
			Expect(result.Done).To(BeFalse(), "unrelated errors should be left to the caller")
		})
	})
})
