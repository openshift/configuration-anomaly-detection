package micro_test

import (
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	cmv1 "github.com/openshift-online/ocm-sdk-go/clustersmgmt/v1"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/micro"
	"github.com/openshift/configuration-anomaly-detection/pkg/notewriter"
	"github.com/openshift/configuration-anomaly-detection/pkg/ocm"
	ocmmock "github.com/openshift/configuration-anomaly-detection/pkg/ocm/mock"
	"github.com/openshift/configuration-anomaly-detection/pkg/testutil"
	"go.uber.org/mock/gomock"
)

var _ = Describe("BannedUser", func() {
	var (
		mockCtrl  *gomock.Controller
		ocmClient *ocmmock.MockClient
		cluster   *cmv1.Cluster
		notes     *notewriter.NoteWriter
	)

	BeforeEach(func() {
		logging.InitLogger("fatal", "", "")
		mockCtrl = gomock.NewController(GinkgoT())
		ocmClient = ocmmock.NewMockClient(mockCtrl)
		var err error
		cluster, err = cmv1.NewCluster().ID("test-id").Build()
		Expect(err).NotTo(HaveOccurred(), "building the test cluster should succeed")
		notes = notewriter.New("test", logging.RawLogger)
	})

	AfterEach(func() {
		mockCtrl.Finish()
	})

	When("user is banned due to export control", func() {
		It("should return Done and escalate without silencing", func() {
			ocmClient.EXPECT().CheckIfUserBanned(gomock.Any()).
				Return(ocm.UserBannedError{Code: "export_control_compliance"})

			result, err := micro.BannedUser(ocmClient, cluster, notes)
			Expect(err).NotTo(HaveOccurred(), "BannedUser should not return an error for a detected ban")
			Expect(result.Done).To(BeTrue(), "an export control ban should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeEscalateIncident))).
				To(BeTrue(), "an export control ban should escalate")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeSilenceIncident))).
				To(BeFalse(), "an export control ban should not silence the incident")
		})
	})

	When("user is banned for other reasons", func() {
		It("should return Done with a service log and an escalation", func() {
			ocmClient.EXPECT().CheckIfUserBanned(gomock.Any()).
				Return(ocm.UserBannedError{Code: "terms_and_conditions"})

			result, err := micro.BannedUser(ocmClient, cluster, notes)
			Expect(err).NotTo(HaveOccurred(), "BannedUser should not return an error for a detected ban")
			Expect(result.Done).To(BeTrue(), "a ban should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeServiceLog))).
				To(BeTrue(), "a non-export-control ban should send a service log")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeEscalateIncident))).
				To(BeTrue(), "a non-export-control ban should escalate")
		})
	})

	When("ban check fails", func() {
		It("should return the underlying error", func() {
			ocmClient.EXPECT().CheckIfUserBanned(gomock.Any()).
				Return(fmt.Errorf("connection timeout"))

			_, err := micro.BannedUser(ocmClient, cluster, notes)
			Expect(err).To(HaveOccurred(), "BannedUser should propagate OCM failures")
			Expect(err.Error()).To(ContainSubstring("connection timeout"), "the error should wrap the OCM failure")
		})
	})

	When("user is not banned", func() {
		It("should return not Done and note that the user is not banned", func() {
			ocmClient.EXPECT().CheckIfUserBanned(gomock.Any()).Return(nil)

			result, err := micro.BannedUser(ocmClient, cluster, notes)
			Expect(err).NotTo(HaveOccurred(), "BannedUser should not return an error for an unbanned user")
			Expect(result.Done).To(BeFalse(), "an unbanned user should not stop the investigation")
			Expect(notes.String()).To(ContainSubstring("not banned"), "notes should record that the user is not banned")
		})
	})
})
