package micro_test

import (
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	amv1 "github.com/openshift-online/ocm-sdk-go/accountsmgmt/v1"
	cmv1 "github.com/openshift-online/ocm-sdk-go/clustersmgmt/v1"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/micro"
	"github.com/openshift/configuration-anomaly-detection/pkg/notewriter"
	ocmmock "github.com/openshift/configuration-anomaly-detection/pkg/ocm/mock"
	"go.uber.org/mock/gomock"
)

var _ = Describe("ClusterOwner", func() {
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

	When("owner is found", func() {
		It("should return the owner account without being Done", func() {
			account, err := amv1.NewAccount().ID("user-123").Email("test@example.com").Build()
			Expect(err).NotTo(HaveOccurred(), "building the test account should succeed")
			ocmClient.EXPECT().GetCreatorFromCluster(gomock.Any()).Return(account, nil)

			result, err := micro.ClusterOwner(ocmClient, cluster, notes)
			Expect(err).NotTo(HaveOccurred(), "ClusterOwner should not return an error when OCM returns the owner")
			Expect(result.Done).To(BeFalse(), "fetching the owner should not stop the investigation")
			Expect(result.Value).NotTo(BeNil(), "ClusterOwner should return the owner account")
			Expect(result.Value.ID()).To(Equal("user-123"), "the returned account should have the owner's ID")
			Expect(result.Value.Email()).To(Equal("test@example.com"), "the returned account should have the owner's email")
		})
	})

	When("owner lookup fails", func() {
		It("should return the underlying error", func() {
			ocmClient.EXPECT().GetCreatorFromCluster(gomock.Any()).
				Return(nil, fmt.Errorf("OCM unavailable"))

			_, err := micro.ClusterOwner(ocmClient, cluster, notes)
			Expect(err).To(HaveOccurred(), "ClusterOwner should propagate OCM failures")
			Expect(err.Error()).To(ContainSubstring("OCM unavailable"), "the error should wrap the OCM failure")
		})
	})
})
