package upgradeconfigsyncfailureover4hr

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	sdk "github.com/openshift-online/ocm-sdk-go"
	amv1 "github.com/openshift-online/ocm-sdk-go/accountsmgmt/v1"
	cmv1 "github.com/openshift-online/ocm-sdk-go/clustersmgmt/v1"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/investigations/investigation"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/notewriter"
	"github.com/openshift/configuration-anomaly-detection/pkg/ocm"
	ocmmock "github.com/openshift/configuration-anomaly-detection/pkg/ocm/mock"
	"github.com/openshift/configuration-anomaly-detection/pkg/testutil"
	"github.com/openshift/configuration-anomaly-detection/pkg/types"
	"go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const prodOCMURL = "https://api.openshift.com"

func hasSilenceAction(actions []types.Action) bool {
	return testutil.HasActionType(actions, string(executor.ActionTypeSilenceIncident))
}

func hasEscalateAction(actions []types.Action) bool {
	return testutil.HasActionType(actions, string(executor.ActionTypeEscalateIncident))
}

func hasServiceLogAction(actions []types.Action) bool {
	return testutil.HasActionType(actions, string(executor.ActionTypeServiceLog))
}

// muoOCMConfig returns an MUO config.yaml using the OCM source and ocmBaseURL.
func muoOCMConfig(ocmBaseURL string) string {
	return fmt.Sprintf("configManager:\n  source: OCM\n  ocmBaseUrl: %s", ocmBaseURL)
}

// newMUOConfigMap returns the MUO configmap with the given data.
func newMUOConfigMap(data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      muoConfigMapName,
			Namespace: muoNamespace,
		},
		Data: data,
	}
}

// newFakeK8sClient returns a fake client holding objs.
func newFakeK8sClient(objs ...client.Object) client.Client {
	return fake.NewClientBuilder().WithScheme(testutil.NewCoreScheme()).WithObjects(objs...).Build()
}

var _ = Describe("parseMUOLogs", func() {
	var notes *notewriter.NoteWriter

	BeforeEach(func() {
		logging.InitLogger("fatal", "", "")
		notes = notewriter.New("test", logging.RawLogger)
	})

	It("should detect and note a leader election deadlock", func() {
		logs := `2026-10-19T10:00:00Z INFO starting operator
2026-10-19T10:01:00Z ERROR Leader pod has been deleted, waiting for garbage collection
2026-10-19T10:02:00Z INFO retrying`
		found := parseMUOLogs(logs, notes)
		Expect(found).To(BeTrue(), "a leader election deadlock should be reported as a finding")
		Expect(notes.String()).To(ContainSubstring("MUO deadlock detected"), "notes should describe the deadlock")
	})

	It("should detect and note a TLS handshake timeout", func() {
		logs := `2026-10-19T10:00:00Z INFO starting sync
2026-10-19T10:01:00Z ERROR net/http: TLS handshake timeout
2026-10-19T10:02:00Z INFO retrying`
		found := parseMUOLogs(logs, notes)
		Expect(found).To(BeTrue(), "a TLS handshake timeout should be reported as a finding")
		Expect(notes.String()).To(ContainSubstring("TLS handshake timeout"), "notes should describe the TLS handshake timeout")
	})

	It("should detect and note ocm-config-getter errors at ERROR level", func() {
		logs := `2026-10-19T10:00:00Z ERROR ocm-config-getter failed to retrieve config from OCM`
		found := parseMUOLogs(logs, notes)
		Expect(found).To(BeTrue(), "ocm-config-getter errors should be reported as a finding")
		Expect(notes.String()).To(ContainSubstring("ocm-config-getter"), "notes should mention ocm-config-getter")
	})

	It("should ignore ocm-config-getter at INFO level and report no known patterns", func() {
		logs := `2026-10-19T10:00:00Z INFO ocm-config-getter: configuration loaded`
		found := parseMUOLogs(logs, notes)
		Expect(found).To(BeFalse(), "INFO-level ocm-config-getter lines should not be a finding")
		Expect(notes.String()).To(ContainSubstring("No known error patterns"), "notes should report that no known patterns matched")
	})

	It("should detect and note multiple patterns", func() {
		logs := `Leader pod has been deleted, waiting for garbage collection
net/http: TLS handshake timeout`
		found := parseMUOLogs(logs, notes)
		Expect(found).To(BeTrue(), "matching patterns should be reported as a finding")
		output := notes.String()
		Expect(output).To(ContainSubstring("deadlock"), "notes should describe the deadlock")
		Expect(output).To(ContainSubstring("TLS handshake"), "notes should describe the TLS handshake timeout")
	})

	It("should report no finding and note success when no patterns match", func() {
		logs := `2026-10-19T10:00:00Z INFO everything is fine
2026-10-19T10:01:00Z INFO sync complete`
		found := parseMUOLogs(logs, notes)
		Expect(found).To(BeFalse(), "healthy logs should not be a finding")
		Expect(notes.String()).To(ContainSubstring("No known error patterns"), "notes should report that no known patterns matched")
	})

	It("should report no finding and note success for empty logs", func() {
		found := parseMUOLogs("", notes)
		Expect(found).To(BeFalse(), "empty logs should not be a finding")
		Expect(notes.String()).To(ContainSubstring("No known error patterns"), "notes should report that no known patterns matched")
	})
})

var _ = Describe("checkMUOConfig", func() {
	var notes *notewriter.NoteWriter

	BeforeEach(func() {
		logging.InitLogger("fatal", "", "")
		notes = notewriter.New("test", logging.RawLogger)
	})

	It("should report no finding and note success for the correct ocmBaseUrl", func() {
		cm := newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig(prodOCMURL)})
		k8sClient := newFakeK8sClient(cm)
		found, err := checkMUOConfig(context.Background(), k8sClient, prodOCMURL, notes)
		Expect(err).NotTo(HaveOccurred(), "checkMUOConfig should not fail for a valid config")
		Expect(found).To(BeFalse(), "the correct ocmBaseUrl should not be a finding")
		Expect(notes.String()).To(ContainSubstring("ocmBaseUrl is correct"), "notes should confirm the ocmBaseUrl")
	})

	It("should report a finding naming the actual and expected URL for a wrong ocmBaseUrl", func() {
		cm := newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig("https://wrong.example.com")})
		k8sClient := newFakeK8sClient(cm)
		found, err := checkMUOConfig(context.Background(), k8sClient, prodOCMURL, notes)
		Expect(err).NotTo(HaveOccurred(), "checkMUOConfig should not fail for a parseable config")
		Expect(found).To(BeTrue(), "a wrong ocmBaseUrl should be a finding")
		Expect(notes.String()).To(ContainSubstring("wrong.example.com"), "notes should show the configured URL")
		Expect(notes.String()).To(ContainSubstring(prodOCMURL), "notes should show the expected URL")
	})

	DescribeTable("accepted ocmBaseUrl values",
		func(ocmBaseURL, expectedOCMURL string) {
			cm := newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig(ocmBaseURL)})
			k8sClient := newFakeK8sClient(cm)
			found, err := checkMUOConfig(context.Background(), k8sClient, expectedOCMURL, notes)
			Expect(err).NotTo(HaveOccurred(), "checkMUOConfig should not fail for a valid config")
			Expect(found).To(BeFalse(), "an accepted ocmBaseUrl should not be a finding")
			Expect(notes.String()).To(ContainSubstring("ocmBaseUrl is correct"), "notes should confirm the ocmBaseUrl")
		},
		Entry("trailing slash", "https://api.openshift.com/", prodOCMURL),
		Entry("stage endpoint used by CAD", "https://api.stage.openshift.com", "https://api.stage.openshift.com"),
		Entry("in-cluster OCM Agent", ocmAgentServiceURL, prodOCMURL),
	)

	It("should report a finding when MUO points at production but CAD uses stage", func() {
		cm := newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig(prodOCMURL)})
		k8sClient := newFakeK8sClient(cm)
		found, err := checkMUOConfig(context.Background(), k8sClient, "https://api.stage.openshift.com", notes)
		Expect(err).NotTo(HaveOccurred(), "checkMUOConfig should not fail for a parseable config")
		Expect(found).To(BeTrue(), "a production URL on a stage CAD should be a finding")
	})

	It("should report no finding and note the LOCAL source", func() {
		cm := newMUOConfigMap(map[string]string{muoConfigKey: "configManager:\n  source: LOCAL"})
		k8sClient := newFakeK8sClient(cm)
		found, err := checkMUOConfig(context.Background(), k8sClient, prodOCMURL, notes)
		Expect(err).NotTo(HaveOccurred(), "checkMUOConfig should not fail for a LOCAL config")
		Expect(found).To(BeFalse(), "the LOCAL source should not be a finding")
		Expect(notes.String()).To(ContainSubstring("LOCAL"), "notes should mention the LOCAL source")
	})

	It("should report a finding naming an unknown source", func() {
		cm := newMUOConfigMap(map[string]string{muoConfigKey: "configManager:\n  source: UNKNOWN"})
		k8sClient := newFakeK8sClient(cm)
		found, err := checkMUOConfig(context.Background(), k8sClient, prodOCMURL, notes)
		Expect(err).NotTo(HaveOccurred(), "checkMUOConfig should not fail for a parseable config")
		Expect(found).To(BeTrue(), "an unknown source should be a finding")
		Expect(notes.String()).To(ContainSubstring("UNKNOWN"), "notes should name the unknown source")
	})

	It("should report a finding when the config key is missing", func() {
		cm := newMUOConfigMap(map[string]string{"other-key": "value"})
		k8sClient := newFakeK8sClient(cm)
		found, err := checkMUOConfig(context.Background(), k8sClient, prodOCMURL, notes)
		Expect(err).NotTo(HaveOccurred(), "a missing key is a finding, not an error")
		Expect(found).To(BeTrue(), "a missing config key should be a finding")
		Expect(notes.String()).To(ContainSubstring("missing"), "notes should mention the missing key")
	})

	It("should return an error and note it when the configmap is not found", func() {
		k8sClient := newFakeK8sClient()
		_, err := checkMUOConfig(context.Background(), k8sClient, prodOCMURL, notes)
		Expect(err).To(HaveOccurred(), "a missing configmap should be an error")
		Expect(notes.String()).To(ContainSubstring("Failed to read MUO configmap"), "notes should record the read failure")
	})

	It("should return an error and note it for invalid YAML", func() {
		cm := newMUOConfigMap(map[string]string{muoConfigKey: `: invalid yaml [[[`})
		k8sClient := newFakeK8sClient(cm)
		_, err := checkMUOConfig(context.Background(), k8sClient, prodOCMURL, notes)
		Expect(err).To(HaveOccurred(), "invalid YAML should be an error")
		Expect(notes.String()).To(ContainSubstring("Failed to parse MUO config"), "notes should record the parse failure")
	})
})

var _ = Describe("Run", func() {
	var (
		mockCtrl *gomock.Controller
		r        *investigation.ResourceBuilderMock
		cluster  *cmv1.Cluster
		inv      Investigation
	)

	BeforeEach(func() {
		logging.InitLogger("fatal", "", "")
		mockCtrl = gomock.NewController(GinkgoT())
		var err error
		cluster, err = cmv1.NewCluster().ID("test-cluster-id").Build()
		Expect(err).NotTo(HaveOccurred(), "building the test cluster should succeed")

		r = &investigation.ResourceBuilderMock{
			Resources: &investigation.Resources{
				Cluster:   cluster,
				OcmClient: ocmmock.NewMockClient(mockCtrl),
			},
		}
	})

	AfterEach(func() {
		mockCtrl.Finish()
	})

	When("user is banned due to export control", func() {
		It("should escalate without silencing", func() {
			r.Resources.OcmClient.(*ocmmock.MockClient).EXPECT().
				CheckIfUserBanned(gomock.Any()).
				Return(ocm.UserBannedError{Code: "export_control_compliance"})

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should report a ban through actions, not an error")
			Expect(hasEscalateAction(result.Actions)).To(BeTrue(), "an export control ban should escalate")
			Expect(hasSilenceAction(result.Actions)).To(BeFalse(), "an export control ban should not silence the incident")
		})
	})

	When("user is banned for other reasons", func() {
		It("should send a service log and escalate without silencing", func() {
			r.Resources.OcmClient.(*ocmmock.MockClient).EXPECT().
				CheckIfUserBanned(gomock.Any()).
				Return(ocm.UserBannedError{Code: "terms_and_conditions"})

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should report a ban through actions, not an error")
			Expect(hasServiceLogAction(result.Actions)).To(BeTrue(), "a non-export-control ban should send a service log")
			Expect(hasEscalateAction(result.Actions)).To(BeTrue(), "a non-export-control ban should escalate")
			Expect(hasSilenceAction(result.Actions)).To(BeFalse(), "a ban should not silence the incident")
		})
	})

	When("ban check fails with unexpected error", func() {
		It("should escalate without silencing", func() {
			r.Resources.OcmClient.(*ocmmock.MockClient).EXPECT().
				CheckIfUserBanned(gomock.Any()).
				Return(fmt.Errorf("connection timeout"))

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should report a failed ban check through actions, not an error")
			Expect(hasEscalateAction(result.Actions)).To(BeTrue(), "a failed ban check should escalate")
			Expect(hasSilenceAction(result.Actions)).To(BeFalse(), "a failed ban check should not silence the incident")
		})
	})

	When("initial resource build fails", func() {
		It("should propagate the error", func() {
			r.BuildError = fmt.Errorf("infrastructure error: resource build failed")

			_, err := inv.Run(r)
			Expect(err).To(HaveOccurred(), "Run should propagate resource build failures")
			Expect(err.Error()).To(ContainSubstring("infrastructure error"), "the error should wrap the build failure")
		})
	})

	When("user is not banned and cluster is accessible", func() {
		var (
			ocmServer *httptest.Server
			ocmConn   *sdk.Connection
		)

		BeforeEach(func() {
			ocmServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if _, err := io.WriteString(w, `{"kind":"RegistryCredentialList","items":[],"page":1,"size":0,"total":0}`); err != nil {
					GinkgoWriter.Printf("failed to write fake OCM response: %v\n", err)
				}
			}))
			var err error
			ocmConn, err = sdk.NewConnectionBuilder().
				URL(ocmServer.URL).
				Tokens(testutil.FakeAccessToken()).
				Insecure(true).
				Build()
			Expect(err).NotTo(HaveOccurred(), "building the fake OCM connection should succeed")

			account, err := amv1.NewAccount().ID("user-1").Email("test@example.com").Build()
			Expect(err).NotTo(HaveOccurred(), "building the test account should succeed")
			r.Resources.OcmClient.(*ocmmock.MockClient).EXPECT().
				CheckIfUserBanned(gomock.Any()).Return(nil)
			r.Resources.OcmClient.(*ocmmock.MockClient).EXPECT().
				GetCreatorFromCluster(gomock.Any()).Return(account, nil)
			r.Resources.OcmClient.(*ocmmock.MockClient).EXPECT().
				GetConnection().Return(ocmConn)
		})

		AfterEach(func() {
			Expect(ocmConn.Close()).To(Succeed(), "closing the fake OCM connection should succeed")
			ocmServer.Close()
		})

		// withObjects sets the investigation's K8s client to a fake holding the
		// MUO configmap and, if non-nil, the pull secret.
		withObjects := func(cm *corev1.ConfigMap, pullSecret *corev1.Secret) {
			objs := []client.Object{cm}
			if pullSecret != nil {
				objs = append(objs, pullSecret)
			}
			r.Resources.K8sClient = newFakeK8sClient(objs...)
		}

		It("should escalate when MUO config has wrong ocmBaseUrl", func() {
			withObjects(
				newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig("https://wrong.example.com")}),
				testutil.NewPullSecret("test@example.com"),
			)

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should report MUO findings through actions, not an error")
			Expect(testutil.EscalationReasons(result.Actions)).
				To(ConsistOf(ContainSubstring("MUO diagnostics found an issue")), "a wrong ocmBaseUrl should escalate once, citing the MUO findings")
		})

		It("should escalate with valid pull secret and correct MUO config", func() {
			withObjects(
				newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig(ocmServer.URL)}),
				testutil.NewPullSecret("test@example.com"),
			)

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should not fail for a healthy cluster")
			Expect(testutil.EscalationReasons(result.Actions)).
				To(ConsistOf(ContainSubstring("Pull secret is valid")), "a valid pull secret should escalate once, saying the pull secret is valid")
		})

		It("should send service log and silence when pull secret email mismatches", func() {
			withObjects(
				newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig(ocmServer.URL)}),
				testutil.NewPullSecret("wrong@example.com"),
			)

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should report a pull secret mismatch through actions, not an error")
			Expect(hasServiceLogAction(result.Actions)).To(BeTrue(), "a pull secret email mismatch should send a service log")
			Expect(hasSilenceAction(result.Actions)).To(BeTrue(), "a pull secret email mismatch should silence the incident")
		})

		It("should escalate with MUO findings when pull secret is also missing", func() {
			withObjects(
				newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig("https://wrong.example.com")}),
				nil,
			)

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should escalate with the MUO findings instead of returning an error")
			Expect(hasEscalateAction(result.Actions)).To(BeTrue(), "MUO findings should escalate even if pull secret is missing")
			Expect(hasSilenceAction(result.Actions)).To(BeFalse(), "MUO findings should not silence the incident")
		})

		It("should send service log and silence when pull secret is not found and MUO is healthy", func() {
			withObjects(
				newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig(ocmServer.URL)}),
				nil,
			)

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should not fail when pull secret is missing and MUO is healthy")
			Expect(hasServiceLogAction(result.Actions)).To(BeTrue(), "a missing pull secret should send a service log")
			Expect(hasSilenceAction(result.Actions)).To(BeTrue(), "a missing pull secret should silence the incident")
			Expect(hasEscalateAction(result.Actions)).To(BeFalse(), "a missing pull secret should not escalate when MUO is healthy")
		})

		It("should escalate when pull secret read fails with non-NotFound error", func() {
			cm := newMUOConfigMap(map[string]string{muoConfigKey: muoOCMConfig(ocmServer.URL)})
			r.Resources.K8sClient = fake.NewClientBuilder().
				WithScheme(testutil.NewCoreScheme()).
				WithObjects(cm).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if key.Name == "pull-secret" {
							return fmt.Errorf("connection refused")
						}
						return c.Get(ctx, key, obj, opts...)
					},
				}).Build()

			result, err := inv.Run(r)
			Expect(err).NotTo(HaveOccurred(), "Run should not fail on k8s API error")
			Expect(hasEscalateAction(result.Actions)).To(BeTrue(), "a k8s API error should escalate")
			Expect(hasServiceLogAction(result.Actions)).To(BeFalse(), "a k8s API error should not send a service log")
		})
	})
})
