package micro_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	sdk "github.com/openshift-online/ocm-sdk-go"
	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/micro"
	"github.com/openshift/configuration-anomaly-detection/pkg/notewriter"
	"github.com/openshift/configuration-anomaly-detection/pkg/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// testOCMConnection starts a fake OCM server returning an empty registry
// credential list and returns a connection to it. Both are cleaned up
// automatically when the spec ends.
func testOCMConnection() *sdk.Connection {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, `{"kind":"RegistryCredentialList","items":[],"page":1,"size":0,"total":0}`); err != nil {
			GinkgoWriter.Printf("failed to write fake OCM response: %v\n", err)
		}
	}))
	DeferCleanup(server.Close)

	conn, err := sdk.NewConnectionBuilder().
		URL(server.URL).
		Tokens(testutil.FakeAccessToken()).
		Insecure(true).
		Build()
	Expect(err).NotTo(HaveOccurred(), "building the fake OCM connection should succeed")
	DeferCleanup(func() {
		Expect(conn.Close()).To(Succeed(), "closing the fake OCM connection should succeed")
	})
	return conn
}

var _ = Describe("PullSecret", func() {
	var notes *notewriter.NoteWriter

	BeforeEach(func() {
		logging.InitLogger("fatal", "", "")
		notes = notewriter.New("test", logging.RawLogger)
	})

	When("pull secret is not found", func() {
		It("should return Done with ServiceLog + Silence and warnings in notes", func() {
			k8sClient := fake.NewClientBuilder().WithScheme(testutil.NewCoreScheme()).Build()
			conn := testOCMConnection()

			result, err := micro.PullSecret(k8sClient, conn, "user-1", "test@example.com", notes)
			Expect(err).NotTo(HaveOccurred(), "PullSecret should not fail when the pull secret is missing")
			Expect(result.Done).To(BeTrue(), "a missing pull secret should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeServiceLog))).
				To(BeTrue(), "a missing pull secret should send a service log")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeSilenceIncident))).
				To(BeTrue(), "a missing pull secret should silence the incident")
			Expect(notes.String()).To(ContainSubstring("not found"), "notes should mention pull secret not found")
		})
	})

	When("pull secret email matches OCM email", func() {
		It("should return Done, escalate, and note the email match", func() {
			secret := testutil.NewPullSecret("test@example.com")
			k8sClient := fake.NewClientBuilder().WithScheme(testutil.NewCoreScheme()).WithObjects(secret).Build()
			conn := testOCMConnection()

			result, err := micro.PullSecret(k8sClient, conn, "user-1", "test@example.com", notes)
			Expect(err).NotTo(HaveOccurred(), "PullSecret should not return an error for a valid pull secret")
			Expect(result.Done).To(BeTrue(), "pull secret validation should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeEscalateIncident))).
				To(BeTrue(), "a valid pull secret should still escalate for SRE review")
			Expect(testutil.EscalationReasons(result.Actions)).
				To(ConsistOf(ContainSubstring("Pull secret is valid")), "the escalation should say the pull secret is valid")
			Expect(notes.String()).To(ContainSubstring("email matches"), "notes should record the email match")
		})
	})

	When("pull secret email does not match OCM email", func() {
		It("should return Done with ServiceLog + Silence indicating pull secret issue", func() {
			secret := testutil.NewPullSecret("wrong@example.com")
			k8sClient := fake.NewClientBuilder().WithScheme(testutil.NewCoreScheme()).WithObjects(secret).Build()
			conn := testOCMConnection()

			result, err := micro.PullSecret(k8sClient, conn, "user-1", "test@example.com", notes)
			Expect(err).NotTo(HaveOccurred(), "PullSecret should not return an error for a mismatched email")
			Expect(result.Done).To(BeTrue(), "an email mismatch should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeServiceLog))).
				To(BeTrue(), "an email mismatch should send a service log")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeSilenceIncident))).
				To(BeTrue(), "an email mismatch should silence the incident")
			Expect(notes.String()).To(ContainSubstring("does not match"), "notes should record the email mismatch")
		})
	})

	When("pull secret read fails with a non-NotFound error", func() {
		It("should escalate instead of sending service log", func() {
			k8sClient := fake.NewClientBuilder().WithScheme(testutil.NewCoreScheme()).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(_ context.Context, _ client.WithWatch, _ client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
						return fmt.Errorf("connection refused")
					},
				}).Build()
			conn := testOCMConnection()

			result, err := micro.PullSecret(k8sClient, conn, "user-1", "test@example.com", notes)
			Expect(err).NotTo(HaveOccurred(), "PullSecret should not fail on k8s API error")
			Expect(result.Done).To(BeTrue(), "a k8s API error should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeEscalateIncident))).
				To(BeTrue(), "a k8s API error should escalate")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeServiceLog))).
				To(BeFalse(), "a k8s API error should not send a service log")
			Expect(notes.String()).To(ContainSubstring("Failed to read"), "notes should mention the read failure")
		})
	})

	When("pull secret has empty dockerconfigjson", func() {
		It("should return Done with ServiceLog + Silence indicating pull secret issue", func() {
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pull-secret",
					Namespace: "openshift-config",
				},
				Type: corev1.SecretTypeDockerConfigJson,
				Data: map[string][]byte{
					".dockerconfigjson": []byte(`{"auths":{}}`),
				},
			}
			k8sClient := fake.NewClientBuilder().WithScheme(testutil.NewCoreScheme()).WithObjects(secret).Build()
			conn := testOCMConnection()

			result, err := micro.PullSecret(k8sClient, conn, "user-1", "test@example.com", notes)
			Expect(err).NotTo(HaveOccurred(), "PullSecret should not return an error for an empty pull secret")
			Expect(result.Done).To(BeTrue(), "an empty pull secret should be a terminal finding")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeServiceLog))).
				To(BeTrue(), "an empty pull secret should send a service log")
			Expect(testutil.HasActionType(result.Actions, string(executor.ActionTypeSilenceIncident))).
				To(BeTrue(), "an empty pull secret should silence the incident")
		})
	})
})
