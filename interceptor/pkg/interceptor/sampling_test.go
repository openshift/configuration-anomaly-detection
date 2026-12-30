package interceptor

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openshift/configuration-anomaly-detection/pkg/config"
	"github.com/openshift/configuration-anomaly-detection/pkg/pagerduty"
	pdmock "github.com/openshift/configuration-anomaly-detection/pkg/pagerduty/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	triggersv1 "github.com/tektoncd/triggers/pkg/apis/triggers/v1beta1"
	"go.uber.org/mock/gomock"
)

func TestSampleIncident(t *testing.T) {
	assert.False(t, sampleIncident("INC-1", 0))
	assert.True(t, sampleIncident("INC-1", 1))
	assert.False(t, sampleIncident("INC-1", 0.5)) // sha256 threshold is deterministic

	// A different incident may or may not sample, but the result must be stable.
	assert.Equal(t, sampleIncident("INC-2", 0.5), sampleIncident("INC-2", 0.5))
}

func TestProcessSamplingDisabled(t *testing.T) {
	handler := &interceptorHandler{sampling: samplingConfig{Enabled: false, Rate: 1}}
	resp := handler.processSampling(&triggersv1.InterceptorRequest{Body: "body"})
	assert.False(t, resp.Continue)
}

func TestProcessSamplingLegacyAlert(t *testing.T) {
	ctrl := gomock.NewController(t)
	pdClient := pdmock.NewMockClient(ctrl)
	pdClient.EXPECT().GetTitle().Return("CreateMustGather")

	handler := &interceptorHandler{
		sampling: samplingConfig{Enabled: true, Rate: 1},
		getPDClient: func([]byte) (pagerduty.Client, error) {
			return pdClient, nil
		},
	}
	resp := handler.processSampling(&triggersv1.InterceptorRequest{Body: "body"})
	assert.False(t, resp.Continue)
}

func TestProcessSamplingSelectedUnmappedAlert(t *testing.T) {
	ctrl := gomock.NewController(t)
	pdClient := pdmock.NewMockClient(ctrl)
	pdClient.EXPECT().GetTitle().Return("SomeUnmappedAlert")
	pdClient.EXPECT().GetIncidentID().Return("INC-1")

	handler := &interceptorHandler{
		sampling: samplingConfig{Enabled: true, Rate: 1},
		getPDClient: func([]byte) (pagerduty.Client, error) {
			return pdClient, nil
		},
	}
	resp := handler.processSampling(&triggersv1.InterceptorRequest{Body: "body"})
	require.True(t, resp.Continue)
	assert.Equal(t, "true", resp.Extensions["mustgather_sample"])
	assert.Equal(t, unknownAlertType, resp.Extensions["mustgather_alert_type"])
	assert.NotEmpty(t, resp.Extensions["payload_base64"])
}

// TestServeHTTPRoutesSamplePath covers the /sample routing in executeInterceptor:
// a routing regression would otherwise silently disable sampling.
func TestServeHTTPRoutesSamplePath(t *testing.T) {
	const (
		secret    = "signing-secret"
		innerBody = `{"__pd_metadata":{"incident":{"id":"QTEST1"}}}`
	)
	serve := func(t *testing.T, path string, getPDClient func([]byte) (pagerduty.Client, error)) triggersv1.InterceptorResponse {
		t.Helper()
		handler := interceptorHandler{
			PDTokens:    []string{secret},
			sampling:    samplingConfig{Enabled: true, Rate: 1},
			getPDClient: getPDClient,
		}
		req := makeSignedRequest(t, innerBody, secret)
		req.URL.Path = path
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		var resp triggersv1.InterceptorResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		return resp
	}

	t.Run("/sample is handled by processSampling", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		pdClient := pdmock.NewMockClient(ctrl)
		pdClient.EXPECT().GetTitle().Return("SomeUnmappedAlert")
		pdClient.EXPECT().GetIncidentID().Return("INC-1")

		resp := serve(t, "/sample", func([]byte) (pagerduty.Client, error) { return pdClient, nil })
		require.True(t, resp.Continue)
		assert.Equal(t, "true", resp.Extensions["mustgather_sample"])
	})

	t.Run("/ is not handled by processSampling", func(t *testing.T) {
		resp := serve(t, "/", func([]byte) (pagerduty.Client, error) {
			t.Fatal("processSampling must not run for /")
			return nil, errors.New("unreachable")
		})
		assert.NotContains(t, resp.Extensions, "mustgather_sample")
	})
}

func TestProcessSamplingSelectedConfiguredAlert(t *testing.T) {
	ctrl := gomock.NewController(t)
	pdClient := pdmock.NewMockClient(ctrl)
	pdClient.EXPECT().GetTitle().Return("ClusterProvisioningDelay")
	pdClient.EXPECT().GetIncidentID().Return("INC-1")

	cfg := &config.Config{Alerts: []config.AlertConfig{{
		AlertTitle:     "ClusterProvisioningDelay",
		Name:           "cpd",
		Investigations: []config.InvestigationEntry{{Name: "precheck"}},
	}}}
	handler := &interceptorHandler{
		cfg:      cfg,
		sampling: samplingConfig{Enabled: true, Rate: 1},
		getPDClient: func([]byte) (pagerduty.Client, error) {
			return pdClient, nil
		},
	}
	resp := handler.processSampling(&triggersv1.InterceptorRequest{Body: "body"})
	require.True(t, resp.Continue)
	assert.Equal(t, "cpd", resp.Extensions["mustgather_alert_type"])
}

func TestProcessSamplingSkipsChainThatAlreadyHasMustGather(t *testing.T) {
	ctrl := gomock.NewController(t)
	pdClient := pdmock.NewMockClient(ctrl)
	pdClient.EXPECT().GetTitle().Return("ClusterProvisioningDelay")

	cfg := &config.Config{Alerts: []config.AlertConfig{{
		AlertTitle: "ClusterProvisioningDelay",
		Name:       "cpd",
		Investigations: []config.InvestigationEntry{
			{Name: "precheck"},
			{Name: "mustgather"},
		},
	}}}
	handler := &interceptorHandler{
		cfg:      cfg,
		sampling: samplingConfig{Enabled: true, Rate: 1},
		getPDClient: func([]byte) (pagerduty.Client, error) {
			return pdClient, nil
		},
	}
	resp := handler.processSampling(&triggersv1.InterceptorRequest{Body: "body"})
	assert.False(t, resp.Continue)
}

func TestIsLegacyMustGatherAlert(t *testing.T) {
	assert.True(t, isLegacyMustGatherAlert("MustGather"))
	assert.True(t, isLegacyMustGatherAlert("CreateMustGather"))
	assert.True(t, isLegacyMustGatherAlert("must-gather"))
	assert.False(t, isLegacyMustGatherAlert("ClusterProvisioningDelay"))
}

func TestLoadSamplingConfig(t *testing.T) {
	t.Setenv(samplingEnabledEnv, "true")
	t.Setenv(samplingRateEnv, "0.25")
	cfg := loadSamplingConfig()
	assert.True(t, cfg.Enabled)
	assert.Equal(t, 0.25, cfg.Rate)

	t.Setenv(samplingEnabledEnv, "")
	assert.False(t, loadSamplingConfig().Enabled)

	t.Setenv(samplingEnabledEnv, "yes")
	assert.False(t, loadSamplingConfig().Enabled)

	t.Setenv(samplingRateEnv, "1")
	assert.Equal(t, 1.0, loadSamplingConfig().Rate)

	t.Setenv(samplingRateEnv, "")
	assert.Equal(t, 0.10, loadSamplingConfig().Rate)

	// Invalid values disable sampling instead of being clamped.
	for _, raw := range []string{"10", "2", "-1", "nan", "NaN", "inf", "-inf", "10%", "abc"} {
		t.Setenv(samplingRateEnv, raw)
		assert.Equal(t, 0.0, loadSamplingConfig().Rate, raw)
	}
}
