package interceptor

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/openshift/configuration-anomaly-detection/pkg/config"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/pagerduty"
	triggersv1 "github.com/tektoncd/triggers/pkg/apis/triggers/v1beta1"
	"github.com/tektoncd/triggers/pkg/interceptors"
	"google.golang.org/grpc/codes"
)

const (
	samplingEnabledEnv = "CAD_MUSTGATHER_SAMPLING_ENABLED"
	samplingRateEnv    = "CAD_MUSTGATHER_SAMPLING_RATE"
)

type samplingConfig struct {
	Enabled bool
	Rate    float64
}

func loadSamplingConfig() samplingConfig {
	enabled := false
	if raw := os.Getenv(samplingEnabledEnv); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			logging.Errorf("Invalid %s=%q: must be a boolean; must-gather sampling disabled", samplingEnabledEnv, raw)
		}
		enabled = parsed
	}
	rate := 0.10
	if raw := os.Getenv(samplingRateEnv); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		// Fail safe: an invalid rate disables sampling rather than clamping,
		// so e.g. "10" meant as 10% can never sample every alert.
		if err != nil || math.IsNaN(parsed) || parsed < 0 || parsed > 1 {
			logging.Errorf("Invalid %s=%q: must be a number in [0,1]; must-gather sampling disabled", samplingRateEnv, raw)
			parsed = 0
		}
		rate = parsed
	}
	return samplingConfig{Enabled: enabled, Rate: rate}
}

// sampleIncident is deterministic for an incident id, so retries and duplicate
// webhooks make the same decision. The rate boundary is inclusive at 1.
func sampleIncident(incidentID string, rate float64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	sum := sha256.Sum256([]byte(incidentID))
	value := binary.BigEndian.Uint64(sum[:8])
	return float64(value)/float64(math.MaxUint64) < rate
}

// isLegacyMustGatherAlert keeps the dedicated CreateMustGather path from being
// sampled a second time while it is still enabled.
func isLegacyMustGatherAlert(title string) bool {
	title = strings.ToLower(title)
	return strings.Contains(title, "mustgather") || strings.Contains(title, "must-gather")
}

const unknownAlertType = "unknown"

func (pdi *interceptorHandler) processSampling(r *triggersv1.InterceptorRequest) *triggersv1.InterceptorResponse {
	if !pdi.sampling.Enabled || pdi.sampling.Rate <= 0 {
		return &triggersv1.InterceptorResponse{Continue: false}
	}

	getPDClient := pdi.getPDClient
	if getPDClient == nil {
		getPDClient = func(payload []byte) (pagerduty.Client, error) {
			return pagerduty.GetPDClient(payload)
		}
	}
	pdClient, err := getPDClient([]byte(r.Body))
	if err != nil {
		return interceptors.Failf(codes.InvalidArgument, "could not initialize pagerduty client: %v", err)
	}

	title := pdClient.GetTitle()
	if isLegacyMustGatherAlert(title) {
		logging.Infof("Not sampling legacy must-gather alert %q", title)
		return &triggersv1.InterceptorResponse{Continue: false}
	}

	alertType := unknownAlertType
	if pdi.cfg != nil {
		experimentalEnabled, _ := strconv.ParseBool(os.Getenv("CAD_EXPERIMENTAL_ENABLED"))
		if alertConfig := pdi.cfg.GetAlert(title, experimentalEnabled); alertConfig != nil {
			if chainHasMustGather(alertConfig) {
				logging.Infof("Not sampling alert %q: its chain already includes mustgather", title)
				return &triggersv1.InterceptorResponse{Continue: false}
			}
			alertType = alertConfig.GetName()
		} else {
			// Never use a raw incident title as a metric label: it is
			// unbounded and can carry customer/cluster text.
			logging.Infof("Sampling unmapped alert %q with alert_type=%q", title, alertType)
		}
	}

	incidentID := pdClient.GetIncidentID()
	if !sampleIncident(incidentID, pdi.sampling.Rate) {
		return &triggersv1.InterceptorResponse{Continue: false}
	}

	logging.Infof("Sampling must-gather for incident %s (alert %q)", incidentID, alertType)
	return &triggersv1.InterceptorResponse{
		Continue: true,
		Extensions: map[string]interface{}{
			"payload_base64":        base64.StdEncoding.EncodeToString([]byte(r.Body)),
			"mustgather_sample":     "true",
			"mustgather_alert_type": alertType,
		},
	}
}

func chainHasMustGather(alertConfig *config.AlertConfig) bool {
	if alertConfig == nil {
		return false
	}
	for _, entry := range alertConfig.Investigations {
		if entry.Name == "mustgather" {
			return true
		}
	}
	return false
}
