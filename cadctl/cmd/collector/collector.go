package collector

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/openshift/configuration-anomaly-detection/pkg/controller"
	"github.com/spf13/cobra"
)

var (
	logLevelFlag    = ""
	payloadPath     = ""
	source          = "sampled"
	alertType       = "unknown"
	enableHCP       = false
	dryRun          = false
	pageOnFailure   = false
	pipelineNameEnv = ""
	errInvalidEnv   error
)

func NewCollectorCmd() (*cobra.Command, error) {
	cmd := &cobra.Command{
		Use:          "collect-must-gather",
		SilenceUsage: true,
		Short:        "Collect and upload one must-gather for an alert incident",
		RunE:         run,
	}
	cmd.Flags().StringVarP(&payloadPath, "payload-path", "p", "", "path to the base64-encoded PagerDuty webhook payload")
	cmd.Flags().StringVar(&source, "source", "sampled", "metric source label (sampled, legacy, manual)")
	cmd.Flags().StringVar(&alertType, "alert-type", "unknown", "originating alert/config name for metric labels")
	// Invalid values are reported by run, not here: root.go builds this command
	// for every cadctl invocation and treats constructor errors as fatal.
	var hcpErr, pageErr error
	enableHCP, hcpErr = boolEnv("CAD_MUSTGATHER_ENABLE_HCP")
	pageOnFailure, pageErr = boolEnv("CAD_MUSTGATHER_PAGE_ON_FAILURE")
	errInvalidEnv = errors.Join(hcpErr, pageErr)
	cmd.Flags().BoolVar(&enableHCP, "enable-hcp", enableHCP, "allow HCP must-gather collection")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "validate the gate and exit without collecting or acting")
	cmd.Flags().BoolVar(&pageOnFailure, "page-on-failure", pageOnFailure, "escalate the shared incident on failure (default: add a note only)")
	if err := cmd.MarkFlagRequired("payload-path"); err != nil {
		return nil, err
	}

	logLevelFlag = os.Getenv("LOG_LEVEL")
	pipelineNameEnv = os.Getenv("PIPELINE_NAME")
	return cmd, nil
}

// boolEnv parses a boolean environment variable; unset or empty means false.
func boolEnv(name string) (bool, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid %s=%q: must be a boolean", name, raw)
	}
	return value, nil
}

func run(_ *cobra.Command, _ []string) error {
	if errInvalidEnv != nil {
		return errInvalidEnv
	}
	return controller.Run(controller.ControllerOptions{
		Common: controller.CommonConfig{
			LogLevel:   logLevelFlag,
			Identifier: pipelineNameEnv,
		},
		MustGatherCollector: &controller.MustGatherCollectorConfig{
			PayloadPath:   payloadPath,
			Source:        source,
			AlertType:     alertType,
			EnableHCP:     enableHCP,
			DryRun:        dryRun,
			PageOnFailure: pageOnFailure,
		},
	})
}
