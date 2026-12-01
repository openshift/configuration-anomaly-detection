// Package cmd holds the cadctl cobra data
/*
Copyright © 2022 Red Hat, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
package cmd

import (
	"github.com/openshift/configuration-anomaly-detection/cadctl/cmd/collector"
	"github.com/openshift/configuration-anomaly-detection/cadctl/cmd/investigate"
	"github.com/openshift/configuration-anomaly-detection/cadctl/cmd/manual"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/openshift/configuration-anomaly-detection/pkg/metrics"
	"github.com/spf13/cobra"
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "cadctl",
	Short: "A util of configuration-anomaly-detection (CAD) checks",
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	rootCmd.AddCommand(investigate.InvestigateCmd)
	c, err := manual.NewManualCmd()
	if err != nil {
		logging.Fatal(err)
	}
	rootCmd.AddCommand(c)

	collectorCmd, err := collector.NewCollectorCmd()
	if err != nil {
		logging.Fatal(err)
	}
	rootCmd.AddCommand(collectorCmd)

	err = rootCmd.Execute()
	metrics.Push()
	if err != nil {
		logging.Fatal(err)
	}
}
