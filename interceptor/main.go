package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openshift/configuration-anomaly-detection/interceptor/pkg/interceptor"
	"github.com/openshift/configuration-anomaly-detection/interceptor/pkg/webview"
	"github.com/openshift/configuration-anomaly-detection/pkg/logging"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"knative.dev/pkg/signals"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

const (
	HTTPPort     = 8080
	readTimeout  = 5 * time.Second
	writeTimeout = 20 * time.Second
	idleTimeout  = 60 * time.Second
)

var (
	pipelineNameEnv = ""
	logLevelEnv     = "info"
)

func init() {
	pipelineNameEnv = os.Getenv("PIPELINE_NAME")
	logLevelEnv = os.Getenv("LOG_LEVEL")
}

func main() {
	logger := logging.InitLogger(logLevelEnv, pipelineNameEnv, "")

	signatures, err := loadPDSignatures()
	if err != nil {
		logger.Fatal("failed to load PD signatures: %v", err)
	}

	// set up signals so we handle the first shutdown signal gracefully
	ctx := signals.NewContext()

	mux := http.NewServeMux()
	configPath := os.Getenv("CAD_INVESTIGATION_CONFIG_PATH")
	handler, err := interceptor.CreateInterceptorHandler(signatures, configPath)
	if err != nil {
		logger.Fatalf("failed to create interceptor handler: %v", err)
	}
	mux.Handle("/", handler)
	mux.HandleFunc("/ready", readinessHandler)
	mux.Handle("/metrics", promhttp.HandlerFor(metrics.Registry, promhttp.HandlerOpts{Registry: metrics.Registry}))
	if wv := createWebviewHandler(); wv != nil {
		mux.Handle("/cadview", wv)
		mux.Handle("/cadview/", wv)
		logger.Infof("CAD webview enabled on /cadview")
	}

	srv := &http.Server{
		Addr: fmt.Sprintf(":%d", HTTPPort),
		BaseContext: func(listener net.Listener) context.Context {
			return ctx
		},
		ReadTimeout:  readTimeout,
		WriteTimeout: writeTimeout,
		IdleTimeout:  idleTimeout,
		Handler:      mux,
	}

	// Channel to listen for OS signals
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)

	// Run server in a goroutine
	go func() {
		logger.Infof("Listen and serve on port %d", HTTPPort)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatalf("failed to start interceptors service: %v", err)
		}
	}()

	// Block until we receive a stop signal
	<-stop

	// Create a deadline to wait for.
	ctxShutDown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Attempt to gracefully shutdown the server
	if err := srv.Shutdown(ctxShutDown); err != nil {
		logger.Fatalf("server forced to shutdown: %v", err)
	}

	logger.Infof("Server exiting")
}

func readinessHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func createWebviewHandler() http.Handler {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("CAD_WEBVIEW_ENABLED")), "true") {
		return nil
	}

	var fetcher webview.Fetcher
	if fixturesDir := strings.TrimSpace(os.Getenv("CAD_WEBVIEW_FIXTURES")); fixturesDir != "" {
		fetcher = &webview.FixtureFetcher{Dir: fixturesDir}
	} else if pdToken := strings.TrimSpace(os.Getenv("CAD_PD_TOKEN")); pdToken != "" {
		fetcher = webview.NewPagerDutyFetcher(
			pdToken,
			os.Getenv("CAD_PD_EMAIL"),
			os.Getenv("CAD_PD_API_URL"),
			os.Getenv("CAD_PD_SERVICE_ID"),
		)
	} else {
		return nil
	}

	return webview.NewHandler(webview.Config{
		Fetcher:        fetcher,
		GrafanaBaseURL: os.Getenv("CAD_WEBVIEW_GRAFANA_URL"),
	})
}

func loadPDSignatures() ([]string, error) {
	tokens := os.Getenv("PD_SIGNATURE")
	if tokens == "" {
		return nil, errors.New("PD_SIGNATURE environment variable missing")
	}
	parts := strings.Split(tokens, ",")

	signatures := make([]string, 0, len(parts))
	for _, sig := range parts {
		trim := strings.TrimSpace(sig)
		signatures = append(signatures, trim)
	}
	return signatures, nil
}
