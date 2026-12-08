package webview

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type stubFetcher struct {
	inc  *Incident
	list []Incident
	err  error
}

func (s *stubFetcher) FetchIncident(_ context.Context, _ string) (*Incident, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.inc, nil
}

func (s *stubFetcher) ListIncidents(_ context.Context) ([]Incident, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.list, nil
}

func TestHandlerRendersIndexAndRedirect(t *testing.T) {
	h := NewHandler(Config{
		Fetcher: &stubFetcher{
			list: []Incident{
				{ID: "Q3I6J1GGEZHYS9", Title: "ControlPlaneNodesNeedResizingSRE - E2E", Status: "triggered", Service: "CAD Stage"},
			},
		},
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/cadview", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "/cadview/incidents/Q3I6J1GGEZHYS9") {
		t.Fatalf("expected incident link in index HTML")
	}

	reqJump := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/cadview?id=Q3I6J1GGEZHYS9", nil)
	recJump := httptest.NewRecorder()
	h.ServeHTTP(recJump, reqJump)
	if recJump.Code != http.StatusFound || recJump.Header().Get("Location") != "/cadview/incidents/Q3I6J1GGEZHYS9" {
		t.Fatalf("expected 302 redirect, got %d -> %q", recJump.Code, recJump.Header().Get("Location"))
	}
}

func TestHandlerRendersKnownIncidentAndGrafanaLink(t *testing.T) {
	h := NewHandler(Config{
		Fetcher: &stubFetcher{
			inc: &Incident{
				ID:        "Q3I6J1GGEZHYS9",
				Title:     "ControlPlaneNodesNeedResizingSRE - E2E",
				Status:    "triggered",
				Service:   "CAD Stage",
				CreatedAt: "2026-11-20T01:25:27Z",
				HTMLURL:   "https://redhat.pagerduty.com/incidents/Q3I6J1GGEZHYS9",
				Notes: []Note{
					{
						ID:        "PXMCG5I",
						CreatedAt: "2026-11-20T01:25:37Z",
						Author:    "Configuration-Anomaly-Detection User",
						Content: "🤖 Automated controlplanenodesneedresizing pre-investigation 🤖\n" +
							"===========================\n" +
							"✅ No control-plane node is at or above the alert threshold.\n" +
							"===========================\n" +
							"🤖 View the full cluster report:\n" +
							"osdctl cluster reports get --cluster-id 2u2qnk18uqg8d4kn50nqgsovfm0il8c6 --report-id 3MLlsmhKfOW741YWW8EczK5ilVZ",
					},
				},
			},
		},
		GrafanaBaseURL: "https://grafana.example.internal/d/cad-cluster",
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/cadview/incidents/Q3I6J1GGEZHYS9", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"ControlPlaneNodesNeedResizingSRE - E2E",
		"2u2qnk18uqg8d4kn50nqgsovfm0il8c6",
		"No control-plane node is at or above the alert threshold.",
		"https://redhat.pagerduty.com/incidents/Q3I6J1GGEZHYS9",
		"https://grafana.example.internal/d/cad-cluster?var-cluster_id=2u2qnk18uqg8d4kn50nqgsovfm0il8c6",
		"section-success",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected response HTML to contain %q", want)
		}
	}
}

func TestHandlerNotFoundAndErrors(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     string
		err      error
		wantCode int
	}{
		{name: "unknown incident returns 404", method: http.MethodGet, path: "/cadview/incidents/UNKNOWN123", err: ErrNotFound, wantCode: http.StatusNotFound},
		{name: "invalid id returns 400", method: http.MethodGet, path: "/cadview/incidents/../etc/passwd", wantCode: http.StatusBadRequest},
		{name: "post returns 405", method: http.MethodPost, path: "/cadview/incidents/Q3I6J1GGEZHYS9", wantCode: http.StatusMethodNotAllowed},
		{name: "upstream error returns 502", method: http.MethodGet, path: "/cadview/incidents/Q3I6J1GGEZHYS9", err: errors.New("boom"), wantCode: http.StatusBadGateway},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHandler(Config{Fetcher: &stubFetcher{err: tt.err}})
			req := httptest.NewRequestWithContext(context.Background(), tt.method, tt.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.wantCode {
				t.Fatalf("expected %d, got %d", tt.wantCode, rec.Code)
			}
		})
	}
}

func TestHandlerEscapesHTML(t *testing.T) {
	h := NewHandler(Config{
		Fetcher: &stubFetcher{
			inc: &Incident{
				ID:     "Q1XSS",
				Title:  "<script>alert(1)</script>",
				Status: "triggered",
				Notes: []Note{
					{Author: "Configuration-Anomaly-Detection User", Content: "⚠️ <img src=x onerror=alert(1)>"},
				},
			},
		},
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/cadview/incidents/Q1XSS", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "<script>alert(1)</script>") {
		t.Fatal("unescaped script tag found in rendered HTML")
	}
}

func TestPagerDutyFetcherAndCache(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/incidents":
			_, _ = w.Write([]byte(`{"incidents":[{"id":"Q1TEST","incident_number":42,"title":"etcdDatabaseQuotaLowSpace","status":"triggered","created_at":"2026-12-01T00:00:00Z","html_url":"https://redhat.pagerduty.com/incidents/Q1TEST","service":{"summary":"CAD Stage"}}]}`))
		case "/incidents/Q1TEST":
			_, _ = w.Write([]byte(`{"incident":{"id":"Q1TEST","incident_number":42,"title":"etcdDatabaseQuotaLowSpace","status":"triggered","created_at":"2026-12-01T00:00:00Z","html_url":"https://redhat.pagerduty.com/incidents/Q1TEST","service":{"summary":"CAD Stage"}}}`))
		case "/incidents/Q1TEST/notes":
			_, _ = w.Write([]byte(`{"notes":[{"id":"N1","created_at":"2026-12-01T00:00:10Z","content":"✅ Checked etcd","user":{"summary":"Configuration-Anomaly-Detection User"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	fetcher := NewPagerDutyFetcher("test-token", "sre@redhat.com", srv.URL, "P4BLYHK")
	list, err := fetcher.ListIncidents(context.Background())
	if err != nil || len(list) != 1 || list[0].ID != "Q1TEST" {
		t.Fatalf("unexpected list result: %+v, err=%v", list, err)
	}

	inc1, err := fetcher.FetchIncident(context.Background(), "Q1TEST")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if inc1.Title != "etcdDatabaseQuotaLowSpace" || len(inc1.Notes) != 1 {
		t.Fatalf("unexpected incident payload: %+v", inc1)
	}

	// Second call should be served from cache.
	_, err = fetcher.FetchIncident(context.Background(), "Q1TEST")
	if err != nil {
		t.Fatalf("unexpected cached error: %v", err)
	}
	if hits != 3 {
		t.Fatalf("expected 3 upstream requests (list + incident + notes), got %d", hits)
	}

	_, err = fetcher.FetchIncident(context.Background(), "MISSING")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestParseSafeReportCmd(t *testing.T) {
	valid := "osdctl cluster reports get --cluster-id 2abc123 --report-id rep_01-XYZ"
	if got := parseSafeReportCmd(valid); got != valid {
		t.Fatalf("expected %q, got %q", valid, got)
	}

	reversed := "osdctl cluster reports get --report-id rep_01 --cluster-id 2abc123"
	want := "osdctl cluster reports get --cluster-id 2abc123 --report-id rep_01"
	if got := parseSafeReportCmd(reversed); got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}

	injected := "osdctl cluster reports get --cluster-id abc --report-id def; touch /tmp/injected"
	if got := parseSafeReportCmd(injected); got != "" {
		t.Fatalf("expected injected command to be rejected, got %q", got)
	}
}

func TestInferOutcome(t *testing.T) {
	informing := []ParsedNote{ParseNote(Note{
		Author:  "configuration-anomaly-detection",
		Content: "⚠️ Informing mode: would send service log\n",
	})}
	kind, text := inferOutcome(informing)
	if kind != kindWarning || strings.Contains(text, "sent a ServiceLog") {
		t.Fatalf("expected warning without ServiceLog completion, got (%q, %q)", kind, text)
	}

	sentSL := []ParsedNote{ParseNote(Note{
		Author:  "configuration-anomaly-detection",
		Content: "🤖 Sent SL: 'cluster-needs-resize'\n",
	})}
	kind, text = inferOutcome(sentSL)
	if kind != kindAutomation || !strings.Contains(text, "sent a ServiceLog") {
		t.Fatalf("expected ServiceLog outcome, got (%q, %q)", kind, text)
	}

	sentLS := []ParsedNote{ParseNote(Note{
		Author:  "configuration-anomaly-detection",
		Content: "🤖 Sent LS: 'unsupported-config'\n",
	})}
	kind, text = inferOutcome(sentLS)
	if kind != kindWarning || !strings.Contains(text, "Limited Support") {
		t.Fatalf("expected Limited Support outcome, got (%q, %q)", kind, text)
	}
}

func TestBuildQuickCommandsUsesClusterIDFlag(t *testing.T) {
	cmds := buildQuickCommands("cluster-123", "")
	foundContext := false
	foundSL := false
	for _, c := range cmds {
		if c.Command == "osdctl cluster context --cluster-id cluster-123" {
			foundContext = true
		}
		if c.Command == "osdctl servicelog list --cluster-id cluster-123" {
			foundSL = true
		}
	}
	if !foundContext || !foundSL {
		t.Fatalf("expected --cluster-id flags in quick commands, got %+v", cmds)
	}
}

func TestBuildGrafanaURLPreservesQueryParams(t *testing.T) {
	got := buildGrafanaURL("https://grafana.example/d/cad?orgId=1#top", "abc-123")
	if !strings.Contains(got, "orgId=1") || !strings.Contains(got, "var-cluster_id=abc-123") || !strings.HasSuffix(got, "#top") {
		t.Fatalf("unexpected grafana URL: %q", got)
	}
	if strings.Count(got, "?") != 1 {
		t.Fatalf("expected single query string separator, got %q", got)
	}
}

func TestBuildIndexDataExcludesResolvedFromTopAlert(t *testing.T) {
	data := buildIndexData([]Incident{
		{ID: "1", Title: "AlertA on c1", Status: "resolved"},
		{ID: "2", Title: "AlertA on c2", Status: "resolved"},
		{ID: "3", Title: "AlertB on c3", Status: "triggered"},
	})
	if data.ResolvedCount != 2 || data.TriggeredCount != 1 {
		t.Fatalf("unexpected status counts: %+v", data)
	}
	if data.TopAlert != "AlertB" || data.TopAlertCount != 1 {
		t.Fatalf("expected active AlertB (1) as top firing alert, got %q (%d)", data.TopAlert, data.TopAlertCount)
	}
}

func TestFixtureFetcherReturnsMalformedError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "BROKEN.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &FixtureFetcher{Dir: dir}
	_, err := f.ListIncidents(context.Background())
	if err == nil || !strings.Contains(err.Error(), "BROKEN.json") {
		t.Fatalf("expected error mentioning BROKEN.json, got %v", err)
	}
}

func TestPagerDutyFetcherCachesEmptyList(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"incidents":[]}`))
	}))
	defer srv.Close()

	fetcher := NewPagerDutyFetcher("tok", "sre@redhat.com", srv.URL, "")
	for i := 0; i < 2; i++ {
		list, err := fetcher.ListIncidents(context.Background())
		if err != nil {
			t.Fatalf("ListIncidents(%d): %v", i, err)
		}
		if len(list) != 0 {
			t.Fatalf("expected empty list, got %d", len(list))
		}
	}
	if hits != 1 {
		t.Fatalf("expected empty list to be cached (1 upstream hit), got %d", hits)
	}
}

func TestBuildPageDataSortsTimelineChronologically(t *testing.T) {
	h := NewHandler(Config{Fetcher: &FixtureFetcher{Dir: t.TempDir()}})
	inc := &Incident{
		ID:    "Q1",
		Title: "Alert",
		Notes: []Note{
			{ID: "n2", Author: "configuration-anomaly-detection", CreatedAt: "2026-12-07T10:05:00Z", Content: "second"},
			{ID: "n1", Author: "sre", CreatedAt: "2026-12-07T10:01:00Z", Content: "first"},
		},
	}
	data := h.buildPageData(inc)
	if len(data.Incident.Notes) != 2 || data.Incident.Notes[0].ID != "n1" || data.Incident.Notes[1].ID != "n2" {
		t.Fatalf("expected notes sorted chronologically [n1, n2], got %+v", data.Incident.Notes)
	}
}
