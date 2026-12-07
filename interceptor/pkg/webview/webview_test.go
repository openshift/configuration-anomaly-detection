package webview

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
