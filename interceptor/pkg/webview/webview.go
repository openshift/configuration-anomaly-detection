// Package webview renders a read-only browser view of CAD PagerDuty incidents.
package webview

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed templates/index.html templates/incident.html templates/error.html static/style.css static/app.js
var assetFS embed.FS

var (
	// ErrNotFound is returned when an incident ID does not exist.
	ErrNotFound = errors.New("incident not found")

	validIncidentID         = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	clusterIDFlagRe         = regexp.MustCompile(`--cluster-id(?:=|\s+)([A-Za-z0-9-]{1,64})`)
	clusterUUIDRe           = regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reportCmdClusterFirstRe = regexp.MustCompile(`^osdctl\s+cluster\s+reports\s+get\s+--cluster-id(?:=|\s+)([A-Za-z0-9-]{1,64})\s+--report-id(?:=|\s+)([A-Za-z0-9_-]{1,128})$`)
	reportCmdReportFirstRe  = regexp.MustCompile(`^osdctl\s+cluster\s+reports\s+get\s+--report-id(?:=|\s+)([A-Za-z0-9_-]{1,128})\s+--cluster-id(?:=|\s+)([A-Za-z0-9-]{1,64})$`)

	indexTmpl    = template.Must(template.ParseFS(assetFS, "templates/index.html"))
	incidentTmpl = template.Must(template.ParseFS(assetFS, "templates/incident.html"))
	errorTmpl    = template.Must(template.ParseFS(assetFS, "templates/error.html"))

	sopURLByAlert = map[string]string{
		"ControlPlaneNodesNeedResizingSRE":              "https://github.com/openshift/ops-sop/blob/master/v4/alerts/ControlPlaneNodesNeedResizingSRE.md",
		"InfraNodesNeedResizingSRE":                     "https://github.com/openshift/ops-sop/blob/master/v4/alerts/InfraNodesNeedResizingSRE.md",
		"etcdDatabaseQuotaLowSpace":                     "https://github.com/openshift/ops-sop/blob/master/v4/alerts/etcdDatabaseQuotaLowSpace.md",
		"ClusterMonitoringErrorBudgetBurnSRE":           "https://github.com/openshift/ops-sop/blob/master/v4/alerts/ClusterMonitoringErrorBudgetBurnSRE.md",
		"MachineHealthCheckUnterminatedShortCircuitSRE": "https://github.com/openshift/ops-sop/blob/master/v4/alerts/MachineHealthCheckUnterminatedShortCircuitSRE.md",
		"PodDisruptionBudgetLimitSRE":                   "https://github.com/openshift/ops-sop/blob/master/v4/alerts/PodDisruptionBudgetLimitSRE.md",
		"ClusterOperatorDown":                           "https://github.com/openshift/ops-sop/blob/master/v4/alerts/ClusterOperatorDown.md",
	}
)

const (
	defaultPagerDutyBaseURL = "https://api.pagerduty.com"
	defaultPagerDutyWebBase = "https://redhat.pagerduty.com/incidents/"
	defaultFetchTimeout     = 5 * time.Second
	defaultCacheTTL         = 2 * time.Minute
	defaultListCacheTTL     = 1 * time.Minute
	maxResponseBytes        = 2 << 20 // 2 MiB
	maxCacheEntries         = 500

	kindSuccess    = "success"
	kindWarning    = "warning"
	kindAutomation = "automation"
	kindInfo       = "info"

	basePath      = "/cadview"
	incidentsPath = "/cadview/incidents/"
	staticCSSPath = "/cadview/static/style.css"
	staticJSPath  = "/cadview/static/app.js"
)

// Incident holds the read-only PagerDuty incident and notes rendered by the webview.
type Incident struct {
	ID             string `json:"id"`
	IncidentNumber int    `json:"incident_number,omitempty"`
	Title          string `json:"title"`
	Status         string `json:"status"`
	Service        string `json:"service"`
	CreatedAt      string `json:"created_at"`
	ClusterID      string `json:"cluster_id,omitempty"`
	HTMLURL        string `json:"html_url,omitempty"`
	IsE2E          bool   `json:"-"`
	Notes          []Note `json:"notes"`
}

// Note represents a single PagerDuty incident note.
type Note struct {
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
	Author    string `json:"author"`
	Content   string `json:"content"`
}

// Section is one parsed line or block from a CAD NoteWriter note.
type Section struct {
	Kind string
	Text string
}

// ParsedNote holds a CAD or human note broken into scannable sections.
type ParsedNote struct {
	ID        string
	Author    string
	CreatedAt string
	Header    string
	IsCAD     bool
	ReportCmd string
	Sections  []Section
	Raw       string
}

// QuickCommand is a read-only CLI snippet pre-filled for an incident/cluster.
type QuickCommand struct {
	Label   string
	Command string
}

// Fetcher loads incidents for the webview.
type Fetcher interface {
	FetchIncident(ctx context.Context, incidentID string) (*Incident, error)
	ListIncidents(ctx context.Context) ([]Incident, error)
}

// Config configures the webview HTTP handler.
type Config struct {
	Fetcher        Fetcher
	GrafanaBaseURL string
	FetchTimeout   time.Duration
}

// Handler serves GET /cadview, /cadview/incidents/{id}, and /cadview/static/*.
type Handler struct {
	fetcher        Fetcher
	grafanaBaseURL string
	fetchTimeout   time.Duration
}

// NewHandler creates a webview HTTP handler.
func NewHandler(cfg Config) *Handler {
	timeout := cfg.FetchTimeout
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	return &Handler{
		fetcher:        cfg.Fetcher,
		grafanaBaseURL: strings.TrimRight(cfg.GrafanaBaseURL, "/"),
		fetchTimeout:   timeout,
	}
}

type indexPageData struct {
	Incidents         []Incident
	TotalCount        int
	TriggeredCount    int
	AcknowledgedCount int
	ResolvedCount     int
	TopAlert          string
	TopAlertCount     int
}

type incidentPageData struct {
	Incident      *Incident
	PagerDutyURL  string
	GrafanaURL    string
	SOPURL        string
	ReportCmd     string
	OutcomeKind   string
	OutcomeText   string
	CADNotes      []ParsedNote
	OtherNotes    []ParsedNote
	AllNotesCount int
	QuickCommands []QuickCommand
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	switch r.URL.Path {
	case basePath, basePath + "/":
		h.serveIndex(w, r)
	case staticCSSPath:
		serveStaticAsset(w, r, "static/style.css", "text/css; charset=utf-8")
	case staticJSPath:
		serveStaticAsset(w, r, "static/app.js", "application/javascript; charset=utf-8")
	default:
		if strings.HasPrefix(r.URL.Path, incidentsPath) {
			h.serveIncident(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

func serveStaticAsset(w http.ResponseWriter, r *http.Request, name, contentType string) {
	data, err := assetFS.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

type errorPageData struct {
	Code    int
	Title   string
	Message string
}

func writeErrorPage(w http.ResponseWriter, r *http.Request, code int, title, message string) {
	var buf bytes.Buffer
	if err := errorTmpl.Execute(&buf, errorPageData{Code: code, Title: title, Message: message}); err != nil {
		http.Error(w, message, code)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	w.WriteHeader(code)
	if r.Method == http.MethodGet {
		_, _ = w.Write(buf.Bytes())
	}
}

func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request) {
	if id := strings.TrimSpace(r.URL.Query().Get("id")); id != "" {
		if !validIncidentID.MatchString(id) {
			writeErrorPage(w, r, http.StatusBadRequest, "Invalid Incident ID",
				"Incident IDs may only contain letters, numbers, hyphens, and underscores.")
			return
		}
		http.Redirect(w, r, incidentsPath+url.PathEscape(id), http.StatusFound)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.fetchTimeout)
	defer cancel()

	incidents, err := h.fetcher.ListIncidents(ctx)
	if err != nil {
		writeErrorPage(w, r, http.StatusBadGateway, "Unable to load incidents",
			"PagerDuty did not respond in time or returned an error. Try refreshing in a moment.")
		return
	}

	data := buildIndexData(incidents)

	var buf bytes.Buffer
	if err := indexTmpl.Execute(&buf, data); err != nil {
		http.Error(w, "failed to render index view", http.StatusInternalServerError)
		return
	}
	writeHTML(w, r, buf.Bytes())
}

func buildIndexData(incidents []Incident) indexPageData {
	data := indexPageData{
		Incidents:  make([]Incident, len(incidents)),
		TotalCount: len(incidents),
	}
	alertCounts := make(map[string]int)

	for i, inc := range incidents {
		inc.IsE2E = strings.Contains(strings.ToUpper(inc.Title), "E2E")
		data.Incidents[i] = inc
		status := strings.ToLower(inc.Status)
		switch status {
		case "triggered":
			data.TriggeredCount++
		case "acknowledged":
			data.AcknowledgedCount++
		case "resolved":
			data.ResolvedCount++
		}
		if status != "resolved" {
			alertName := normalizeAlertKey(inc.Title)
			if alertName != "" {
				alertCounts[alertName]++
				if alertCounts[alertName] > data.TopAlertCount {
					data.TopAlert = alertName
					data.TopAlertCount = alertCounts[alertName]
				}
			}
		}
	}
	return data
}

func normalizeAlertKey(title string) string {
	fields := strings.Fields(title)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func (h *Handler) serveIncident(w http.ResponseWriter, r *http.Request) {
	incidentID := strings.TrimPrefix(r.URL.Path, incidentsPath)
	incidentID = strings.TrimSuffix(incidentID, "/")
	if !validIncidentID.MatchString(incidentID) {
		writeErrorPage(w, r, http.StatusBadRequest, "Invalid Incident ID",
			"Incident IDs may only contain letters, numbers, hyphens, and underscores.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.fetchTimeout)
	defer cancel()

	inc, err := h.fetcher.FetchIncident(ctx, incidentID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeErrorPage(w, r, http.StatusNotFound, "Incident not found",
				fmt.Sprintf("No PagerDuty incident with ID %q was found. Check the ID or pick one from the recent incidents list.", incidentID))
			return
		}
		writeErrorPage(w, r, http.StatusBadGateway, "Unable to load incident",
			"PagerDuty did not respond in time or returned an error. Try refreshing in a moment.")
		return
	}

	data := h.buildPageData(inc)

	var buf bytes.Buffer
	if err := incidentTmpl.Execute(&buf, data); err != nil {
		http.Error(w, "failed to render incident view", http.StatusInternalServerError)
		return
	}
	writeHTML(w, r, buf.Bytes())
}

func writeHTML(w http.ResponseWriter, r *http.Request, body []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

func (h *Handler) buildPageData(inc *Incident) incidentPageData {
	pdURL := inc.HTMLURL
	if pdURL == "" {
		pdURL = defaultPagerDutyWebBase + url.PathEscape(inc.ID)
	}

	sortedNotes := make([]Note, len(inc.Notes))
	copy(sortedNotes, inc.Notes)
	sort.SliceStable(sortedNotes, func(i, j int) bool {
		return compareNoteTime(sortedNotes[i].CreatedAt, sortedNotes[j].CreatedAt)
	})

	var cadNotes, otherNotes []ParsedNote
	reportCmd := ""
	clusterID := inc.ClusterID

	for _, n := range sortedNotes {
		parsed := ParseNote(n)
		if parsed.ReportCmd != "" && reportCmd == "" {
			reportCmd = parsed.ReportCmd
		}
		if clusterID == "" {
			if m := clusterIDFlagRe.FindStringSubmatch(n.Content); len(m) == 2 {
				clusterID = m[1]
			} else if u := clusterUUIDRe.FindString(n.Content); u != "" {
				clusterID = u
			}
		}
		if parsed.IsCAD {
			cadNotes = append(cadNotes, parsed)
		} else {
			otherNotes = append(otherNotes, parsed)
		}
	}

	if clusterID == "" {
		clusterID = clusterUUIDRe.FindString(inc.Title)
	}

	incCopy := *inc
	incCopy.ClusterID = clusterID
	incCopy.Notes = sortedNotes

	grafanaURL := buildGrafanaURL(h.grafanaBaseURL, clusterID)

	outcomeKind, outcomeText := inferOutcome(cadNotes)

	return incidentPageData{
		Incident:      &incCopy,
		PagerDutyURL:  pdURL,
		GrafanaURL:    grafanaURL,
		SOPURL:        lookupSOPURL(inc.Title),
		ReportCmd:     reportCmd,
		OutcomeKind:   outcomeKind,
		OutcomeText:   outcomeText,
		CADNotes:      cadNotes,
		OtherNotes:    otherNotes,
		AllNotesCount: len(cadNotes) + len(otherNotes),
		QuickCommands: buildQuickCommands(clusterID, reportCmd),
	}
}

func buildGrafanaURL(baseURL, clusterID string) string {
	if baseURL == "" {
		return ""
	}
	if clusterID == "" {
		return baseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	q := u.Query()
	q.Set("var-cluster_id", clusterID)
	u.RawQuery = q.Encode()
	return u.String()
}

func compareNoteTime(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339, a)
	tb, errB := time.Parse(time.RFC3339, b)
	if errA == nil && errB == nil {
		return ta.Before(tb)
	}
	return a < b
}

func parseSafeReportCmd(line string) string {
	if m := reportCmdClusterFirstRe.FindStringSubmatch(line); len(m) == 3 {
		return fmt.Sprintf("osdctl cluster reports get --cluster-id %s --report-id %s", m[1], m[2])
	}
	if m := reportCmdReportFirstRe.FindStringSubmatch(line); len(m) == 3 {
		return fmt.Sprintf("osdctl cluster reports get --cluster-id %s --report-id %s", m[2], m[1])
	}
	return ""
}

func lookupSOPURL(title string) string {
	for alert, u := range sopURLByAlert {
		if strings.Contains(title, alert) {
			return u
		}
	}
	return ""
}

func inferOutcome(cadNotes []ParsedNote) (string, string) {
	if len(cadNotes) == 0 {
		return "", ""
	}
	hasWarning := false
	for _, n := range cadNotes {
		rawLower := strings.ToLower(n.Raw)
		if strings.Contains(rawLower, "sent sl:") {
			return kindAutomation, "CAD completed pre-investigation and sent a ServiceLog"
		}
		if strings.Contains(rawLower, "sent ls:") {
			return kindWarning, "CAD completed pre-investigation and set Limited Support"
		}
		for _, s := range n.Sections {
			if s.Kind == kindWarning {
				hasWarning = true
			}
		}
	}
	if hasWarning {
		return kindWarning, "CAD completed pre-investigation with warnings — manual review needed"
	}
	return kindSuccess, "CAD completed pre-investigation"
}

func buildQuickCommands(clusterID, reportCmd string) []QuickCommand {
	cmds := make([]QuickCommand, 0, 4)
	if reportCmd != "" {
		cmds = append(cmds, QuickCommand{Label: "Fetch full CAD backplane report", Command: reportCmd})
	}
	if clusterID != "" {
		cmds = append(cmds,
			QuickCommand{Label: "OCM cluster details (read-only, no elevation)", Command: "ocm get cluster " + clusterID},
			QuickCommand{Label: "Cluster context summary", Command: "osdctl cluster context --cluster-id " + clusterID},
			QuickCommand{Label: "Recent service logs", Command: "osdctl servicelog list --cluster-id " + clusterID},
		)
	}
	return cmds
}

// ParseNote breaks a PagerDuty note into scannable sections for HTML rendering.
func ParseNote(n Note) ParsedNote {
	out := ParsedNote{
		ID:        n.ID,
		Author:    n.Author,
		CreatedAt: n.CreatedAt,
		Raw:       n.Content,
	}

	if strings.Contains(strings.ToLower(n.Author), "configuration-anomaly-detection") ||
		strings.Contains(n.Content, "Automated ") {
		out.IsCAD = true
	}

	lines := strings.Split(strings.ReplaceAll(n.Content, "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || isDivider(line) {
			continue
		}
		if out.Header == "" && strings.HasPrefix(line, "🤖 Automated ") {
			out.Header = strings.TrimSpace(strings.Trim(line, "🤖 "))
			continue
		}
		if safeCmd := parseSafeReportCmd(line); safeCmd != "" {
			out.ReportCmd = safeCmd
		}

		switch {
		case strings.HasPrefix(line, "✅"):
			out.Sections = append(out.Sections, Section{
				Kind: kindSuccess,
				Text: strings.TrimSpace(strings.TrimPrefix(line, "✅")),
			})
		case strings.HasPrefix(line, "⚠️"):
			out.Sections = append(out.Sections, Section{
				Kind: kindWarning,
				Text: strings.TrimSpace(strings.TrimPrefix(line, "⚠️")),
			})
		case strings.HasPrefix(line, "⚠"):
			out.Sections = append(out.Sections, Section{
				Kind: kindWarning,
				Text: strings.TrimSpace(strings.TrimPrefix(line, "⚠")),
			})
		case strings.HasPrefix(line, "🤖"):
			out.Sections = append(out.Sections, Section{
				Kind: kindAutomation,
				Text: strings.TrimSpace(strings.TrimPrefix(line, "🤖")),
			})
		default:
			out.Sections = append(out.Sections, Section{
				Kind: kindInfo,
				Text: line,
			})
		}
	}

	return out
}

func isDivider(s string) bool {
	if len(s) < 3 {
		return false
	}
	return strings.Trim(s, "=-_") == ""
}

// FixtureFetcher loads incident JSON files from a local directory for offline development.
type FixtureFetcher struct {
	Dir string
}

// FetchIncident reads <Dir>/<incidentID>.json.
func (f *FixtureFetcher) FetchIncident(_ context.Context, incidentID string) (*Incident, error) {
	if !validIncidentID.MatchString(incidentID) {
		return nil, ErrNotFound
	}
	path := filepath.Join(f.Dir, incidentID+".json")
	raw, err := os.ReadFile(path) // #nosec G304 -- incidentID is validated against ^[A-Za-z0-9_-]{1,64}$
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var inc Incident
	if err := json.Unmarshal(raw, &inc); err != nil {
		return nil, err
	}
	if inc.ID == "" {
		inc.ID = incidentID
	}
	return &inc, nil
}

// ListIncidents returns all fixture JSON incidents in Dir sorted newest-first.
func (f *FixtureFetcher) ListIncidents(ctx context.Context) ([]Incident, error) {
	entries, err := os.ReadDir(f.Dir)
	if err != nil {
		return nil, err
	}
	incidents := make([]Incident, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		inc, err := f.FetchIncident(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("load fixture %s: %w", entry.Name(), err)
		}
		incidents = append(incidents, *inc)
	}
	sort.Slice(incidents, func(i, j int) bool {
		return incidents[i].CreatedAt > incidents[j].CreatedAt
	})
	return incidents, nil
}

type cachedIncident struct {
	inc       *Incident
	expiresAt time.Time
}

type cachedList struct {
	incidents []Incident
	expiresAt time.Time
	valid     bool
}

// PagerDutyFetcher reads incidents and notes from the PagerDuty REST API with a bounded TTL cache.
type PagerDutyFetcher struct {
	baseURL    string
	token      string
	fromEmail  string
	serviceID  string
	httpClient *http.Client
	cacheTTL   time.Duration

	mu        sync.RWMutex
	cache     map[string]cachedIncident
	listCache cachedList
}

// NewPagerDutyFetcher creates a read-only PagerDuty fetcher.
func NewPagerDutyFetcher(token, fromEmail, baseURL, serviceID string) *PagerDutyFetcher {
	if baseURL == "" {
		baseURL = defaultPagerDutyBaseURL
	}
	return &PagerDutyFetcher{
		baseURL:    strings.TrimRight(baseURL, "/"),
		token:      token,
		fromEmail:  fromEmail,
		serviceID:  strings.TrimSpace(serviceID),
		httpClient: &http.Client{Timeout: defaultFetchTimeout},
		cacheTTL:   defaultCacheTTL,
		cache:      make(map[string]cachedIncident),
	}
}

// ListIncidents fetches the most recent PagerDuty incidents.
func (p *PagerDutyFetcher) ListIncidents(ctx context.Context) ([]Incident, error) {
	p.mu.RLock()
	if p.listCache.valid && time.Now().Before(p.listCache.expiresAt) {
		out := p.listCache.incidents
		p.mu.RUnlock()
		return out, nil
	}
	p.mu.RUnlock()

	params := url.Values{}
	params.Set("limit", "25")
	params.Set("sort_by", "created_at:desc")
	if p.serviceID != "" {
		params.Add("service_ids[]", p.serviceID)
	}

	var resp struct {
		Incidents []struct {
			ID             string `json:"id"`
			IncidentNumber int    `json:"incident_number"`
			Title          string `json:"title"`
			Status         string `json:"status"`
			CreatedAt      string `json:"created_at"`
			HTMLURL        string `json:"html_url"`
			Service        struct {
				Summary string `json:"summary"`
			} `json:"service"`
		} `json:"incidents"`
	}
	if err := p.getJSON(ctx, "/incidents?"+params.Encode(), &resp); err != nil {
		return nil, err
	}

	incidents := make([]Incident, 0, len(resp.Incidents))
	for _, item := range resp.Incidents {
		incidents = append(incidents, Incident{
			ID:             item.ID,
			IncidentNumber: item.IncidentNumber,
			Title:          item.Title,
			Status:         item.Status,
			Service:        item.Service.Summary,
			CreatedAt:      item.CreatedAt,
			ClusterID:      clusterUUIDRe.FindString(item.Title),
			HTMLURL:        item.HTMLURL,
		})
	}

	p.mu.Lock()
	p.listCache = cachedList{
		incidents: incidents,
		expiresAt: time.Now().Add(defaultListCacheTTL),
		valid:     true,
	}
	p.mu.Unlock()

	return incidents, nil
}

// FetchIncident fetches an incident and its notes from PagerDuty.
func (p *PagerDutyFetcher) FetchIncident(ctx context.Context, incidentID string) (*Incident, error) {
	if !validIncidentID.MatchString(incidentID) {
		return nil, ErrNotFound
	}

	p.mu.RLock()
	if entry, ok := p.cache[incidentID]; ok && time.Now().Before(entry.expiresAt) {
		p.mu.RUnlock()
		return entry.inc, nil
	}
	p.mu.RUnlock()

	var incResp struct {
		Incident struct {
			ID             string `json:"id"`
			IncidentNumber int    `json:"incident_number"`
			Title          string `json:"title"`
			Status         string `json:"status"`
			CreatedAt      string `json:"created_at"`
			HTMLURL        string `json:"html_url"`
			Service        struct {
				Summary string `json:"summary"`
			} `json:"service"`
		} `json:"incident"`
	}
	if err := p.getJSON(ctx, "/incidents/"+url.PathEscape(incidentID), &incResp); err != nil {
		return nil, err
	}

	var notesResp struct {
		Notes []struct {
			ID        string `json:"id"`
			CreatedAt string `json:"created_at"`
			Content   string `json:"content"`
			User      struct {
				Summary string `json:"summary"`
			} `json:"user"`
		} `json:"notes"`
	}
	if err := p.getJSON(ctx, "/incidents/"+url.PathEscape(incidentID)+"/notes", &notesResp); err != nil {
		return nil, err
	}

	inc := &Incident{
		ID:             incResp.Incident.ID,
		IncidentNumber: incResp.Incident.IncidentNumber,
		Title:          incResp.Incident.Title,
		Status:         incResp.Incident.Status,
		Service:        incResp.Incident.Service.Summary,
		CreatedAt:      incResp.Incident.CreatedAt,
		HTMLURL:        incResp.Incident.HTMLURL,
		Notes:          make([]Note, 0, len(notesResp.Notes)),
	}
	for _, n := range notesResp.Notes {
		inc.Notes = append(inc.Notes, Note{
			ID:        n.ID,
			CreatedAt: n.CreatedAt,
			Author:    n.User.Summary,
			Content:   n.Content,
		})
	}

	now := time.Now()
	p.mu.Lock()
	if len(p.cache) >= maxCacheEntries {
		for k, v := range p.cache {
			if now.After(v.expiresAt) {
				delete(p.cache, k)
			}
		}
		if len(p.cache) >= maxCacheEntries {
			clear(p.cache)
		}
	}
	p.cache[incidentID] = cachedIncident{
		inc:       inc,
		expiresAt: now.Add(p.cacheTTL),
	}
	p.mu.Unlock()

	return inc, nil
}

func (p *PagerDutyFetcher) getJSON(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Token token="+p.token)
	req.Header.Set("Accept", "application/vnd.pagerduty+json;version=2")
	if p.fromEmail != "" {
		req.Header.Set("From", p.fromEmail)
	}

	resp, err := p.httpClient.Do(req) // #nosec G704 -- baseURL is configured server-side, path is escaped
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("pagerduty API returned status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(dst)
}
