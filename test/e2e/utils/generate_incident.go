package utils

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"

	sdk "github.com/PagerDuty/go-pagerduty"
)

type TestPagerDutyClient interface {
	TriggerIncident(alertTitle, clusterID string) (string, error)
	GetIncidentID(ctx context.Context, dedupKey string) (string, error)
	ResolveIncident(dedupKey string) error
}
type client struct {
	routingKey string
	apiClient  *sdk.Client
}

func NewClient(routingKey string, apiToken string) TestPagerDutyClient {
	c := &client{routingKey: routingKey}
	c.apiClient = sdk.NewClient(apiToken)

	return c
}

// TriggerIncident creates a PagerDuty incident for testing purposes using the given alert title and cluster ID
func (c *client) TriggerIncident(alertTitle, clusterID string) (string, error) {
	event := sdk.V2Event{
		RoutingKey: c.routingKey,
		Action:     "trigger",
		DedupKey:   generateUUID(),
		Payload: &sdk.V2Payload{
			Summary:   alertTitle + " - E2E",
			Source:    "cad-integration-testing",
			Severity:  "critical",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Details: map[string]interface{}{
				"alertname":  alertTitle,
				"cluster_id": clusterID,
			},
		},
	}
	resp, err := sdk.ManageEventWithContext(context.Background(), event)
	if err != nil {
		return "", err
	}
	return resp.DedupKey, nil
}

// PD creates incidents from events asynchronously, so a lookup right after
// TriggerIncident can return "no incident found". You may wrap it in Eventually.
func (c *client) GetIncidentID(ctx context.Context, dedupKey string) (string, error) {
	if c.apiClient == nil {
		return "", fmt.Errorf("API token required for GetIncidentID")
	}
	if dedupKey == "" {
		return "", fmt.Errorf("dedupKey must not be empty")
	}
	resp, err := c.apiClient.ListIncidentsWithContext(ctx, sdk.ListIncidentsOptions{
		IncidentKey: dedupKey,
		Statuses:    []string{"triggered", "acknowledged"},
	})
	if err != nil {
		return "", fmt.Errorf("listing incidents for dedup key %s: %w", dedupKey, err)
	}
	if len(resp.Incidents) == 0 {
		return "", fmt.Errorf("no incident found for dedup key %s", dedupKey)
	}
	return resp.Incidents[0].ID, nil
}

func (c *client) ResolveIncident(dedupKey string) error {
	event := sdk.V2Event{
		RoutingKey: c.routingKey,
		Action:     "resolve",
		DedupKey:   dedupKey,
	}
	_, err := sdk.ManageEventWithContext(context.Background(), event)
	return err
}

func generateUUID() string {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	if err != nil {
		// Fallback to timestamp-based if crypto/rand fails
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	// Set version (4) and variant bits
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
