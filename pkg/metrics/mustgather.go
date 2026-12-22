package metrics

// MustGatherAttempt records the started and outcome metrics of a single
// must-gather attempt. The started counter is incremented on creation; callers
// must call Finish exactly once to record the outcome.
type MustGatherAttempt struct {
	source    string
	alertType string
	product   string
}

func normalizeAttemptLabels(source, alertType string) (string, string) {
	if source == "" {
		source = MustGatherSourceUnknown
	}
	if alertType == "" {
		alertType = MustGatherSourceUnknown
	}
	return source, alertType
}

// StartMustGatherAttempt increments MustGatherStarted and returns the attempt
// whose outcome must be recorded with Finish. Empty source or alertType values
// are recorded as "unknown".
func StartMustGatherAttempt(source, alertType, product string) *MustGatherAttempt {
	source, alertType = normalizeAttemptLabels(source, alertType)
	a := &MustGatherAttempt{source: source, alertType: alertType, product: product}
	Inc(MustGatherStarted, a.source, a.alertType, a.product)
	return a
}

// RecordMustGatherSkip records a gate-level skip without incrementing
// MustGatherStarted: the collection phase was never entered. This keeps the
// started-based success rate and the silent-death accounting honest.
func RecordMustGatherSkip(source, alertType, product, reason string) {
	source, alertType = normalizeAttemptLabels(source, alertType)
	Inc(MustGatherOutcome, MustGatherStatusSkipped, reason, source, alertType, product, MustGatherPhaseGate)
}

// Finish increments MustGatherOutcome for the attempt.
func (a *MustGatherAttempt) Finish(status, reason string) {
	Inc(MustGatherOutcome, status, reason, a.source, a.alertType, a.product, MustGatherPhaseStarted)
}
