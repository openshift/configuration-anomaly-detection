package mustgather

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestBuildMustGatherCommandFlags(t *testing.T) {
	legacy := buildMustGatherCommandFlags("/tmp/out", 0)
	assert.Contains(t, legacy, "--dest-dir=/tmp/out")
	assert.Contains(t, legacy, "--since=12h")
	assert.NotContains(t, legacy, "--timeout=2h0m0s")

	collector := buildMustGatherCommandFlags("/tmp/out", 2*time.Hour)
	assert.Contains(t, collector, "--timeout=2h0m0s")
}
