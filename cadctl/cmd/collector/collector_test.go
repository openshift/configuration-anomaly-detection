package collector

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBoolEnv(t *testing.T) {
	const name = "CAD_MUSTGATHER_ENABLE_HCP"

	t.Setenv(name, "")
	value, err := boolEnv(name)
	require.NoError(t, err)
	assert.False(t, value)

	t.Setenv(name, "true")
	value, err = boolEnv(name)
	require.NoError(t, err)
	assert.True(t, value)

	t.Setenv(name, "yes")
	_, err = boolEnv(name)
	require.Error(t, err)
	assert.Contains(t, err.Error(), name)
}

func TestNewCollectorCmdDefersInvalidEnvToRun(t *testing.T) {
	t.Setenv("CAD_MUSTGATHER_ENABLE_HCP", "yes")
	t.Setenv("CAD_MUSTGATHER_PAGE_ON_FAILURE", "on")

	_, err := NewCollectorCmd()
	require.NoError(t, err)

	err = run(nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CAD_MUSTGATHER_ENABLE_HCP")
	assert.Contains(t, err.Error(), "CAD_MUSTGATHER_PAGE_ON_FAILURE")
}
