package mustgather

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openshift/configuration-anomaly-detection/pkg/executor"
	"github.com/openshift/configuration-anomaly-detection/pkg/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestClassicLockNameDoesNotCollideWithHCPPrefix(t *testing.T) {
	assert.False(t, strings.HasPrefix(mustGatherLockNamePrefix, mustGatherNamespacePrefix))
}

func TestLockFailureReason(t *testing.T) {
	gr := schema.GroupResource{Resource: "leases"}
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "forbidden", err: apierrors.NewForbidden(gr, "lock", errors.New("denied")), want: metrics.MustGatherLockReasonForbidden},
		{name: "unauthorized", err: apierrors.NewUnauthorized("no"), want: metrics.MustGatherLockReasonUnauthorized},
		{name: "timeout", err: apierrors.NewTimeoutError("timeout", 1), want: metrics.MustGatherLockReasonTimeout},
		{name: "server timeout", err: apierrors.NewServerTimeout(gr, "create", 1), want: metrics.MustGatherLockReasonTimeout},
		{name: "deadline", err: context.DeadlineExceeded, want: metrics.MustGatherLockReasonTimeout},
		{name: "unavailable", err: apierrors.NewServiceUnavailable("down"), want: metrics.MustGatherLockReasonUnavailable},
		{name: "too many requests", err: apierrors.NewTooManyRequests("slow", 1), want: metrics.MustGatherLockReasonUnavailable},
		{name: "internal", err: apierrors.NewInternalError(errors.New("boom")), want: metrics.MustGatherLockReasonUnavailable},
		{name: "other", err: errors.New("boom"), want: metrics.MustGatherLockReasonOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, lockFailureReason(tt.err))
		})
	}
}

func TestLockAcquireFailureIsSkipWithoutEscalation(t *testing.T) {
	status, reason, actions := lockAcquireFailureResult("cluster-1", errors.New("forbidden"))
	assert.Equal(t, metrics.MustGatherStatusSkipped, status)
	assert.Equal(t, outcomeReasonLockAcquireFailed, reason)
	require.Len(t, actions, 1)
	assert.Equal(t, string(executor.ActionTypePagerDutyNote), actions[0].Type())
}

func TestAcquireClassicMustGatherLock(t *testing.T) {
	ctx := context.Background()
	lockName := mustGatherLockNamePrefix + "cluster-1"
	lockKey := client.ObjectKey{Name: lockName, Namespace: mustGatherLockNamespace}

	t.Run("creates and releases", func(t *testing.T) {
		k8sClient := newFakeClientWithObjects(t)
		release, inProgress, err := acquireClassicMustGatherLock(ctx, k8sClient, "cluster-1")
		require.NoError(t, err)
		assert.False(t, inProgress)
		require.NotNil(t, release)

		lease := &coordinationv1.Lease{}
		require.NoError(t, k8sClient.Get(ctx, lockKey, lease))
		release()
		assert.True(t, apierrors.IsNotFound(k8sClient.Get(ctx, lockKey, lease)))
	})

	t.Run("fresh existing lease is in progress", func(t *testing.T) {
		duration := int32(mustGatherLockLeaseDuration / time.Second)
		now := metav1.NewMicroTime(time.Now())
		k8sClient := newFakeClientWithObjects(t, &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: lockName, Namespace: mustGatherLockNamespace},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       new("other-holder"),
				LeaseDurationSeconds: &duration,
				RenewTime:            &now,
			},
		})
		release, inProgress, err := acquireClassicMustGatherLock(ctx, k8sClient, "cluster-1")
		require.NoError(t, err)
		assert.True(t, inProgress)
		assert.Nil(t, release)
	})

	t.Run("expired lease is taken over", func(t *testing.T) {
		duration := int32(time.Hour / time.Second)
		old := metav1.NewMicroTime(time.Now().Add(-2 * time.Hour))
		k8sClient := newFakeClientWithObjects(t, &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: lockName, Namespace: mustGatherLockNamespace},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       new("dead-holder"),
				LeaseDurationSeconds: &duration,
				RenewTime:            &old,
			},
		})
		release, inProgress, err := acquireClassicMustGatherLock(ctx, k8sClient, "cluster-1")
		require.NoError(t, err)
		assert.False(t, inProgress)
		require.NotNil(t, release)

		lease := &coordinationv1.Lease{}
		require.NoError(t, k8sClient.Get(ctx, lockKey, lease))
		require.NotNil(t, lease.Spec.HolderIdentity)
		assert.NotEqual(t, "dead-holder", *lease.Spec.HolderIdentity)
		release()
	})

	t.Run("release does not delete a taken-over lease", func(t *testing.T) {
		k8sClient := newFakeClientWithObjects(t)
		release, inProgress, err := acquireClassicMustGatherLock(ctx, k8sClient, "cluster-1")
		require.NoError(t, err)
		assert.False(t, inProgress)
		require.NotNil(t, release)

		lease := &coordinationv1.Lease{}
		require.NoError(t, k8sClient.Get(ctx, lockKey, lease))
		now := metav1.NewMicroTime(time.Now())
		lease.Spec.HolderIdentity = new("other-holder")
		lease.Spec.RenewTime = &now
		require.NoError(t, k8sClient.Update(ctx, lease))

		release()
		assert.NoError(t, k8sClient.Get(ctx, lockKey, lease))
	})

	t.Run("missing client fails closed", func(t *testing.T) {
		_, _, err := acquireClassicMustGatherLock(ctx, nil, "cluster-1")
		assert.Error(t, err)
	})
}
