package gc_test

import (
	"context"
	"testing"
	"time"

	"github.com/lesomnus/flob"
	"github.com/lesomnus/otx"
	"github.com/lesomnus/otx/otxtest"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/lesomnus/cr/gc"
	"github.com/lesomnus/cr/index"
)

// TestCollectionIsMeasured: a run is counted by what it was and how it
// ended, what it removed is counted, and the index is asked how much it
// holds.
func TestCollectionIsMeasured(t *testing.T) {
	h := otxtest.New(t)
	ctx := h.Into(context.Background())
	e := newEnv(t)
	e.image("acme/app", "latest", "kept")
	stray := e.blob("acme/app", []byte("stray"))
	e.clock.Add(2 * time.Hour)

	col := gc.New(gc.Config{Stores: e.stores, Index: e.ix, Runs: &gc.MemRuns{}, Now: e.clock.Now, Meter: otx.From(ctx).Meter()})
	run, err := col.Collect(ctx, gc.KindFull, gc.TriggerCli)
	require.NoError(t, err)
	require.Equal(t, 1, run.Blobs)
	require.False(t, e.has("acme/app", stray.Digest))

	sums := map[string]int64{}
	gauges := map[string]int64{}
	durations := 0
	for _, sm := range h.Collect(ctx).ScopeMetrics {
		for _, m := range sm.Metrics {
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range data.DataPoints {
					key := m.Name
					if what, ok := dp.Attributes.Value("cr.gc.what"); ok {
						key += " " + what.AsString()
					}
					if state, ok := dp.Attributes.Value("cr.gc.state"); ok {
						key += " " + state.AsString()
					}
					sums[key] += dp.Value
				}
			case metricdata.Gauge[int64]:
				for _, dp := range data.DataPoints {
					gauges[m.Name] = dp.Value
				}
			case metricdata.Histogram[float64]:
				if m.Name == "cr.gc.run.duration" {
					durations += len(data.DataPoints)
				}
			}
		}
	}
	require.Equal(t, int64(1), sums["cr.gc.runs done"])
	require.Equal(t, int64(1), sums["cr.gc.reclaimed blobs"])
	require.Equal(t, int64(len("stray")), sums["cr.gc.reclaimed.bytes"])
	require.Equal(t, 1, durations)
	require.Equal(t, int64(0), gauges["cr.gc.missing"])
	require.Equal(t, int64(1), gauges["cr.repositories"])
	require.Equal(t, int64(1), gauges["cr.manifests"])
	require.Equal(t, int64(1), gauges["cr.tags"])
}

type lostElection struct{}

func (lostElection) Lead(context.Context, string, func(context.Context) error) (bool, error) {
	return false, nil
}

type busySweep struct {
	index.Index
	calls    int
	failAt   int
	stayBusy bool
}

func (i *busySweep) Lock(ctx context.Context, repo string) (func(), error) {
	i.calls++
	if i.calls == i.failAt || (i.stayBusy && i.calls > i.failAt) {
		return nil, index.ErrBusy
	}
	return i.Index.Lock(ctx, repo)
}

func TestOnlySuccessfulFullScansReportMissing(t *testing.T) {
	h := otxtest.New(t)
	ctx := h.Into(context.Background())
	e := newEnv(t)
	const repo = "acme/app"
	m, _ := e.image(repo, "latest", "kept")
	require.NoError(t, e.stores.Use(repo).Erase(ctx, flob.Digest(m.Digest)))
	e.blob(repo, []byte("stray"))
	e.clock.Add(2 * time.Hour)
	cfg := gc.Config{Stores: e.stores, Index: e.ix, Now: e.clock.Now, Meter: otx.From(ctx).Meter()}
	check := func(want int64, success bool) {
		run, err := gc.New(cfg).Collect(ctx, gc.KindFull, gc.TriggerCli)
		if success {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
			require.Equal(t, gc.StateFailed, run.State)
		}
		var values []int64
		for _, sm := range h.Collect(ctx).ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == "cr.gc.missing" {
					for _, p := range m.Data.(metricdata.Gauge[int64]).DataPoints {
						values = append(values, p.Value)
					}
				}
			}
		}
		if success || len(values) > 0 {
			require.Equal(t, []int64{want}, values)
		}
	}
	check(1, true)
	cfg.Leader = lostElection{}
	check(1, false)
	cfg.Leader = nil
	e.blob(repo, []byte("another stray"))
	e.clock.Add(2 * time.Hour)
	cfg.Index = &busySweep{Index: e.ix, failAt: 1, stayBusy: true}
	check(1, false)
	cfg.Index = e.ix
	e.image(repo, "latest", "kept")
	check(0, true)
}

func TestFullCountsErasuresAcrossRetries(t *testing.T) {
	for _, busy := range []bool{false, true} {
		h := otxtest.New(t)
		ctx := h.Into(context.Background())
		e := newEnv(t)
		for i := range 101 {
			e.blob("acme/app", []byte{byte(i)})
		}
		e.clock.Add(2 * time.Hour)
		ix := &busySweep{Index: e.ix, failAt: 2, stayBusy: busy}
		runs := &gc.MemRuns{}
		col := gc.New(gc.Config{Stores: e.stores, Index: ix, Now: e.clock.Now, Meter: otx.From(ctx).Meter(), Runs: runs})
		run, err := col.Collect(ctx, gc.KindFull, gc.TriggerCli)
		want := 101
		if busy {
			require.ErrorIs(t, err, index.ErrBusy)
			require.Zero(t, run.Repositories)
			want = 100
		} else {
			require.NoError(t, err)
			require.Equal(t, 1, run.Repositories)
		}
		got, err := runs.Get(ctx, run.ID)
		require.NoError(t, err)
		require.Equal(t, want, got.Blobs)
		require.Equal(t, int64(want), got.Bytes)
		sums := map[string]int64{}
		for _, sm := range h.Collect(ctx).ScopeMetrics {
			for _, m := range sm.Metrics {
				if data, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, p := range data.DataPoints {
						sums[m.Name] += p.Value
					}
				}
			}
		}
		require.Equal(t, int64(want), sums["cr.gc.reclaimed"])
		require.Equal(t, int64(want), sums["cr.gc.reclaimed.bytes"])
	}
}
