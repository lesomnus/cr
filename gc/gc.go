// Package gc reclaims what nothing refers to.
//
// This is the tier that runs on its own and never loses data: expired uploads,
// tags past a retention rule, and manifests nothing tags, holds, refers to or
// pulled within a grace period. Every step removes a reference the index no
// longer has, so a race with a push leaks a blob to the sweep and never takes
// away one something still points at.
package gc

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lesomnus/flob"
	"github.com/lesomnus/otx/log"
	"github.com/opencontainers/go-digest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/lesomnus/cr/auth"
	"github.com/lesomnus/cr/index"
	"github.com/lesomnus/cr/telemetry"
)

// Leader decides which of several replicas runs the work called name.
type Leader interface {
	Lead(ctx context.Context, name string, fn func(context.Context) error) (bool, error)
}

type Config struct {
	Stores flob.Stores
	Index  index.Index

	// Policy answers the tag rules in force; nil is none.
	Policy func() *auth.Policy

	// Untagged is how old a manifest nothing tags, holds, refers to or pulled
	// must be before it goes; zero keeps them.
	Untagged time.Duration

	// Orphaned is the grace after a subject was registered as absent. Zero
	// disables this independent collection, without stopping candidate tracking.
	Orphaned time.Duration

	// RescanOrphans restarts discovery before each orphan collection. Intended
	// for a one-off manual run; ignored when Orphaned is disabled or a cache's
	// retention takes precedence. Existing candidate grace periods are kept.
	RescanOrphans bool

	// Delay is how long a blob must have been in a repository before a sweep
	// erases it, which keeps the blobs of a push whose manifest has not
	// arrived; zero is an hour, and a negative duration erases at once.
	Delay time.Duration

	// Every is how often Spin runs; zero is an hour and negative is never.
	Every time.Duration

	// FullEvery is how often a full collection runs on its own; zero never.
	FullEvery time.Duration

	// Leader picks the one replica that runs; nil runs here.
	Leader Leader

	// Runs records every run; nil records nothing.
	Runs Runs

	// Cache answers how long a pull-through cache keeps what nobody pulls,
	// for a repository that is one, and zero otherwise. A cache's manifests
	// go by that rather than by Untagged, tagged or not.
	Cache func(repo string) time.Duration

	// Now is the clock; nil is time.Now.
	Now func() time.Time

	// Meter is what the collection's metrics are made with; nil measures
	// nothing.
	Meter metric.Meter
}

// Report is what one run did.
type Report struct {
	Stages    int
	Tags      int
	Manifests int
}

type Collector struct {
	c Config

	mu   sync.Mutex
	full *Run

	// Every run, by kind, trigger and state; how long it took; what it
	// removed; what a full run found missing; and how much the index holds.
	runs           metric.Int64Counter
	runDuration    metric.Float64Histogram
	reclaimed      metric.Int64Counter
	reclaimedBytes metric.Int64Counter
	missing        metric.Int64Gauge
	repoGauge      metric.Int64Gauge
	manifestGauge  metric.Int64Gauge
	tagGauge       metric.Int64Gauge
}

func New(c Config) *Collector {
	if c.Now == nil {
		c.Now = time.Now
	}
	m := c.Meter
	return &Collector{
		c:              c,
		runs:           telemetry.Counter(m, "cr.gc.runs", "{run}", "Collections, by kind, trigger and how they ended."),
		runDuration:    telemetry.Long(m, "cr.gc.run.duration", "Duration of a collection."),
		reclaimed:      telemetry.Counter(m, "cr.gc.reclaimed", "{item}", "What collections removed: expired uploads, tags, manifests, blobs."),
		reclaimedBytes: telemetry.Counter(m, "cr.gc.reclaimed.bytes", "By", "Bytes of the blobs collections erased."),
		missing:        telemetry.Gauge(m, "cr.gc.missing", "{manifest}", "Manifests the index has and the store does not, as of the last successful full collection."),
		repoGauge:      telemetry.Gauge(m, "cr.repositories", "{repository}", "Repositories in the index, as of the last collection."),
		manifestGauge:  telemetry.Gauge(m, "cr.manifests", "{manifest}", "Manifests in the index, as of the last collection."),
		tagGauge:       telemetry.Gauge(m, "cr.tags", "{tag}", "Tags in the index, as of the last collection."),
	}
}

// measure records what a run was and did, and asks the index how much it
// holds now.
func (c *Collector) measure(ctx context.Context, run Run) {
	kind := attribute.String("cr.gc.kind", run.Kind)
	c.runs.Add(ctx, 1, metric.WithAttributes(kind,
		attribute.String("cr.gc.trigger", run.Trigger),
		attribute.String("cr.gc.state", run.State),
	))
	if run.Finished != nil {
		c.runDuration.Record(ctx, run.Finished.Sub(run.Started).Seconds(), metric.WithAttributes(kind))
	}
	for what, n := range map[string]int{"uploads": run.Stages, "tags": run.Tags, "manifests": run.Manifests, "blobs": run.Blobs} {
		if n > 0 {
			c.reclaimed.Add(ctx, int64(n), metric.WithAttributes(kind, attribute.String("cr.gc.what", what)))
		}
	}
	if run.Bytes > 0 {
		c.reclaimedBytes.Add(ctx, run.Bytes, metric.WithAttributes(kind))
	}
	if run.Kind == KindFull && run.State == StateDone {
		c.missing.Record(ctx, int64(len(run.Missing)))
	}
	if counter, ok := c.c.Index.(index.Counter); ok {
		if n, err := counter.Counts(ctx); err == nil {
			c.repoGauge.Record(ctx, n.Repositories)
			c.manifestGauge.Record(ctx, n.Manifests)
			c.tagGauge.Record(ctx, n.Tags)
		}
	}
}

// Runs is where this collector records its runs, or nil.
func (c *Collector) Runs() Runs { return c.c.Runs }

func (c *Collector) Spin(ctx context.Context) error {
	var online, full <-chan time.Time
	if c.c.Every >= 0 {
		every := c.c.Every
		if every == 0 {
			every = time.Hour
		}
		t := time.NewTicker(every)
		defer t.Stop()
		online = t.C
	}
	if c.c.FullEvery > 0 {
		t := time.NewTicker(c.c.FullEvery)
		defer t.Stop()
		full = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-online:
			if _, err := c.Collect(ctx, KindOnline, TriggerSchedule); err != nil && ctx.Err() == nil {
				log.From(ctx).WarnContext(ctx, "gc", slog.String("err", err.Error()))
			}
		case <-full:
			if _, err := c.Trigger(ctx, TriggerSchedule); err != nil && !errors.Is(err, ErrRunning) {
				log.From(ctx).WarnContext(ctx, "gc: full", slog.String("err", err.Error()))
			}
		}
	}
}

// Collect runs a collection of kind now, on the replica that wins the right
// to, recording it when there is somewhere to.
func (c *Collector) Collect(ctx context.Context, kind, trigger string) (Run, error) {
	run := Run{Kind: kind, Trigger: trigger, State: StateRunning, Missing: []string{}, Started: c.c.Now().UTC()}
	if c.c.Runs != nil {
		r, err := c.c.Runs.Start(ctx, kind, trigger)
		if err != nil {
			return run, err
		}
		run = r
	}
	return c.collect(ctx, run)
}

func (c *Collector) collect(ctx context.Context, run Run) (Run, error) {
	var (
		rep FullReport
		err error
	)
	work := func(ctx context.Context) error {
		if run.Kind == KindFull {
			rep, err = c.Full(ctx)
		} else {
			rep.Report, err = c.Run(ctx)
		}
		return nil
	}
	if c.c.Leader == nil {
		work(ctx)
	} else if won, lerr := c.c.Leader.Lead(ctx, "gc/"+run.Kind, work); lerr != nil {
		err = lerr
	} else if !won {
		err = errors.New("another replica is collecting")
	}

	run.finish(rep, err, c.c.Now().UTC())
	c.measure(ctx, run)
	if c.c.Runs != nil {
		if ferr := c.c.Runs.Finish(context.WithoutCancel(ctx), run); ferr != nil && err == nil {
			err = ferr
		}
	}
	attrs := []any{
		slog.String("kind", run.Kind), slog.String("trigger", run.Trigger),
		slog.Int("stages", run.Stages), slog.Int("tags", run.Tags), slog.Int("manifests", run.Manifests),
		slog.Int("repositories", run.Repositories), slog.Int("blobs", run.Blobs), slog.Int64("bytes", run.Bytes),
		slog.Int("missing", len(run.Missing)),
	}
	if err != nil {
		log.From(ctx).WarnContext(ctx, "gc", append(attrs, slog.String("err", err.Error()))...)
	} else {
		log.From(ctx).InfoContext(ctx, "gc", attrs...)
	}
	return run, err
}

// Trigger starts a full collection in the background and answers its run. One
// already running in this process is [ErrRunning], with that run.
func (c *Collector) Trigger(ctx context.Context, trigger string) (Run, error) {
	c.mu.Lock()
	if c.full != nil {
		r := *c.full
		c.mu.Unlock()
		return r, ErrRunning
	}
	run := Run{Kind: KindFull, Trigger: trigger, State: StateRunning, Missing: []string{}, Started: c.c.Now().UTC()}
	if c.c.Runs != nil {
		r, err := c.c.Runs.Start(ctx, KindFull, trigger)
		if err != nil {
			c.mu.Unlock()
			return run, err
		}
		run = r
	}
	c.full = &run
	c.mu.Unlock()

	go func() {
		c.collect(context.WithoutCancel(ctx), run)
		c.mu.Lock()
		c.full = nil
		c.mu.Unlock()
	}()
	return run, nil
}

// Run collects once, every repository in turn. A failure in one repository
// is reported and the next is collected anyway.
func (c *Collector) Run(ctx context.Context) (Report, error) {
	ctx = index.Waiting(ctx, "collection")
	var (
		r    Report
		errs []error
	)
	if sc, ok := flob.AsStageCleaner(c.c.Stores); ok {
		n, err := sc.PruneStages(ctx)
		r.Stages = n
		if err != nil {
			errs = append(errs, err)
		}
	}

	var p *auth.Policy
	if c.c.Policy != nil {
		p = c.c.Policy()
	}

	last := ""
	for {
		names, err := c.c.Index.Repo().List(ctx, index.Page{Last: last, N: 100})
		if err != nil {
			return r, errors.Join(append(errs, err)...)
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return r, errors.Join(append(errs, err)...)
			}
			n, err := c.retention(ctx, name, p)
			r.Tags += n
			if err != nil {
				errs = append(errs, err)
			}
			if keep := c.cache(name); keep > 0 {
				t, m, err := c.evict(ctx, name, keep)
				r.Tags += t
				r.Manifests += m
				if err != nil {
					errs = append(errs, err)
				}
				continue
			}
			if c.c.Orphaned > 0 {
				n, err := c.orphaned(ctx, name)
				r.Manifests += n
				if err != nil {
					errs = append(errs, err)
				}
			}
			if c.c.Untagged > 0 {
				n, err := c.untagged(ctx, name)
				r.Manifests += n
				if err != nil {
					errs = append(errs, err)
				}
			}
		}
		if len(names) < 100 {
			break
		}
		last = names[len(names)-1]
	}
	return r, errors.Join(errs...)
}

// retention deletes the tags that every retention rule matching them puts
// past its count. A tag a rule keeps is kept, and so is one another rule
// makes immutable.
func (c *Collector) retention(ctx context.Context, repo string, p *auth.Policy) (int, error) {
	rules := p.Retention(repo)
	if len(rules) == 0 {
		return 0, nil
	}
	tags, err := c.c.Index.Tag().All(ctx, repo)
	if err != nil {
		return 0, err
	}

	matched := map[string]bool{}
	kept := map[string]bool{}
	for _, rule := range rules {
		var ts []index.Tag
		for _, t := range tags {
			if rule.MatchesTag(t.Name) {
				ts = append(ts, t)
			}
		}
		slices.SortFunc(ts, func(a, b index.Tag) int {
			if n := b.MovedAt.Compare(a.MovedAt); n != 0 {
				return n
			}
			return strings.Compare(a.Name, b.Name)
		})
		for i, t := range ts {
			matched[t.Name] = true
			if i < rule.Keep {
				kept[t.Name] = true
			}
		}
	}

	n := 0
	var errs []error
	for _, t := range tags {
		if !matched[t.Name] || kept[t.Name] {
			continue
		}
		if err := p.CheckTag([]auth.Action{auth.ActionAdmin}, repo, t.Name, auth.TagDelete); err != nil {
			continue
		}
		erased := false
		err := c.c.Index.Tx(ctx, repo, func(ix index.Index) error {
			cur, err := ix.Tag().Get(ctx, repo, t.Name)
			if errors.Is(err, index.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			// Moved since it was counted: counted again next time.
			if cur.Digest != t.Digest || !cur.MovedAt.Equal(t.MovedAt) {
				return nil
			}
			if err := ix.Tag().Erase(ctx, repo, t.Name); err != nil {
				return err
			}
			erased = true
			return nil
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if erased {
			n++
		}
	}
	return n, errors.Join(errs...)
}

func (c *Collector) cache(repo string) time.Duration {
	if c.c.Cache == nil {
		return 0
	}
	return c.c.Cache(repo)
}

func latest(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return out
}

// evict empties a pull-through cache of what nobody used within keep, by two
// rules that do not look at each other: a tag goes when nobody pulled it by
// name within keep and it did not move, and then a manifest goes when nothing
// needs it and nobody pulled it, by name or by digest, within keep. A manifest
// still pulled by digest outlives its tag, and a tag a client pulls again is
// fetched again.
func (c *Collector) evict(ctx context.Context, repo string, keep time.Duration) (int, int, error) {
	cutoff := c.c.Now().Add(-keep)
	tags, err := c.c.Index.Tag().All(ctx, repo)
	if err != nil {
		return 0, 0, err
	}

	used := func(t index.Tag) bool { return latest(t.PulledAt, t.MovedAt).After(cutoff) }
	n := 0
	var errs []error
	for _, t := range tags {
		if used(t) {
			continue
		}
		erased := false
		err := c.c.Index.Tx(ctx, repo, func(ix index.Index) error {
			cur, err := ix.Tag().Get(ctx, repo, t.Name)
			if errors.Is(err, index.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			if cur.Digest != t.Digest || !cur.MovedAt.Equal(t.MovedAt) || used(cur) {
				return nil
			}
			if err := ix.Tag().Erase(ctx, repo, t.Name); err != nil {
				return err
			}
			erased = true
			return nil
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if erased {
			n++
		}
	}

	m, err := c.untaggedBefore(ctx, repo, cutoff)
	if err != nil {
		errs = append(errs, err)
	}
	u, err := c.unlisted(ctx, repo, cutoff)
	if err != nil {
		errs = append(errs, err)
	}
	return n, m + u, errors.Join(errs...)
}

// untagged deletes the manifests past the grace period that nothing needs.
func (c *Collector) untagged(ctx context.Context, repo string) (int, error) {
	cutoff := c.c.Now().Add(-c.c.Untagged)
	n, err := c.untaggedBefore(ctx, repo, cutoff)
	u, uerr := c.unlisted(ctx, repo, cutoff)
	return n + u, errors.Join(err, uerr)
}

// unlisted deletes the referrers a pull-through cache holds that its upstream
// no longer lists, and forgets the snapshots nothing is left to be listed by.
//
// In a proxied repository the upstream owns the referrers list, so a referrer
// is not kept merely because its subject is: a signature the upstream removed
// would otherwise stay for as long as the image does. It goes only on the
// evidence of a snapshot that is a list, that is newer than the referrer, and
// that omits it. A repository with no snapshot for the subject -- expired, or
// never asked about -- or one whose upstream has no referrers API, keeps the
// referrer by the subject rule, since not knowing is not "none".
//
// Only a proxied repository has snapshots, so any other costs one query.
func (c *Collector) unlisted(ctx context.Context, repo string, cutoff time.Time) (int, error) {
	var snaps []index.Snapshot
	last := ""
	for {
		ss, err := c.c.Index.Snapshot().List(ctx, repo, index.Page{Last: last, N: 500})
		if err != nil {
			return 0, err
		}
		snaps = append(snaps, ss...)
		if len(ss) < 500 {
			break
		}
		last = ss[len(ss)-1].Subject.String()
	}

	n := 0
	var errs []error
	for _, s := range snaps {
		if _, err := c.c.Index.Manifest().Get(ctx, repo, s.Subject); errors.Is(err, index.ErrNotFound) {
			// The subject is gone, and the referrers with it by the subject
			// rule; what is left is a snapshot of nothing. It goes once it
			// is past the cutoff, which a subject fetched again outlives.
			if s.CheckedAt.Before(cutoff) {
				err := c.c.Index.Tx(ctx, repo, func(ix index.Index) error {
					err := ix.Snapshot().Erase(ctx, repo, s.Subject)
					if errors.Is(err, index.ErrNotFound) {
						return nil
					}
					return err
				})
				if err != nil {
					errs = append(errs, err)
				}
			}
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if !s.Supported {
			continue
		}
		ms, err := c.c.Index.Manifest().Referrers(ctx, repo, s.Subject, "")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, m := range ms {
			if s.Lists(m.Digest) || !m.CreatedAt.Before(s.CheckedAt) || !old(m, cutoff) {
				continue
			}
			ok, err := c.deleteManifest(ctx, repo, m.Digest, cutoff)
			if err != nil {
				errs = append(errs, err)
			}
			if ok {
				n++
			}
		}
	}
	return n, errors.Join(errs...)
}

func (c *Collector) untaggedBefore(ctx context.Context, repo string, cutoff time.Time) (int, error) {
	// What the index says nothing needs, read without the lock; each is
	// looked at again under it before it goes.
	var candidates []index.Manifest
	last := ""
	for {
		ms, err := c.c.Index.Manifest().Unneeded(ctx, repo, cutoff, index.Page{Last: last, N: 500})
		if err != nil {
			return 0, err
		}
		candidates = append(candidates, ms...)
		if len(ms) < 500 {
			break
		}
		last = ms[len(ms)-1].Digest.String()
	}

	n := 0
	var errs []error
	for _, m := range candidates {
		ok, err := c.deleteManifest(ctx, repo, m.Digest, cutoff)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			n++
		}
	}
	return n, errors.Join(errs...)
}

func old(m index.Manifest, cutoff time.Time) bool {
	return m.CreatedAt.Before(cutoff) && (m.PulledAt.IsZero() || m.PulledAt.Before(cutoff))
}

// deleteManifest deletes d if, looked at again under the repository's lock,
// it is still old and still needed by nothing: no tag points at it, no
// manifest holds it, and it is not a referrer of a manifest that is here --
// unless a snapshot of that manifest's referrers, newer than d, omits it.
func (c *Collector) deleteManifest(ctx context.Context, repo string, d digest.Digest, cutoff time.Time) (bool, error) {
	return c.removeManifest(ctx, repo, d, func(ix index.Index, m index.Manifest) (bool, error) {
		if !old(m, cutoff) {
			return false, nil
		}
		if m.Subject != "" {
			if _, err := ix.Manifest().Get(ctx, repo, m.Subject); err == nil {
				listed, err := stillListed(ctx, ix, repo, m)
				return !listed, err
			} else if !errors.Is(err, index.ErrNotFound) {
				return false, err
			}
		}
		return true, nil
	})
}

// removeManifest applies a collection's eligibility rule and the shared tag
// and holder protection in the same repository transaction as the deletion.
func (c *Collector) removeManifest(ctx context.Context, repo string, d digest.Digest, eligible func(index.Index, index.Manifest) (bool, error)) (bool, error) {
	var released []digest.Digest
	deleted := false
	err := c.c.Index.Tx(ctx, repo, func(ix index.Index) error {
		m, err := ix.Manifest().Get(ctx, repo, d)
		if errors.Is(err, index.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if ok, err := eligible(ix, m); err != nil || !ok {
			return err
		}
		if ts, err := ix.Tag().Of(ctx, repo, d); err != nil || len(ts) > 0 {
			return err
		}
		if held, err := ix.Manifest().Holds(ctx, repo, d); err != nil || held {
			return err
		}
		released, err = ix.Manifest().Erase(ctx, repo, d)
		if err != nil {
			return err
		}
		deleted = true
		return nil
	})
	if err != nil || !deleted {
		return false, err
	}
	return true, Release(ctx, c.c.Index, c.c.Stores.Use(repo), repo, append(released, d))
}

// stillListed reports whether m, a referrer whose subject is here, is to be
// kept for it: true unless a snapshot of the subject's referrers is a list,
// was observed after m arrived, and does not name m. See [Collector.unlisted].
func stillListed(ctx context.Context, ix index.Index, repo string, m index.Manifest) (bool, error) {
	s, err := ix.Snapshot().Get(ctx, repo, m.Subject)
	if errors.Is(err, index.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return !s.Supported || s.Lists(m.Digest) || !m.CreatedAt.Before(s.CheckedAt), nil
}

// Release erases from s what repo's index no longer refers to among ds. It
// holds the repository's lock -- the lock alone, not a transaction, so that
// on SQLite the store's erases hold up no other repository's writes -- and
// looks at each again under it, so a digest a manifest pushed since holds,
// or that is itself a manifest again, is kept. A failure part way is a leak
// for the sweep.
func Release(ctx context.Context, ix index.Index, s flob.Store, repo string, ds []digest.Digest) error {
	unlock, err := ix.Lock(ctx, repo)
	if err != nil {
		return err
	}
	defer unlock()

	ms := ix.Manifest()
	for _, d := range ds {
		held, err := ms.Holds(ctx, repo, d)
		if err != nil {
			return err
		}
		if held {
			continue
		}
		if _, err := ms.Get(ctx, repo, d); err == nil {
			continue
		} else if !errors.Is(err, index.ErrNotFound) {
			return err
		}
		if err := s.Erase(ctx, flob.Digest(d)); err != nil {
			return err
		}
	}
	return nil
}
