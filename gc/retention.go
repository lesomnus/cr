package gc

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/lesomnus/cr/auth"
	"github.com/lesomnus/cr/index"
)

// RetentionPreview describes only the tag retention pass at ObservedAt.
// An actual collection reads the tags and checks them again before deletion.
type RetentionPreview struct {
	Repo       string        `json:"repo"`
	ObservedAt time.Time     `json:"observed_at"`
	Scope      string        `json:"scope"`
	Keep       int           `json:"keep"`
	Remove     int           `json:"remove"`
	Tags       []TagDecision `json:"tags"`
}

type TagDecision struct {
	Tag     string           `json:"tag"`
	Digest  string           `json:"digest"`
	Remove  bool             `json:"remove"`
	Reason  string           `json:"reason"`
	Matches []RetentionMatch `json:"matches"`
}

// Rank starts at one in the matching rule's own ordering.
type RetentionMatch struct {
	Name string `json:"name,omitempty"`
	Repo string `json:"repo"`
	Tag  string `json:"tag"`
	Rank int    `json:"rank"`
	Keep int    `json:"keep"`
}

// PreviewRetention reads a single repository. It never acquires a collection
// lease, creates an index entry, opens a blob store or records a run.
func PreviewRetention(ctx context.Context, ix index.Index, repo string, p *auth.Policy) (RetentionPreview, error) {
	if _, err := ix.Repo().Get(ctx, repo); err != nil {
		return RetentionPreview{}, err
	}
	result := RetentionPreview{Repo: repo, ObservedAt: time.Now().UTC(), Scope: "tag retention only", Tags: []TagDecision{}}
	tags, err := ix.Tag().All(ctx, repo)
	if err != nil {
		return RetentionPreview{}, err
	}
	result.Remove = len(retentionCandidates(repo, p, p.Retention(repo), tags, &result))
	result.Keep = len(tags) - result.Remove
	return result, nil
}

// All rules order their matches the same way. Walk that order once and
// advance each rule's rank only on a match. Only a preview needs the details.
func retentionCandidates(repo string, p *auth.Policy, rules []auth.TagRule, tags []index.Tag, report *RetentionPreview) []index.Tag {
	slices.SortFunc(tags, func(a, b index.Tag) int {
		if n := b.MovedAt.Compare(a.MovedAt); n != 0 {
			return n
		}
		return strings.Compare(a.Name, b.Name)
	})
	ranks := make([]int, len(rules))
	var remove []index.Tag
	for _, t := range tags {
		matched, kept := false, false
		var matches []RetentionMatch
		for i, r := range rules {
			if !r.MatchesTag(t.Name) {
				continue
			}
			matched = true
			ranks[i]++
			if ranks[i] <= r.Keep {
				kept = true
			}
			if report != nil {
				matches = append(matches, RetentionMatch{Name: r.Name, Repo: r.Repo, Tag: r.Tag, Rank: ranks[i], Keep: r.Keep})
			}
		}
		reason := "outside every matching rule's keep count"
		switch {
		case !matched:
			reason = "no matching retention rule"
		case kept:
			reason = "within a matching rule's keep count"
		default:
			if err := p.CheckTag([]auth.Action{auth.ActionAdmin}, repo, t.Name, auth.TagDelete); err != nil {
				reason = err.Error()
				kept = true
			} else {
				remove = append(remove, t)
			}
		}
		if report != nil {
			report.Tags = append(report.Tags, TagDecision{Tag: t.Name, Digest: t.Digest.String(), Remove: matched && !kept, Reason: reason, Matches: matches})
		}
	}
	return remove
}
