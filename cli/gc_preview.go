package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lesomnus/payday/config"
	"github.com/lesomnus/xli"
	"github.com/lesomnus/xli/flg"

	"github.com/lesomnus/cr/cmd"
	"github.com/lesomnus/cr/gc"
	"github.com/lesomnus/cr/oci"
)

func newCmdGcPreview(c *cmd.Config) *xli.Command {
	return &xli.Command{
		Name:  "preview",
		Brief: "show which tags retention would remove, without running GC",
		Flags: flg.Flags{
			&flg.String{Name: "repo", Brief: "one repository, such as acme/app"},
			&flg.Switch{Name: "json", Brief: "print the decisions as JSON"},
		},
		Handler: xli.OnRun(func(ctx context.Context, self *xli.Command, next xli.Next) error {
			repo, _ := flg.Find[string](self, "repo")
			if !oci.ValidName(repo) {
				return fmt.Errorf("--repo must name one repository, got %q", repo)
			}

			// Use the same schema check and policy sources as gc, but never
			// migrate or connect to an external watch broker for a preview.
			cfg := *c
			cfg.Db.Migrate = false
			cfg.Watch = config.WatchConfig{Broker: config.BrokerMemory}
			s, ix, closeAll, err := open(ctx, &cfg)
			if err != nil {
				return err
			}
			defer closeAll()
			policy, err := gcPolicy(ctx, &cfg, s)
			if err != nil {
				return err
			}
			report, err := gc.PreviewRetention(ctx, ix, repo, policy.Current())
			if err != nil {
				return fmt.Errorf("preview %s: %w", repo, err)
			}
			if asJSON, _ := flg.Find[bool](self, "json"); asJSON {
				return json.NewEncoder(self.Writer).Encode(report)
			}
			self.Printf("%s at %s (%s)\n", repo, report.ObservedAt.Format(time.RFC3339), report.Scope)
			for _, d := range report.Tags {
				action := "KEEP"
				if d.Remove {
					action = "REMOVE"
				}
				self.Printf("%s  %s  %s  %s\n", action, d.Tag, d.Digest, d.Reason)
				for _, m := range d.Matches {
					self.Printf("  rule %q (repo %q, tag %q): rank %d, keep %d\n", m.Name, m.Repo, m.Tag, m.Rank, m.Keep)
				}
			}
			_, err = self.Printf("Total: %d  Keep: %d  Remove: %d\n", len(report.Tags), report.Keep, report.Remove)
			return err
		}),
	}
}
