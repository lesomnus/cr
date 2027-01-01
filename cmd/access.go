package cmd

import (
	"time"

	"github.com/goccy/go-yaml"
	"github.com/lesomnus/payday/rbac"
)

// AuthConfig is how the registry is guarded. What it grants, and to whom, is
// the policy file's: see [PolicyFile].
type AuthConfig struct {
	// Policy is the policy file. Empty is `cr.auth.yaml` beside the file this
	// configuration was read from, and a relative path is beside that file
	// too. A file named here must be there; the one by default may not be,
	// and then the registry is open, unless Enabled says it may not be.
	Policy string `yaml:"policy"`

	// Enabled refuses to start without a policy file, so that a deployment
	// whose file did not arrive does not come up open.
	Enabled bool `yaml:"enabled"`

	Token TokenConfig `yaml:"token"`

	// Refresh is how often the policy file and the tag rules in the database
	// are read again; zero is five seconds. The file is read whole and used
	// only when its content changed, and a read that fails keeps the policy
	// in force.
	Refresh time.Duration `yaml:"refresh"`
}

// PolicyFile is who may use the registry and what they may do there: the
// policy file `auth.policy` names.
//
// Providers vouch for callers, permissions say what may be done where, and
// matches grant permissions to the callers a provider vouches for. Tag rules
// come from here and from the management plane's rows together.
type PolicyFile struct {
	// Providers are who vouches for a caller, by the name a match's `for`
	// gives them. `anyone` is not one: it is every caller.
	Providers map[string]ProviderConfig `yaml:"providers"`

	// Permissions are actions on repositories, by the name a match's `grant`
	// gives them.
	Permissions map[string]PermissionConfig `yaml:"permissions"`

	// Matches grant permissions to callers. They only add: a caller may do
	// what any match it is under grants, and nothing else.
	Matches map[string]MatchConfig `yaml:"matches"`

	TagRules []TagRuleConfig `yaml:"tag_rules"`
}

// ProviderConfig is one provider of credentials.
type ProviderConfig struct {
	// Kind is what the provider is: `oidc`, `jwt` with local public keys,
	// `mtls` for a client certificate a listener verified, or `secret` for
	// one caller by a username and a password.
	Kind string `yaml:"kind"`

	// Issuer is an `oidc` or `jwt` provider as its tokens name it:
	// `https://token.actions.githubusercontent.com`.
	Issuer string `yaml:"issuer"`

	// Audience is what a token must be issued for: a GitHub job asks
	// for it with `audience=`. It keeps a token the provider issued for
	// another service from being given here.
	Audience string `yaml:"audience"`

	// Audiences is a jwt provider's alternative to audience: any listed
	// value may be present in the credential. It does not grant permissions.
	Audiences []string `yaml:"audiences"`

	// SubjectClaim is the claim a token's subject is read from; empty is
	// `sub`.
	SubjectClaim string `yaml:"subject_claim"`

	// JWKS is a `jwt` provider's public key set, usually
	// `${file:/etc/cr/jwks.json}`. It uses the same file/env value reader as
	// credentials so that a replaced file is read again; the keys are public.
	JWKS Secret `yaml:"jwks"`

	// AudienceHost opts a `jwt` provider into comparing audience hosts and
	// ports, accepting host and URL forms. Otherwise the comparison is exact.
	AudienceHost bool `yaml:"audience_host"`

	// Exchange is how long a token `POST /token/exchange` trades one of the
	// provider's credentials for lasts, to be given as a password where the
	// credential lives shorter than the job using it. Zero trades none.
	Exchange time.Duration `yaml:"exchange"`

	// When is claims every match for this provider requires, beside its
	// own, each value a glob: what is true of every caller to be let in by
	// this provider, such as the organization a repository is in, written
	// once and not left out of the next match. A match for a provider with a
	// When needs none of its own.
	When map[string]string `yaml:"when"`

	// Username is a `secret` provider's caller, as `docker login -u` gives it.
	Username string `yaml:"username"`

	// Password is a `secret` provider's password: `${file:/path}`, which
	// keeps it out of the policy and is read again when the file is
	// replaced, or `${env:NAME}`. A file not there yet lets nobody in by
	// this provider, and the policy stands.
	Password Secret `yaml:"password"`
}

// PermissionConfig is actions on repositories.
type PermissionConfig struct {
	// Publish is shorthand for these repos with pull, push and tag.
	// It is used in place of both Repos and Actions.
	Publish []string `yaml:"publish"`

	// Repos are globs, read in order: the last that matches a repository
	// decides, and one with `!` in front takes back what it matches.
	Repos []string `yaml:"repos"`

	// Actions are pull, push, delete, tag, catalog, search, admin, or `*`
	// for all of them.
	Actions []string `yaml:"actions"`
}

// MatchConfig grants permissions to the callers a provider vouches for.
type MatchConfig struct {
	// For is a provider's name, or `anyone` for every caller.
	For string `yaml:"for"`

	// Grant lists named and inline permissions. An inline permission
	// specifies either `publish` or both `repos` and `actions`.
	Grant []GrantConfig `yaml:"grant"`

	// When is claims of the caller's credential that must all hold, each
	// value a glob. Required for a provider, and not allowed for anyone.
	When map[string]string `yaml:"when"`
}

// GrantConfig is one of a match's grants: a permission's name, or a
// permission written out in place.
//
//	grant:
//	  - library-read             # by name
//	  - publish: [acme/app]      # pull, push and tag
//	  - repos: [acme/archive]    # explicit actions
//	    actions: [pull, delete]
type GrantConfig struct {
	Name   string
	Inline *PermissionConfig
}

// UnmarshalYAML reads a name or a permission. A permission written in place is
// read as strictly as the file: a field nothing reads is refused.
func (g *GrantConfig) UnmarshalYAML(b []byte) error {
	var name string
	if err := yaml.Unmarshal(b, &name); err == nil {
		*g = GrantConfig{Name: name}
		return nil
	}
	var p PermissionConfig
	if err := yaml.UnmarshalWithOptions(b, &p, yaml.Strict()); err != nil {
		return err
	}
	*g = GrantConfig{Inline: &p}
	return nil
}

type TokenConfig struct {
	// Issuer is the tokens' `iss`; empty is `cr`.
	Issuer string `yaml:"issuer"`

	// Service is their `aud`, and the `service` of a challenge; empty is `cr`.
	Service string `yaml:"service"`

	// Realm is the token endpoint's URL as a client reaches it; empty is
	// `/token` on the host and scheme a request came in on.
	Realm string `yaml:"realm"`

	// Keys are PEM files of P-256 private keys. The first signs and every one
	// verifies. None is a key made at startup, which is right for one process
	// and wrong for two: a token one issued the other cannot check.
	Keys []string `yaml:"keys"`

	// Ttl is how long a token lasts; zero is five minutes.
	Ttl time.Duration `yaml:"ttl"`
}

type TagRuleConfig struct {
	Name    string `yaml:"name"`
	Repo    string `yaml:"repo"`
	Tag     string `yaml:"tag"`
	Kind    string `yaml:"kind"`
	Pattern string `yaml:"pattern"`
	Keep    int    `yaml:"keep"`
}

// ManagementConfig is who may use the management API, which is payday's:
// every entity service, over gRPC and over HTTP beside the registry.
type ManagementConfig struct {
	// File holds tokens and policy, reloaded together without writing rows.
	// Inline Tokens and Policy are startup configuration and cannot accompany
	// File. Relative paths are beside cr's configuration file.
	File    string        `yaml:"file"`
	Refresh time.Duration `yaml:"refresh"`
	Policy  *rbac.Rules   `yaml:"policy"`
	// Roster is roster answering for the management API's callers: a
	// bearer token is introspected there, and the holder and tenant it names
	// are mirrored into this deployment's rows on first sight.
	Roster RosterConfig `yaml:"roster"`

	// Tokens are bearer tokens, each acting as a holder. None closes the API
	// to every caller over the network; `cr <entity> ...` on the host still
	// reaches it, in-process.
	Tokens []ManagementTokenConfig `yaml:"tokens"`

	// As is the holder `cr <entity> ...` acts as, `@tenant/alias`; empty is
	// `@operator/admin`, which `cr init` puts up.
	As string `yaml:"as"`
}

// RosterConfig is roster answering for the management API's callers.
type RosterConfig struct {
	// Url is roster's data plane over HTTP, `server.http` in roster's
	// configuration: the listener its people and apps call.
	Url string `yaml:"url"`

	// Key is cr's own: a key of the deployment's (`rk_`), or one of a tenant's
	// for cr's holder there (`rt_`). That holder must be allowed
	// `/payday.TokenService/Introspect`, `/roster.HolderService/Get` and
	// `/roster.TenantService/Get`.
	Key string `yaml:"key"`

	// Tenant is whose keys are accepted, by alias or identifier: the tenant an
	// `rk_` key is answered in, and required with one. An `rt_` key says its
	// own, and is refused beside one.
	Tenant string `yaml:"tenant"`
}

type ManagementTokenConfig struct {
	Holder      string `yaml:"holder"`
	Token       string `yaml:"token"`
	TokenSha256 string `yaml:"token_sha256"`
	// Allow further narrows the holder's policy. Nil keeps the policy's full
	// methods (or the legacy whole grant with no policy); [] grants nothing.
	Allow []string `yaml:"allow"`
}
