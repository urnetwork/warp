package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/warp/services"
)

// warpctl dns plan <env> [--envalias=<envalias>] [--domain=<domain>] [--host=<host>] [--skip-host=<host>] [--country=<country>] [--undo-out=<path>] [--names=<names>] [--cloudflare-token-file=<path>]
// warpctl dns sync <env> [--envalias=<envalias>] [--domain=<domain>] [--host=<host>] [--skip-host=<host>] [--country=<country>] [--undo-out=<path>] [--names=<names>] [--cloudflare-token-file=<path>]
//
// plan prints the records each registrar would change; sync applies them.
// Both read the vault's ech/ech.yml for the HTTPS records of the dns
// ech_names (dns_ech.go), so run them after each ECH publish has reached
// every connect block (server connect/ECH.md §8).
// Before a sync changes anything it plans every domain, and when the plan
// publishes an lb address no zone holds yet, its preflight (dns_preflight.go)
// refuses the sync until every lb host holds a services.yml that lists the
// address; a plan prints the same verdict.
// --host limits both to one host's records in the route53 zones (its
// interface records, its lb set members and their health checks), so a new
// edge can be published while other changes wait for review. It deletes
// nothing and skips the cloudflare zones, whose round robin sets carry no
// member names. A plan's note counts the changes it held back.
//
// --skip-host is the converse of --host: a full run that holds one host's
// records out (dnsPlanInput.SkipHost), for an edge already in services.yml
// whose front does not serve yet. It skips the cloudflare zones too.
//
// --country limits both to one multi-answer country's answer in the route53
// zones: the A sets of the names the multi answer splits, which replace the A
// sets each name holds, and the multi answer with its health checks. It
// splits only a name whose A answer today is the lb set's, so no other
// location's answer changes, deletes only the A sets it replaces, and skips
// the cloudflare zones. --undo-out writes the change batch that undoes it at
// those names, for `aws route53 change-resource-record-sets`.
//
// --names limits both to the records at the given derived names in the
// cloudflare zones (dnsPlanInput.OnlyNames), comma separated, so a name whose
// records were kept by hand (a dns lb_ipv4_names name such as whodis.ww.dev)
// or an ech name is taken over without the zone's other changes. It skips the
// route53 zones, and refuses a name no cloudflare zone derives. Its preflight
// covers the addresses it would add at those names, so a name that gains an
// lb address waits, like any sync, until every lb host's services.yml lists
// it.
func dnsPlan(opts docopt.Opts) {
	if err := dnsRun(opts, false); err != nil {
		panic(err)
	}
}

func dnsSync(opts docopt.Opts) {
	if err := dnsRun(opts, true); err != nil {
		panic(err)
	}
}

// defaultCloudflareTokenFile is where the controller keeps the token when
// no path is given: <WARP_HOME>/root/servers/cloudflare.
func defaultCloudflareTokenFile() string {
	warpHome := os.Getenv("WARP_HOME")
	if warpHome == "" {
		return ""
	}
	path := filepath.Join(warpHome, "root", "servers", "cloudflare")
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

func dnsRun(opts docopt.Opts, apply bool) error {
	env, _ := opts.String("<env>")
	envAliases := []string{}
	if envAlias, err := opts.String("--envalias"); err == nil && envAlias != "" {
		envAliases = append(envAliases, envAlias)
	}
	onlyDomain, _ := opts.String("--domain")
	onlyHost, _ := opts.String("--host")
	skipHost, _ := opts.String("--skip-host")
	onlyCountry, _ := opts.String("--country")
	undoOut, _ := opts.String("--undo-out")
	onlyNames, _ := opts.String("--names")
	tokenFile, _ := opts.String("--cloudflare-token-file")
	if tokenFile == "" {
		tokenFile = defaultCloudflareTokenFile()
	}

	servicesConfig := getServicesConfig(env)
	input, err := newDnsRunInput(env, envAliases, servicesConfig, onlyHost, onlyCountry, undoOut)
	if err != nil {
		return err
	}
	configHome := getWarpState().warpSettings.RequireConfigHome()
	if input.Drained, err = services.LoadSidecarDrainedFrom(configHome, env); err != nil {
		return err
	}
	if input.SmtpEdgeSending, err = services.LoadSmtpEdgeSendingFrom(configHome, env); err != nil {
		return err
	}
	if input, err = input.skippingHost(skipHost); err != nil {
		return err
	}
	if input, err = input.limitingNames(onlyNames); err != nil {
		return err
	}
	vaultHome := getWarpState().warpSettings.RequireVaultHome()
	input.EchConfigList, err = dnsEchConfigList(vaultHome, env)
	if err != nil {
		return err
	}

	ctx := context.Background()
	providers := map[string]dnsProvider{}
	provider := func(registrar string) (dnsProvider, error) {
		if existing, ok := providers[registrar]; ok {
			return existing, nil
		}
		var created dnsProvider
		switch registrar {
		case "route53":
			route53Provider, err := newRoute53Provider(ctx)
			if err != nil {
				return nil, err
			}
			created = route53Provider
		case "cloudflare":
			token, err := cloudflareToken(tokenFile)
			if err != nil {
				return nil, err
			}
			created = newCloudflareProvider(ctx, token)
		default:
			return nil, fmt.Errorf("unknown registrar %q", registrar)
		}
		providers[registrar] = created
		return created, nil
	}
	runner := &dnsRunner{
		input:      input,
		onlyDomain: onlyDomain,
		provider:   provider,
		edges: func() (dnsEdgeVaults, error) {
			return newDnsAnsibleEdgeVaults(env, servicesConfig.GetDomain(), getWarpState().warpSettings.RequireWarpHome(), vaultHome)
		},
	}
	return runner.run(apply)
}

// dnsRunner is one `dns plan` or `dns sync`: every domain's plan, the
// preflight of the lb addresses they publish for the first time
// (dns_preflight.go), then for a sync the changes.
type dnsRunner struct {
	input      dnsPlanInput
	onlyDomain string
	provider   func(registrar string) (dnsProvider, error)
	// how the preflight reads the lb hosts, made only when a run publishes
	// a new address
	edges func() (dnsEdgeVaults, error)
}

// The lb hosts of the run's services config: every host with an lb
// interface, where every service is placed (services.HostsForService), so
// every host whose services read services.yml.
func (self *dnsRunner) lbHosts() []string {
	hosts := []string{}
	if latest := self.input.ServicesConfig.Latest(); latest != nil && latest.Lb != nil {
		for host := range latest.Lb.Interfaces {
			hosts = append(hosts, host)
		}
	}
	sort.Strings(hosts)
	return hosts
}

func (self *dnsRunner) run(apply bool) error {
	domains, err := dnsDerive(self.input)
	if err != nil {
		return err
	}
	if self.onlyDomain != "" {
		selected := []*dnsDomain{}
		for _, domain := range domains {
			if domain.Domain == self.onlyDomain {
				selected = append(selected, domain)
			}
		}
		if len(selected) == 0 {
			return fmt.Errorf("%s is not a registrar domain of %s", self.onlyDomain, self.input.Env)
		}
		domains = selected
	}
	// with --names, the cloudflare domains that derive them
	if domains, err = dnsDomainsOfNames(domains, self.input.OnlyNames); err != nil {
		return err
	}

	verb := "plan"
	if apply {
		verb = "sync"
	}
	header := func(domain *dnsDomain) {
		role := "lb set and the other-domain service aliases"
		switch {
		case domain.SelfHosted:
			role = "served by the dns edges"
		case domain.Primary:
			role = "primary domain"
		}
		Out.Printf("== %s (%s, %s) %s\n", domain.Domain, domain.Registrar, role, verb)
	}
	report := func(domain *dnsDomain, changes []dnsChange) {
		for _, name := range domain.Names {
			if self.input.selectsName(name.Name) {
				Out.Printf("   %s\n", dnsNameSummary(name))
			}
		}
		if len(changes) == 0 {
			Out.Printf("   no changes\n")
		}
		for _, change := range changes {
			Out.Printf("%s\n", change)
		}
		notes := append([]string{}, domain.Notes...)
		sort.Strings(notes)
		for _, note := range notes {
			Out.Printf("   note: %s\n", note)
		}
		if apply {
			Out.Printf("   applied %d changes\n", len(changes))
		} else {
			Out.Printf("   %d changes\n", len(changes))
		}
	}

	// every domain's plan first: a sync changes nothing, not even a health
	// check, until the preflight has passed for all of them
	type domainPlan struct {
		skipped   bool
		err       error
		registrar dnsProvider
		changes   []dnsChange
		// the derivation's notes, which the plan's reconcile adds to
		notes []string
	}
	plans := make([]*domainPlan, len(domains))
	allChanges := []dnsChange{}
	for i, domain := range domains {
		plan := &domainPlan{notes: append([]string{}, domain.Notes...)}
		plans[i] = plan
		// no provider is made for a self-hosted domain, so no run reaches the
		// registrar that served it before the NS switch
		if domain.SelfHosted {
			continue
		}
		// a limited run changes the zones of one registrar
		if scopeRegistrar := self.input.scopeRegistrar(); scopeRegistrar != "" && domain.Registrar != scopeRegistrar {
			plan.skipped = true
			continue
		}
		plan.registrar, plan.err = self.provider(domain.Registrar)
		if plan.err != nil {
			continue
		}
		plan.changes, plan.err = plan.registrar.Plan(domain, self.input)
		allChanges = append(allChanges, plan.changes...)
	}
	failures := []string{}
	// what a domain's plan or sync shows when it does not reconcile
	unreconciled := func(domain *dnsDomain, plan *domainPlan) bool {
		switch {
		case domain.SelfHosted:
			for _, note := range domain.Notes {
				Out.Printf("   note: %s\n", note)
			}
			Out.Printf("   left alone\n")
		case plan.skipped:
			Out.Printf("   skipped: %s changes %s zones only\n", self.input.scope(), self.input.scopeRegistrar())
		case plan.err != nil:
			Out.Printf("!! %s\n", plan.err)
			failures = append(failures, domain.Domain)
		default:
			return false
		}
		return true
	}
	if !apply {
		for i, domain := range domains {
			header(domain)
			if !unreconciled(domain, plans[i]) {
				report(domain, plans[i].changes)
			}
		}
	}

	if addresses := dnsPublishedAddresses(allChanges); 0 < len(addresses) {
		Out.Printf("== preflight: %d lb address(es) no zone holds yet: %s\n", len(addresses), strings.Join(addresses, " "))
		result, err := self.preflight(addresses)
		if err != nil {
			Out.Printf("!! the lb hosts' services.yml could not be read: %s\n", err)
			if apply {
				return fmt.Errorf("dns sync refused: the preflight could not read the lb hosts' services.yml: %w", err)
			}
		} else {
			for _, line := range result.Lines {
				Out.Printf("   %s\n", line)
			}
			if result.Refused() {
				Out.Printf("!! %s\n", result.Error())
				if apply {
					return fmt.Errorf("dns sync refused: %d lb host(s) hold no services.yml that lists the lb addresses it would publish: %s", len(result.Stale), strings.Join(result.Stale, ", "))
				}
			} else {
				Out.Printf("   every lb host's services.yml lists them\n")
			}
		}
	}

	if apply {
		for i, domain := range domains {
			header(domain)
			plan := plans[i]
			if unreconciled(domain, plan) {
				continue
			}
			// the derivation's notes, so the plan's do not show twice
			domain.Notes = plan.notes
			changes, err := plan.registrar.Apply(domain, self.input)
			if err != nil {
				Out.Printf("!! %s\n", err)
				failures = append(failures, domain.Domain)
				continue
			}
			report(domain, changes)
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("dns %s failed for %s", verb, strings.Join(failures, ", "))
	}
	return nil
}

func (self *dnsRunner) preflight(addresses []string) (*dnsPreflightResult, error) {
	edges, err := self.edges()
	if err != nil {
		return nil, err
	}
	return dnsPreflight(edges, self.lbHosts(), addresses)
}

// The input of a dns run from its flags: the multi-answer countries every run
// derives (dnsDefaultMultiAnswerCountries), and --country, which names one of
// them, combines with no --host and is the one --undo-out needs.
func newDnsRunInput(env string, envAliases []string, servicesConfig *services.ServicesConfig, onlyHost string, onlyCountry string, undoOut string) (dnsPlanInput, error) {
	input := dnsPlanInput{
		Env:                  env,
		EnvAliases:           envAliases,
		ServicesConfig:       servicesConfig,
		OnlyHost:             onlyHost,
		MultiAnswerCountries: dnsDefaultMultiAnswerCountries(),
		UndoOut:              undoOut,
	}
	if onlyCountry != "" {
		countryCodes, err := dnsMultiAnswerCountryCodes([]string{onlyCountry})
		if err != nil {
			return dnsPlanInput{}, fmt.Errorf("--country: %w", err)
		}
		if !slices.Contains(input.MultiAnswerCountries, countryCodes[0]) {
			return dnsPlanInput{}, fmt.Errorf("--country=%s: not a multi-answer country (%s)", countryCodes[0], strings.Join(input.MultiAnswerCountries, ", "))
		}
		if onlyHost != "" {
			return dnsPlanInput{}, fmt.Errorf("--country and --host limit a run each their own way; give one")
		}
		input.OnlyCountry = countryCodes[0]
	}
	if undoOut != "" && input.OnlyCountry == "" {
		return dnsPlanInput{}, fmt.Errorf("--undo-out undoes a --country run; give --country")
	}
	return input, nil
}

// The domains a --names run reconciles: the cloudflare domains that derive
// one of the names, in order. Every name must be one a cloudflare domain
// derives, so a misspelled or unmanaged name is refused rather than left
// alone silently. Without names, every domain.
func dnsDomainsOfNames(domains []*dnsDomain, names []string) ([]*dnsDomain, error) {
	if len(names) == 0 {
		return domains, nil
	}
	registrars := map[string]string{}
	selected := []*dnsDomain{}
	for _, domain := range domains {
		derives := false
		for _, name := range domain.Names {
			if slices.Contains(names, name.Name) {
				registrars[name.Name] = domain.Registrar
				derives = true
			}
		}
		if derives && domain.Registrar == "cloudflare" {
			selected = append(selected, domain)
		}
	}
	for _, name := range names {
		switch registrars[name] {
		case "cloudflare":
		case "":
			return nil, fmt.Errorf("--names: %s is not a name the derivation produces (unmanaged, misspelled, no service's, or outside --domain)", name)
		default:
			return nil, fmt.Errorf("--names: %s is under a %s domain, and --names changes cloudflare zones only", name, registrars[name])
		}
	}
	return selected, nil
}

// dnsNameSummary is one line per derived name for the plan.
func dnsNameSummary(name *dnsName) string {
	summary := dnsAddressSummary(name)
	if name.Ech != "" {
		summary += ", HTTPS with the advertised ech configs"
	}
	return summary
}

// The address records of a derived name, for its plan line.
func dnsAddressSummary(name *dnsName) string {
	families := []string{}
	if name.HasIpv4 {
		families = append(families, "A")
	}
	if name.HasIpv6 {
		families = append(families, "AAAA")
	}
	switch name.Kind {
	case dnsLbSet:
		members := []string{}
		for _, member := range name.Members {
			members = append(members, fmt.Sprintf("%s=%d", member.Id, member.Weight))
		}
		return fmt.Sprintf("%s: lb set %s [%s]", name.Name, strings.Join(families, "+"), strings.Join(members, " "))
	case dnsMultiAnswer:
		members := []string{}
		for _, member := range name.Members {
			members = append(members, member.Id)
		}
		return fmt.Sprintf("%s: multi answer A [%s]", name.Name, strings.Join(members, " "))
	case dnsAliasTo:
		if 0 < len(name.MultiAnswerCountries) {
			return fmt.Sprintf("%s: alias %s -> %s, A in %s -> %s", name.Name, strings.Join(families, "+"), name.Target, strings.Join(name.MultiAnswerCountries, ","), name.MultiAnswerTarget)
		}
		return fmt.Sprintf("%s: alias %s -> %s", name.Name, strings.Join(families, "+"), name.Target)
	case dnsRecordSet:
		parts := []string{name.Name + ": record"}
		if 0 < len(families) {
			addresses := append(append([]string{}, name.Ipv4...), name.Ipv6...)
			parts = append(parts, strings.Join(families, "+"), strings.Join(addresses, " "))
		}
		for _, mx := range name.Mx {
			parts = append(parts, "MX "+mx)
		}
		for _, txt := range name.Txt {
			parts = append(parts, fmt.Sprintf("TXT %q", txt))
		}
		return strings.Join(parts, " ")
	default:
		addresses := append(append([]string{}, name.Ipv4...), name.Ipv6...)
		return fmt.Sprintf("%s: %s %s", name.Name, strings.Join(families, "+"), strings.Join(addresses, " "))
	}
}
