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
// route53 zones, and refuses a name no cloudflare zone derives.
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
	if input, err = input.skippingHost(skipHost); err != nil {
		return err
	}
	if input, err = input.limitingNames(onlyNames); err != nil {
		return err
	}
	input.EchConfigList, err = dnsEchConfigList(getWarpState().warpSettings.RequireVaultHome(), env)
	if err != nil {
		return err
	}
	domains, err := dnsDerive(input)
	if err != nil {
		return err
	}
	if onlyDomain != "" {
		selected := []*dnsDomain{}
		for _, domain := range domains {
			if domain.Domain == onlyDomain {
				selected = append(selected, domain)
			}
		}
		if len(selected) == 0 {
			return fmt.Errorf("%s is not a registrar domain of %s", onlyDomain, env)
		}
		domains = selected
	}
	if domains, err = dnsDomainsOfNames(domains, input.OnlyNames); err != nil {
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

	verb := "plan"
	if apply {
		verb = "sync"
	}
	failures := []string{}
	for _, domain := range domains {
		role := "lb set and the other-domain service aliases"
		if domain.Primary {
			role = "primary domain"
		}
		Out.Printf("== %s (%s, %s) %s\n", domain.Domain, domain.Registrar, role, verb)
		if scopeRegistrar := input.scopeRegistrar(); scopeRegistrar != "" && domain.Registrar != scopeRegistrar {
			Out.Printf("   skipped: %s changes %s zones only\n", input.scope(), scopeRegistrar)
			continue
		}
		registrar, err := provider(domain.Registrar)
		if err != nil {
			Out.Printf("!! %s\n", err)
			failures = append(failures, domain.Domain)
			continue
		}
		var changes []dnsChange
		if apply {
			changes, err = registrar.Apply(domain, input)
		} else {
			changes, err = registrar.Plan(domain, input)
		}
		if err != nil {
			Out.Printf("!! %s\n", err)
			failures = append(failures, domain.Domain)
			continue
		}
		for _, name := range domain.Names {
			if input.selectsName(name.Name) {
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
	if len(failures) > 0 {
		return fmt.Errorf("dns %s failed for %s", verb, strings.Join(failures, ", "))
	}
	return nil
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
	default:
		addresses := append(append([]string{}, name.Ipv4...), name.Ipv6...)
		return fmt.Sprintf("%s: %s %s", name.Name, strings.Join(families, "+"), strings.Join(addresses, " "))
	}
}
