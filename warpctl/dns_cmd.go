package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/warp/services"
)

// warpctl dns plan <env> [--envalias=<envalias>] [--domain=<domain>] [--host=<host>] [--cloudflare-token-file=<path>]
// warpctl dns sync <env> [--envalias=<envalias>] [--domain=<domain>] [--host=<host>] [--cloudflare-token-file=<path>]
//
// plan prints the records each registrar would change; sync applies them.
// --host limits both to one host's records in the route53 zones (its
// interface records, its lb set members and their health checks), so a new
// edge can be published while other changes wait for review. It deletes
// nothing and skips the cloudflare zones, whose round robin sets carry no
// member names. A plan's note counts the changes it held back.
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
	tokenFile, _ := opts.String("--cloudflare-token-file")
	if tokenFile == "" {
		tokenFile = defaultCloudflareTokenFile()
	}

	servicesConfig := getServicesConfig(env)
	drained, err := services.LoadSidecarDrainedFrom(getWarpState().warpSettings.RequireConfigHome(), env)
	if err != nil {
		return err
	}
	smtpEdgeSending, err := services.LoadSmtpEdgeSendingFrom(getWarpState().warpSettings.RequireConfigHome(), env)
	if err != nil {
		return err
	}
	input := dnsPlanInput{Env: env, EnvAliases: envAliases, ServicesConfig: servicesConfig, Drained: drained, SmtpEdgeSending: smtpEdgeSending, OnlyHost: onlyHost}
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
	return dnsReconcile(domains, input, provider, apply)
}

// Plans each derived domain with the provider its registrar names, or with
// apply syncs it, printing the names and the changes. A self-hosted domain is
// reported and left alone, with no provider made for it, so a plan or a sync
// never reaches the registrar that served it before the NS switch.
func dnsReconcile(domains []*dnsDomain, input dnsPlanInput, provider func(registrar string) (dnsProvider, error), apply bool) error {
	verb := "plan"
	if apply {
		verb = "sync"
	}
	failures := []string{}
	for _, domain := range domains {
		if domain.SelfHosted {
			Out.Printf("== %s (%s, served by the dns edges) %s\n", domain.Domain, domain.Registrar, verb)
			for _, note := range domain.Notes {
				Out.Printf("   note: %s\n", note)
			}
			Out.Printf("   left alone\n")
			continue
		}
		role := "lb set and the other-domain service aliases"
		if domain.Primary {
			role = "primary domain"
		}
		Out.Printf("== %s (%s, %s) %s\n", domain.Domain, domain.Registrar, role, verb)
		if input.OnlyHost != "" && domain.Registrar != "route53" {
			Out.Printf("   skipped: --host=%s changes route53 zones only\n", input.OnlyHost)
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
			Out.Printf("   %s\n", dnsNameSummary(name))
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

// dnsNameSummary is one line per derived name for the plan.
func dnsNameSummary(name *dnsName) string {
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
	case dnsAliasTo:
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
