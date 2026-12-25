package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
)

// route53Api is the slice of the route53 client the sync uses, so tests can
// stand in for it.
type route53Api interface {
	ListHostedZones(ctx context.Context, params *route53.ListHostedZonesInput, optFns ...func(*route53.Options)) (*route53.ListHostedZonesOutput, error)
	ListResourceRecordSets(ctx context.Context, params *route53.ListResourceRecordSetsInput, optFns ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error)
	ChangeResourceRecordSets(ctx context.Context, params *route53.ChangeResourceRecordSetsInput, optFns ...func(*route53.Options)) (*route53.ChangeResourceRecordSetsOutput, error)
	ListHealthChecks(ctx context.Context, params *route53.ListHealthChecksInput, optFns ...func(*route53.Options)) (*route53.ListHealthChecksOutput, error)
	CreateHealthCheck(ctx context.Context, params *route53.CreateHealthCheckInput, optFns ...func(*route53.Options)) (*route53.CreateHealthCheckOutput, error)
	DeleteHealthCheck(ctx context.Context, params *route53.DeleteHealthCheckInput, optFns ...func(*route53.Options)) (*route53.DeleteHealthCheckOutput, error)
	ChangeTagsForResource(ctx context.Context, params *route53.ChangeTagsForResourceInput, optFns ...func(*route53.Options)) (*route53.ChangeTagsForResourceOutput, error)
	GetChange(ctx context.Context, params *route53.GetChangeInput, optFns ...func(*route53.Options)) (*route53.GetChangeOutput, error)
}

// route53Provider reconciles a route53 hosted zone.
type route53Provider struct {
	api route53Api
	ctx context.Context
}

func newRoute53Provider(ctx context.Context) (*route53Provider, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("aws credentials: %w", err)
	}
	return &route53Provider{api: route53.NewFromConfig(cfg), ctx: ctx}, nil
}

// route53 health check settings for the lb set members. A check is HTTPS on
// 443 with SNI, the <env>-lb host's name, so it crosses the lb's SNI split
// as a visitor would, and a broken split drops the interface from the
// platform answers (§19 W7). warpctl's checks were HTTP on 80 before.
const (
	route53HealthCheckType      = types.HealthCheckTypeHttps
	route53HealthCheckPort      = 443
	route53HealthCheckInterval  = 10
	route53HealthCheckThreshold = 3
	// the tag every health check the sync creates carries, so a later run
	// can tell its own checks apart
	route53OwnerTag = "warp"
	// route53 accepts up to 1000 changes per batch; stay well below
	route53ChangeBatchSize = 200
	// between change passes, how often and how long to wait for a pass's
	// changes to be INSYNC before the next pass references them
	route53InsyncMinDelay = 5 * time.Second
	route53InsyncMaxDelay = 30 * time.Second
	route53InsyncTimeout  = 5 * time.Minute
)

// route53Rrset is a desired or observed record set in normalized form.
type route53Rrset struct {
	Name string
	Type string
	// the set identifier of a weighted, multivalue or geolocation member,
	// empty for a simple set
	SetId  string
	Weight int64
	// a multivalue answer member: no weight
	MultiValue bool
	// a geolocation member: the location (route53GeoLocationName), no weight
	GeoLocation string
	Ttl         int64
	Values      []string
	// an alias record: the target name, no ttl or values
	AliasTarget string
	// an observed alias record: its target's zone and whether it evaluates
	// the target's health, so a delete names it exactly as route53 holds it.
	// A desired alias targets its own zone and evaluates nothing.
	AliasZoneId          string
	EvaluateTargetHealth bool
	// the health check the member references: its config for a desired set
	// (resolved to an id at apply), its id for an observed one
	HealthCheck   *route53HealthCheckConfig
	HealthCheckId string
	// a drained member's (W1): only its health check is desired, which keeps
	// probing the interface while no set references it, and no set is
	CheckOnly bool
}

func (r *route53Rrset) key() string {
	return r.Name + "|" + r.Type + "|" + r.SetId
}

func (r *route53Rrset) String() string {
	parts := []string{r.Type, r.Name}
	if r.AliasTarget != "" {
		parts = append(parts, "-> "+r.AliasTarget)
	} else {
		parts = append(parts, strings.Join(r.Values, ","), "ttl="+strconv.FormatInt(r.Ttl, 10))
	}
	if r.SetId != "" {
		switch {
		case r.MultiValue:
			parts = append(parts, fmt.Sprintf("set=%s multivalue", r.SetId))
		case r.GeoLocation != "":
			parts = append(parts, fmt.Sprintf("set=%s geo=%s", r.SetId, r.GeoLocation))
		default:
			parts = append(parts, fmt.Sprintf("set=%s weight=%d", r.SetId, r.Weight))
		}
	}
	if r.EvaluateTargetHealth {
		parts = append(parts, "evaluate-target-health")
	}
	switch {
	case r.HealthCheck != nil:
		parts = append(parts, "health-check")
	case r.HealthCheckId != "":
		parts = append(parts, "health-check="+r.HealthCheckId)
	}
	return strings.Join(parts, " ")
}

// The location of a geolocation set: the default location `*`, a country
// (`RU`), a country's subdivision (`US-CA`) or a continent (`continent:EU`).
const route53GeoDefault = "*"

// the set identifier of the geolocation default of a split name
const route53GeoDefaultSetId = "default"

func route53GeoLocationName(geoLocation *types.GeoLocation) string {
	switch {
	case geoLocation == nil:
		return ""
	case geoLocation.ContinentCode != nil:
		return "continent:" + aws.ToString(geoLocation.ContinentCode)
	case geoLocation.SubdivisionCode != nil:
		return aws.ToString(geoLocation.CountryCode) + "-" + aws.ToString(geoLocation.SubdivisionCode)
	}
	return aws.ToString(geoLocation.CountryCode)
}

// The geolocation of a location name (route53GeoLocationName).
func route53GeoLocation(name string) *types.GeoLocation {
	if continentCode, ok := strings.CutPrefix(name, "continent:"); ok {
		return &types.GeoLocation{ContinentCode: aws.String(continentCode)}
	}
	if countryCode, subdivisionCode, ok := strings.Cut(name, "-"); ok {
		return &types.GeoLocation{CountryCode: aws.String(countryCode), SubdivisionCode: aws.String(subdivisionCode)}
	}
	return &types.GeoLocation{CountryCode: aws.String(name)}
}

// route53HealthCheckConfig identifies a health check by what it probes.
type route53HealthCheckConfig struct {
	// HTTPS for a check the sync makes; an observed check's own type
	Type    types.HealthCheckType
	Address string
	Port    int32
	Path    string
	Host    string
	// whether the check sends Host as its SNI
	EnableSni bool
	// the Name tag: <A|AAAA>-<set id>
	Name string
}

// The key names every field the sync sets, so an observed check matches a
// desired one only when it probes the same way.
func (c route53HealthCheckConfig) key() string {
	return fmt.Sprintf("%s|%s|%d|%s|%s|%t", c.Type, c.Address, c.Port, c.Path, c.Host, c.EnableSni)
}

// The url scheme a check of this type requests.
func (c route53HealthCheckConfig) scheme() string {
	switch c.Type {
	case types.HealthCheckTypeHttps, types.HealthCheckTypeHttpsStrMatch:
		return "https"
	}
	return "http"
}

func (c route53HealthCheckConfig) String() string {
	return fmt.Sprintf("health check %s %s://[%s]:%d%s host %s", c.Name, c.scheme(), c.Address, c.Port, c.Path, c.Host)
}

// route53Desired renders the derived names of a domain as record sets.
func route53Desired(domain *dnsDomain, input dnsPlanInput) ([]*route53Rrset, error) {
	statusPath, err := dnsStatusPath(input.ServicesConfig)
	if err != nil {
		return nil, err
	}
	ttl := int64(input.ServicesConfig.GetDnsTtl())
	healthCheckHost := fmt.Sprintf("%s-lb.%s", input.Env, input.ServicesConfig.GetDomain())
	rrsets := []*route53Rrset{}
	for _, name := range domain.Names {
		switch name.Kind {
		case dnsAddresses:
			if name.HasIpv4 && 0 < len(name.Ipv4) {
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "A", Ttl: ttl, Values: sortedCopy(name.Ipv4)})
			}
			if name.HasIpv6 && 0 < len(name.Ipv6) {
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "AAAA", Ttl: ttl, Values: sortedCopy(name.Ipv6)})
			}
		case dnsLbSet:
			for _, member := range name.Members {
				rrsets = append(rrsets, &route53Rrset{
					Name: name.Name, Type: "A", SetId: member.Id, Weight: int64(member.Weight), Ttl: ttl, Values: []string{member.Ipv4},
					HealthCheck: &route53HealthCheckConfig{Type: route53HealthCheckType, Address: member.Ipv4, Port: route53HealthCheckPort, Path: statusPath, Host: healthCheckHost, EnableSni: true, Name: "A-" + member.Id},
				})
				if member.Ipv6 != "" {
					rrsets = append(rrsets, &route53Rrset{
						Name: name.Name, Type: "AAAA", SetId: member.Id, Weight: int64(member.Weight), Ttl: ttl, Values: []string{member.Ipv6},
						HealthCheck: &route53HealthCheckConfig{Type: route53HealthCheckType, Address: member.Ipv6, Port: route53HealthCheckPort, Path: statusPath, Host: healthCheckHost, EnableSni: true, Name: "AAAA-" + member.Id},
					})
				}
			}
			for _, member := range name.DrainedMembers {
				rrsets = append(rrsets, &route53Rrset{
					Name: name.Name, Type: "A", SetId: member.Id, CheckOnly: true,
					HealthCheck: &route53HealthCheckConfig{Type: route53HealthCheckType, Address: member.Ipv4, Port: route53HealthCheckPort, Path: statusPath, Host: healthCheckHost, EnableSni: true, Name: "A-" + member.Id},
				})
				if member.Ipv6 != "" {
					rrsets = append(rrsets, &route53Rrset{
						Name: name.Name, Type: "AAAA", SetId: member.Id, CheckOnly: true,
						HealthCheck: &route53HealthCheckConfig{Type: route53HealthCheckType, Address: member.Ipv6, Port: route53HealthCheckPort, Path: statusPath, Host: healthCheckHost, EnableSni: true, Name: "AAAA-" + member.Id},
					})
				}
			}
		case dnsMultiAnswer:
			// each member with the health check its lb set member has, so
			// route53 answers with the healthy ones
			for _, member := range name.Members {
				rrsets = append(rrsets, &route53Rrset{
					Name: name.Name, Type: "A", SetId: member.Id, MultiValue: true, Ttl: ttl, Values: []string{member.Ipv4},
					HealthCheck: &route53HealthCheckConfig{Type: route53HealthCheckType, Address: member.Ipv4, Port: route53HealthCheckPort, Path: statusPath, Host: healthCheckHost, EnableSni: true, Name: "A-" + member.Id},
				})
			}
		case dnsAliasTo:
			switch {
			case name.HasIpv4 && 0 < len(name.MultiAnswerCountries):
				// a geolocation split: every other location keeps the target
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "A", SetId: route53GeoDefaultSetId, GeoLocation: route53GeoDefault, AliasTarget: name.Target})
				for _, countryCode := range name.MultiAnswerCountries {
					rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "A", SetId: strings.ToLower(countryCode), GeoLocation: countryCode, AliasTarget: name.MultiAnswerTarget})
				}
			case name.HasIpv4:
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "A", AliasTarget: name.Target})
			}
			if name.HasIpv6 {
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "AAAA", AliasTarget: name.Target})
			}
		case dnsRecordSet:
			// a declared record (W11): its addresses, then its MX and TXT,
			// each set in the form route53Mx and route53Txt read back
			if name.HasIpv4 && 0 < len(name.Ipv4) {
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "A", Ttl: ttl, Values: sortedCopy(name.Ipv4)})
			}
			if name.HasIpv6 && 0 < len(name.Ipv6) {
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "AAAA", Ttl: ttl, Values: sortedCopy(name.Ipv6)})
			}
			if 0 < len(name.Mx) {
				values := []string{}
				for _, mx := range name.Mx {
					values = append(values, route53Mx(mx))
				}
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "MX", Ttl: ttl, Values: sortedCopy(values)})
			}
			if 0 < len(name.Txt) {
				values := []string{}
				for _, txt := range name.Txt {
					values = append(values, route53Txt(`"`+txt+`"`))
				}
				rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: "TXT", Ttl: ttl, Values: sortedCopy(values)})
			}
		}
		if name.Ech != "" {
			rrsets = append(rrsets, &route53Rrset{Name: name.Name, Type: route53TypeHttps, Ttl: ttl, Values: []string{route53HttpsEchValue(name.Ech)}})
		}
	}
	return rrsets, nil
}

// route53Mx normalizes an MX value: the preference, one space, the exchange
// lower case without a trailing dot, as route53 may return it with one.
func route53Mx(value string) string {
	fields := strings.Fields(value)
	if len(fields) != 2 {
		return strings.TrimSpace(value)
	}
	return fields[0] + " " + strings.TrimSuffix(strings.ToLower(fields[1]), ".")
}

// route53Txt normalizes a TXT value as route53 holds it: each
// character-string in double quotes, quotes and backslashes inside escaped,
// the strings one space apart. route53 returns a value quoted, so a value
// read back compares equal to the one written, and text with no quotes is
// one string.
func route53Txt(value string) string {
	value = strings.TrimSpace(value)
	quote := func(text string) string {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(text, `\`, `\\`), `"`, `\"`) + `"`
	}
	if !strings.HasPrefix(value, `"`) {
		return quote(value)
	}
	parts := []string{}
	for 0 < len(value) {
		if value[0] == ' ' {
			value = value[1:]
			continue
		}
		if value[0] != '"' {
			// not a quoted string: keep the rest as one string
			parts = append(parts, quote(value))
			break
		}
		var text strings.Builder
		index := 1
		for ; index < len(value) && value[index] != '"'; index++ {
			if value[index] == '\\' && index+1 < len(value) {
				index++
			}
			text.WriteByte(value[index])
		}
		parts = append(parts, quote(text.String()))
		if len(value) <= index {
			break
		}
		value = value[index+1:]
	}
	return strings.Join(parts, " ")
}

// The record type of the ECH configs' record (dns ech_names).
const route53TypeHttps = string(types.RRTypeHttps)

// The value of an HTTPS record that publishes configList, the standard
// base64 of an ECHConfigList, for the record's own name: service mode, at
// priority 1, with the owner name as target (RFC 9460 §2.5.2) and the ech
// parameter alone, as the record a browser reads ECH from.
func route53HttpsEchValue(configList string) string {
	return route53NormalizeHttpsValue(fmt.Sprintf(`1 . ech="%s"`, configList))
}

// The SvcParamKeys of RFC 9460 §14.3.2 in key order, which presentation
// may list in any order.
var route53HttpsParamKeys = []string{"mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath", "ohttp"}

// An HTTPS record value in one spelling: the priority as a number, the
// target lowercase with its trailing dot, and the parameters in key order
// with every value quoted. Route 53 may return a value it was given in
// another spelling, quoted or not, so an observed value is compared in this
// form, and a record already right is never rewritten. A value it can't
// read is returned as it was, so it differs from every desired one.
func route53NormalizeHttpsValue(value string) string {
	fields := []string{}
	field := strings.Builder{}
	quoted := false
	for _, c := range strings.TrimSpace(value) {
		switch {
		case c == '"':
			quoted = !quoted
		case !quoted && (c == ' ' || c == '\t'):
			if 0 < field.Len() {
				fields = append(fields, field.String())
				field.Reset()
			}
		default:
			field.WriteRune(c)
		}
	}
	if quoted {
		return value
	}
	if 0 < field.Len() {
		fields = append(fields, field.String())
	}
	if len(fields) < 2 {
		return value
	}
	priority, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return value
	}
	target := strings.ToLower(fields[1])
	if !strings.HasSuffix(target, ".") {
		target += "."
	}
	params := []string{}
	for _, param := range fields[2:] {
		key, paramValue, hasValue := strings.Cut(param, "=")
		key = strings.ToLower(key)
		if hasValue {
			params = append(params, fmt.Sprintf(`%s="%s"`, key, paramValue))
		} else {
			params = append(params, key)
		}
	}
	keyOrder := func(param string) int {
		key, _, _ := strings.Cut(param, "=")
		if i := slices.Index(route53HttpsParamKeys, key); 0 <= i {
			return i
		}
		return len(route53HttpsParamKeys)
	}
	sort.SliceStable(params, func(i int, j int) bool {
		return keyOrder(params[i]) < keyOrder(params[j])
	})
	return strings.Join(append([]string{strconv.FormatUint(priority, 10), target}, params...), " ")
}

func sortedCopy(values []string) []string {
	out := append([]string{}, values...)
	sort.Strings(out)
	return out
}

// route53Name normalizes a route53 record name: lower case, no trailing dot,
// the wildcard octal escape decoded.
func route53Name(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	return strings.ReplaceAll(name, `\052`, "*")
}

func (self *route53Provider) zoneId(domain string) (string, error) {
	var marker *string
	for {
		out, err := self.api.ListHostedZones(self.ctx, &route53.ListHostedZonesInput{Marker: marker})
		if err != nil {
			return "", fmt.Errorf("route53 list hosted zones: %w", err)
		}
		for _, zone := range out.HostedZones {
			if zone.Config != nil && zone.Config.PrivateZone {
				continue
			}
			if route53Name(aws.ToString(zone.Name)) == domain {
				return strings.TrimPrefix(aws.ToString(zone.Id), "/hostedzone/"), nil
			}
		}
		if !out.IsTruncated || out.NextMarker == nil {
			break
		}
		marker = out.NextMarker
	}
	return "", fmt.Errorf("route53 has no public hosted zone for %s", domain)
}

// Lists the record sets of the zone that include accepts by name and type: at
// the managed names, the types the sync manages there, and at the stale
// names, their address, alias and HTTPS records. An HTTPS value stays as
// route53 spells it, which a delete must repeat.
func (self *route53Provider) observed(zoneId string, include func(name string, recordType string) bool) ([]*route53Rrset, error) {
	rrsets := []*route53Rrset{}
	params := &route53.ListResourceRecordSetsInput{HostedZoneId: aws.String(zoneId)}
	for {
		out, err := self.api.ListResourceRecordSets(self.ctx, params)
		if err != nil {
			return nil, fmt.Errorf("route53 list record sets: %w", err)
		}
		for _, set := range out.ResourceRecordSets {
			name := route53Name(aws.ToString(set.Name))
			recordType := string(set.Type)
			if !include(name, recordType) {
				continue
			}
			rrset := &route53Rrset{
				Name: name, Type: recordType, SetId: aws.ToString(set.SetIdentifier), HealthCheckId: aws.ToString(set.HealthCheckId),
				MultiValue: aws.ToBool(set.MultiValueAnswer), GeoLocation: route53GeoLocationName(set.GeoLocation),
			}
			if set.Weight != nil {
				rrset.Weight = *set.Weight
			}
			if set.AliasTarget != nil {
				rrset.AliasTarget = route53Name(aws.ToString(set.AliasTarget.DNSName))
				rrset.AliasZoneId = aws.ToString(set.AliasTarget.HostedZoneId)
				rrset.EvaluateTargetHealth = set.AliasTarget.EvaluateTargetHealth
			} else {
				rrset.Ttl = aws.ToInt64(set.TTL)
				for _, record := range set.ResourceRecords {
					value := aws.ToString(record.Value)
					switch recordType {
					case "MX":
						value = route53Mx(value)
					case "TXT":
						value = route53Txt(value)
					}
					rrset.Values = append(rrset.Values, value)
				}
				sort.Strings(rrset.Values)
			}
			rrsets = append(rrsets, rrset)
		}
		if !out.IsTruncated {
			break
		}
		params.StartRecordName = out.NextRecordName
		params.StartRecordType = out.NextRecordType
		params.StartRecordIdentifier = out.NextRecordIdentifier
	}
	return rrsets, nil
}

// route53HealthCheck is an existing health check with what identifies it.
type route53HealthCheck struct {
	Id     string
	Config route53HealthCheckConfig
	// a check with our status path and lb host is ours, whatever its type:
	// reused when it is the HTTPS check with SNI the sync creates, removed
	// once nothing references it. The HTTP checks earlier syncs made, and the
	// manual setup's HTTP_STR_MATCH ones, are ours too, so a sync replaces
	// them, deleting each only after its successor is created and the set
	// moved to it, and never leaves one behind.
	Ours     bool
	Reusable bool
}

// The health check types a check of ours may have.
var route53OurHealthCheckTypes = []types.HealthCheckType{
	types.HealthCheckTypeHttp,
	types.HealthCheckTypeHttpStrMatch,
	types.HealthCheckTypeHttps,
	types.HealthCheckTypeHttpsStrMatch,
}

func (self *route53Provider) healthChecks(statusPath string, host string) ([]*route53HealthCheck, error) {
	checks := []*route53HealthCheck{}
	var marker *string
	for {
		out, err := self.api.ListHealthChecks(self.ctx, &route53.ListHealthChecksInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("route53 list health checks: %w", err)
		}
		for _, check := range out.HealthChecks {
			config := check.HealthCheckConfig
			if config == nil {
				continue
			}
			healthCheck := &route53HealthCheck{
				Id: aws.ToString(check.Id),
				Config: route53HealthCheckConfig{
					Type:      config.Type,
					Address:   aws.ToString(config.IPAddress),
					Port:      aws.ToInt32(config.Port),
					Path:      aws.ToString(config.ResourcePath),
					Host:      strings.ToLower(aws.ToString(config.FullyQualifiedDomainName)),
					EnableSni: aws.ToBool(config.EnableSNI),
				},
			}
			lbCheck := healthCheck.Config.Path == statusPath && healthCheck.Config.Host == host
			healthCheck.Ours = lbCheck && slices.Contains(route53OurHealthCheckTypes, config.Type)
			healthCheck.Reusable = lbCheck && config.Type == route53HealthCheckType
			checks = append(checks, healthCheck)
		}
		if !out.IsTruncated || out.NextMarker == nil {
			break
		}
		marker = out.NextMarker
	}
	return checks, nil
}

// route53Reconciliation is the computed difference for one zone.
type route53Reconciliation struct {
	zoneId string
	// health checks to create, keyed by config key
	createChecks []route53HealthCheckConfig
	// existing checks reused, config key -> id
	reuseChecks map[string]string
	upserts     []*route53Rrset
	deletes     []*route53Rrset
	// the name|type pairs that hold a set before the changes and still do
	// after the deletes: an alias to one of them is valid in any batch
	kept map[string]bool
	// health checks of ours no desired set references once the changes apply
	deleteChecks []*route53HealthCheck
	changes      []dnsChange
	// with --country, what undoes the changes at the names the country's
	// answer splits: the sets the run writes there that did not exist, to
	// delete, then the sets it deletes or overwrites there, to write back.
	// The multi answer and its health checks are not undone: once no name
	// aliases it, it answers nothing.
	undoDeletes  []*route53Rrset
	undoRestores []*route53Rrset
}

func (self *route53Provider) reconcile(domain *dnsDomain, input dnsPlanInput) (*route53Reconciliation, error) {
	desired, err := route53Desired(domain, input)
	if err != nil {
		return nil, err
	}
	zoneId, err := self.zoneId(domain.Domain)
	if err != nil {
		return nil, err
	}
	// a derived name's addresses, cnames and HTTPS records are the sync's;
	// its MX and TXT only where a declared record sets them (W11), so the
	// mail and verification records another name holds stay as they are
	managed := map[string]map[string]bool{}
	for _, rrset := range desired {
		if managed[rrset.Name] == nil {
			managed[rrset.Name] = map[string]bool{"A": true, "AAAA": true, "CNAME": true, route53TypeHttps: true}
		}
		managed[rrset.Name][rrset.Type] = true
	}
	// a record at a name the derivation would own but no longer produces is
	// stale (the <env>-alt names once the alt service is gone): reported for
	// explicit removal, and never deleted, since only managed names are
	stale := func(name string) bool {
		return managed[name] == nil && domain.isStaleCandidate(name) && !input.ServicesConfig.IsDnsUnmanaged(name)
	}
	observedAndStale, err := self.observed(zoneId, func(name string, recordType string) bool {
		if stale(name) {
			// the address, alias and HTTPS records the derivation once wrote there
			return recordType == "A" || recordType == "AAAA" || recordType == "CNAME" || recordType == route53TypeHttps
		}
		return managed[name][recordType]
	})
	if err != nil {
		return nil, err
	}
	// every address the zone holds in an address record, stale ones too: an
	// upsert that writes another publishes it for the first time
	zoneAddresses := map[string]bool{}
	for _, rrset := range observedAndStale {
		if rrset.AliasTarget == "" && (rrset.Type == "A" || rrset.Type == "AAAA") {
			for _, value := range rrset.Values {
				zoneAddresses[dnsCanonicalAddress(value)] = true
			}
		}
	}
	publishes := func(rrset *route53Rrset) []string {
		if rrset.AliasTarget != "" || (rrset.Type != "A" && rrset.Type != "AAAA") {
			return nil
		}
		addresses := []string{}
		for _, value := range rrset.Values {
			if address := dnsCanonicalAddress(value); !zoneAddresses[address] {
				addresses = append(addresses, address)
			}
		}
		return addresses
	}
	observed := []*route53Rrset{}
	for _, rrset := range observedAndStale {
		if stale(rrset.Name) {
			domain.Notes = append(domain.Notes, fmt.Sprintf("stale %s: the derivation no longer produces this record; remove it explicitly, or list the name in dns unmanaged", rrset))
			continue
		}
		observed = append(observed, rrset)
	}
	// Only a --country run publishes the multi answer (the owner's step,
	// 2026-12-07: after connect's address shuffle ships). Until the zone holds
	// a set of the multi answer's name, any other run (a full sync for the
	// ECH records, a --host run for a new edge) renders the domain without
	// it: no multi answer and no split, every name's A answer as before the
	// multi answer existed. Once the zone holds it, every run keeps it and
	// completes the split.
	if input.OnlyCountry == "" {
		if multiName := route53UnpublishedMultiAnswer(domain, observed); multiName != "" {
			desired, err = route53Desired(dnsDomainWithoutMultiAnswer(domain), input)
			if err != nil {
				return nil, err
			}
			domain.Notes = append(domain.Notes, fmt.Sprintf("%s is not in the zone: the multi answer waits for its --country run, so this run splits no name's A answer", multiName))
		}
	}
	statusPath, err := dnsStatusPath(input.ServicesConfig)
	if err != nil {
		return nil, err
	}
	checks, err := self.healthChecks(statusPath, fmt.Sprintf("%s-lb.%s", input.Env, input.ServicesConfig.GetDomain()))
	if err != nil {
		return nil, err
	}
	existingChecks := map[string]*route53HealthCheck{}
	for _, check := range checks {
		if check.Reusable {
			existingChecks[check.Config.key()] = check
		}
	}
	// with --skip-host, the host's addresses, from the sets the derivation
	// names for it: a set that holds one of them, or references a health
	// check of one (a legacy member named for its router, whose alias
	// carries no address), is the host's too, and so is the check
	skippedAddresses := map[string]bool{}
	if input.SkipHost != "" {
		for _, rrset := range desired {
			if !dnsHostNamesRoute53(input.SkipHost, rrset) {
				continue
			}
			if rrset.AliasTarget == "" && (rrset.Type == "A" || rrset.Type == "AAAA") {
				for _, value := range rrset.Values {
					skippedAddresses[value] = true
				}
			}
			if rrset.HealthCheck != nil {
				skippedAddresses[rrset.HealthCheck.Address] = true
			}
		}
	}
	checkAddresses := map[string]string{}
	for _, check := range checks {
		checkAddresses[check.Id] = check.Config.Address
	}
	skips := func(rrset *route53Rrset) bool {
		if input.SkipHost == "" {
			return false
		}
		if dnsHostNamesRoute53(input.SkipHost, rrset) {
			return true
		}
		if rrset.AliasTarget == "" && (rrset.Type == "A" || rrset.Type == "AAAA") {
			for _, value := range rrset.Values {
				if skippedAddresses[value] {
					return true
				}
			}
		}
		return rrset.HealthCheckId != "" && skippedAddresses[checkAddresses[rrset.HealthCheckId]]
	}

	// with --country, the country's answer: the A sets at the names it
	// splits (their geolocation sets, which replace the A sets a name holds)
	// and the multi answer they alias. The run changes no other location's
	// answer, so it splits only a name whose A answer in the zone today is
	// the lb set's: every A set an alias of the lb set, of the multi answer
	// (a split already made), or of a name whose A sets all alias the lb set
	// (the api's own name). Any other name is held whole, with a note: one
	// with no A set (the run would publish it), one that holds a CNAME (its
	// answer follows the CNAME's target, and replacing the CNAME would leave
	// its AAAA unanswered), and one that answers otherwise.
	countryNames := map[string]bool{}
	splitNames := map[string]bool{}
	if input.OnlyCountry != "" {
		lbName := fmt.Sprintf("%s-lb.%s", input.Env, domain.Domain)
		multiName := ""
		for _, name := range domain.Names {
			switch {
			case name.Kind == dnsMultiAnswer:
				countryNames[name.Name] = true
				multiName = name.Name
			case slices.Contains(name.MultiAnswerCountries, input.OnlyCountry):
				countryNames[name.Name] = true
				splitNames[name.Name] = true
			}
		}
		nameObserved := map[string][]*route53Rrset{}
		for _, rrset := range observed {
			if rrset.Type == "A" || rrset.Type == "CNAME" {
				nameObserved[rrset.Name] = append(nameObserved[rrset.Name], rrset)
			}
		}
		// whether an alias of target answers what the lb set answers
		answersLb := func(target string) bool {
			if target == lbName || (target != "" && target == multiName) {
				return true
			}
			targetSets := nameObserved[target]
			for _, targetSet := range targetSets {
				if targetSet.Type != "A" || targetSet.AliasTarget != lbName {
					return false
				}
			}
			return 0 < len(targetSets)
		}
		for _, name := range domain.Names {
			if !splitNames[name.Name] {
				continue
			}
			reason := ""
			if len(nameObserved[name.Name]) == 0 {
				reason = "holds no A set, so the run would publish it"
			}
			for _, rrset := range nameObserved[name.Name] {
				switch {
				case rrset.Type == "CNAME":
					reason = fmt.Sprintf("holds %s, so its answer follows that name's", rrset)
				case reason == "" && !answersLb(rrset.AliasTarget):
					reason = fmt.Sprintf("answers otherwise today (%s)", rrset)
				}
			}
			if reason != "" {
				delete(countryNames, name.Name)
				delete(splitNames, name.Name)
				domain.Notes = append(domain.Notes, fmt.Sprintf("--country=%s: %s %s; held for a full sync", input.OnlyCountry, name.Name, reason))
			}
		}
	}
	// whether the run may change a set
	selects := func(rrset *route53Rrset) bool {
		if input.OnlyCountry != "" {
			return rrset.Type == "A" && countryNames[rrset.Name]
		}
		return input.selectsRoute53(rrset) && !skips(rrset)
	}

	reconciliation := &route53Reconciliation{zoneId: zoneId, reuseChecks: map[string]string{}}
	// with --host or --country, the changes the run neither shows nor applies
	held := 0
	neededChecks := map[string]bool{}
	seenCreate := map[string]bool{}
	seenHeld := map[string]bool{}
	for _, rrset := range desired {
		if rrset.HealthCheck == nil {
			continue
		}
		key := rrset.HealthCheck.key()
		neededChecks[key] = true
		if existing, ok := existingChecks[key]; ok {
			reconciliation.reuseChecks[key] = existing.Id
			continue
		}
		if !selects(rrset) {
			if !seenHeld[key] {
				seenHeld[key] = true
				held++
			}
			continue
		}
		if !seenCreate[key] {
			seenCreate[key] = true
			reconciliation.createChecks = append(reconciliation.createChecks, *rrset.HealthCheck)
			reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "+", What: rrset.HealthCheck.String()})
		}
	}
	for key := range seenCreate {
		if seenHeld[key] {
			// a check a selected set needs too is created, so not held
			held--
		}
	}

	observedByKey := map[string]*route53Rrset{}
	for _, rrset := range observed {
		observedByKey[rrset.key()] = rrset
	}
	desiredByKey := map[string]*route53Rrset{}
	for _, rrset := range desired {
		if rrset.CheckOnly {
			// a drained member: its check is needed above, and its set goes
			continue
		}
		desiredByKey[rrset.key()] = rrset
		existing, ok := observedByKey[rrset.key()]
		if ok && route53Same(existing, rrset, reconciliation.reuseChecks) {
			continue
		}
		if !selects(rrset) {
			held++
			continue
		}
		reconciliation.upserts = append(reconciliation.upserts, rrset)
		if ok {
			reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "~", What: rrset.String() + " (was " + existing.String() + ")", Publishes: publishes(rrset)})
		} else {
			reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "+", What: rrset.String(), Publishes: publishes(rrset)})
		}
		if splitNames[rrset.Name] {
			if ok {
				reconciliation.undoRestores = append(reconciliation.undoRestores, existing)
			} else {
				reconciliation.undoDeletes = append(reconciliation.undoDeletes, rrset)
			}
		}
	}
	// with --host, the names and members whose A set the derivation still
	// produces: their AAAA sets, gone from the derivation, are the deletes
	// the run may make (an interface whose ipv6 was dropped). A drained
	// member's A set is not produced, so neither of its sets goes alone.
	desiredA := map[string]bool{}
	for _, rrset := range desired {
		if rrset.Type == "A" && !rrset.CheckOnly {
			desiredA[rrset.Name+"|"+rrset.SetId] = true
		}
	}
	for _, rrset := range observed {
		if _, ok := desiredByKey[rrset.key()]; ok {
			continue
		}
		if input.OnlyHost != "" && !(input.selectsRoute53(rrset) && rrset.Type == "AAAA" && desiredA[rrset.Name+"|"+rrset.SetId]) {
			held++
			continue
		}
		if input.OnlyCountry != "" && !selects(rrset) {
			held++
			continue
		}
		if skips(rrset) {
			held++
			continue
		}
		reconciliation.deletes = append(reconciliation.deletes, rrset)
		reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "-", What: rrset.String()})
		if splitNames[rrset.Name] {
			reconciliation.undoRestores = append(reconciliation.undoRestores, rrset)
		}
	}
	deleted := map[string]bool{}
	for _, rrset := range reconciliation.deletes {
		deleted[rrset.key()] = true
	}
	reconciliation.kept = map[string]bool{}
	for _, rrset := range observed {
		if !deleted[rrset.key()] {
			reconciliation.kept[rrset.Name+"|"+rrset.Type] = true
		}
	}
	for _, check := range checks {
		if check.Ours && !(check.Reusable && neededChecks[check.Config.key()]) {
			// --host and --country delete no check; --skip-host keeps the
			// host's own
			if input.OnlyHost != "" || input.OnlyCountry != "" || skippedAddresses[check.Config.Address] {
				held++
				continue
			}
			reconciliation.deleteChecks = append(reconciliation.deleteChecks, check)
			reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "-", What: fmt.Sprintf("health check %s %s://[%s]:%d%s", check.Id, check.Config.scheme(), check.Config.Address, check.Config.Port, check.Config.Path)})
		}
	}
	if scope := input.scope(); scope != "" {
		domain.Notes = append(domain.Notes, fmt.Sprintf("%s: %d other changes held back, neither shown nor applied", scope, held))
	}
	return reconciliation, nil
}

// The name of the domain's multi answer when the zone holds none of its sets
// (observed reads every name the derivation produces), else "": a multi answer
// the zone holds is published, and one the domain does not derive is no
// multi answer to publish.
func route53UnpublishedMultiAnswer(domain *dnsDomain, observed []*route53Rrset) string {
	for _, name := range domain.Names {
		if name.Kind != dnsMultiAnswer {
			continue
		}
		for _, rrset := range observed {
			if rrset.Name == name.Name {
				return ""
			}
		}
		return name.Name
	}
	return ""
}

// The domain as a run renders it before its multi answer is published: the
// names without the multi answer, and each split name with the one A answer
// of its target. The domain itself is left as derived.
func dnsDomainWithoutMultiAnswer(domain *dnsDomain) *dnsDomain {
	names := []*dnsName{}
	for _, name := range domain.Names {
		if name.Kind == dnsMultiAnswer {
			continue
		}
		if 0 < len(name.MultiAnswerCountries) {
			unsplit := *name
			unsplit.MultiAnswerCountries = nil
			unsplit.MultiAnswerTarget = ""
			name = &unsplit
		}
		names = append(names, name)
	}
	return &dnsDomain{Domain: domain.Domain, Registrar: domain.Registrar, Primary: domain.Primary, Names: names}
}

// The change batch that undoes a --country run's changes at the names it
// splits: the sets it writes there that did not exist are deleted first,
// exactly as the run writes them, then the sets it deletes or overwrites
// there are written back as route53 held them. One batch, so the names never
// go unanswered.
func (self *route53Reconciliation) undoChanges() []types.Change {
	changes := []types.Change{}
	for _, rrset := range self.undoDeletes {
		changes = append(changes, types.Change{Action: types.ChangeActionDelete, ResourceRecordSet: route53RecordSet(rrset, self.zoneId, self.reuseChecks)})
	}
	for _, rrset := range self.undoRestores {
		changes = append(changes, types.Change{Action: types.ChangeActionUpsert, ResourceRecordSet: route53RecordSet(rrset, self.zoneId, nil)})
	}
	return changes
}

// Writes the undo of a --country run (undoChanges) to --undo-out, as the aws
// cli takes a change batch, and notes the command that applies it. A run that
// changes nothing at the split names leaves the file as it is, so a rerun of
// an applied sync never replaces the undo of the first run.
func (self *route53Reconciliation) writeUndo(domain *dnsDomain, input dnsPlanInput) error {
	if input.UndoOut == "" {
		return nil
	}
	changes := self.undoChanges()
	if len(changes) == 0 {
		domain.Notes = append(domain.Notes, fmt.Sprintf("--undo-out: no changes at the names --country=%s splits, %s left as it is", input.OnlyCountry, input.UndoOut))
		return nil
	}
	batchJson, err := route53ChangeBatchJson(fmt.Sprintf("undo of warpctl dns sync %s --country=%s", input.Env, input.OnlyCountry), changes)
	if err != nil {
		return err
	}
	if err := os.WriteFile(input.UndoOut, batchJson, 0644); err != nil {
		return fmt.Errorf("--undo-out: %w", err)
	}
	domain.Notes = append(domain.Notes, fmt.Sprintf("undo (%d changes): aws route53 change-resource-record-sets --hosted-zone-id %s --change-batch file://%s", len(changes), self.zoneId, input.UndoOut))
	return nil
}

// A change batch as json, in the form the aws cli takes (`aws route53
// change-resource-record-sets --change-batch file://...`): each set with the
// fields the api calls send, and nothing unset.
func route53ChangeBatchJson(comment string, changes []types.Change) ([]byte, error) {
	type geoLocation struct {
		ContinentCode   string `json:",omitempty"`
		CountryCode     string `json:",omitempty"`
		SubdivisionCode string `json:",omitempty"`
	}
	type aliasTarget struct {
		HostedZoneId         string
		DNSName              string
		EvaluateTargetHealth bool
	}
	type resourceRecord struct {
		Value string
	}
	type resourceRecordSet struct {
		Name             string
		Type             string
		SetIdentifier    string           `json:",omitempty"`
		Weight           *int64           `json:",omitempty"`
		MultiValueAnswer *bool            `json:",omitempty"`
		GeoLocation      *geoLocation     `json:",omitempty"`
		TTL              *int64           `json:",omitempty"`
		ResourceRecords  []resourceRecord `json:",omitempty"`
		AliasTarget      *aliasTarget     `json:",omitempty"`
		HealthCheckId    string           `json:",omitempty"`
	}
	type change struct {
		Action            string
		ResourceRecordSet resourceRecordSet
	}
	batch := struct {
		Comment string
		Changes []change
	}{Comment: comment, Changes: []change{}}
	for _, c := range changes {
		set := c.ResourceRecordSet
		// what route53RecordSet renders, and no more
		if set.AZAffinity != nil || set.CidrRoutingConfig != nil || set.Failover != "" || set.GeoProximityLocation != nil || set.Region != "" || set.TrafficPolicyInstanceId != nil {
			return nil, fmt.Errorf("%s %s: a routing policy the change batch json does not carry", aws.ToString(set.Name), set.Type)
		}
		jsonSet := resourceRecordSet{
			Name:             aws.ToString(set.Name),
			Type:             string(set.Type),
			SetIdentifier:    aws.ToString(set.SetIdentifier),
			Weight:           set.Weight,
			MultiValueAnswer: set.MultiValueAnswer,
			TTL:              set.TTL,
			HealthCheckId:    aws.ToString(set.HealthCheckId),
		}
		if set.GeoLocation != nil {
			jsonSet.GeoLocation = &geoLocation{
				ContinentCode:   aws.ToString(set.GeoLocation.ContinentCode),
				CountryCode:     aws.ToString(set.GeoLocation.CountryCode),
				SubdivisionCode: aws.ToString(set.GeoLocation.SubdivisionCode),
			}
		}
		for _, record := range set.ResourceRecords {
			jsonSet.ResourceRecords = append(jsonSet.ResourceRecords, resourceRecord{Value: aws.ToString(record.Value)})
		}
		if set.AliasTarget != nil {
			jsonSet.AliasTarget = &aliasTarget{
				HostedZoneId:         aws.ToString(set.AliasTarget.HostedZoneId),
				DNSName:              aws.ToString(set.AliasTarget.DNSName),
				EvaluateTargetHealth: set.AliasTarget.EvaluateTargetHealth,
			}
		}
		batch.Changes = append(batch.Changes, change{Action: string(c.Action), ResourceRecordSet: jsonSet})
	}
	batchJson, err := json.MarshalIndent(batch, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(batchJson, '\n'), nil
}

// route53Same reports whether an observed set already matches a desired one,
// including the health check it references.
func route53Same(observed *route53Rrset, desired *route53Rrset, reuseChecks map[string]string) bool {
	if observed.AliasTarget != desired.AliasTarget || observed.Weight != desired.Weight {
		return false
	}
	if observed.MultiValue != desired.MultiValue || observed.GeoLocation != desired.GeoLocation {
		return false
	}
	observedValues := observed.Values
	if observed.Type == route53TypeHttps {
		// in one spelling, as the desired values are
		observedValues = []string{}
		for _, value := range observed.Values {
			observedValues = append(observedValues, route53NormalizeHttpsValue(value))
		}
		sort.Strings(observedValues)
	}
	if desired.AliasTarget == "" && (observed.Ttl != desired.Ttl || !stringsEqual(observedValues, desired.Values)) {
		return false
	}
	wantCheck := ""
	if desired.HealthCheck != nil {
		id, ok := reuseChecks[desired.HealthCheck.key()]
		if !ok {
			// the check does not exist yet, so the set has to be written
			return false
		}
		wantCheck = id
	}
	return observed.HealthCheckId == wantCheck
}

func (self *route53Provider) Plan(domain *dnsDomain, input dnsPlanInput) ([]dnsChange, error) {
	reconciliation, err := self.reconcile(domain, input)
	if err != nil {
		return nil, err
	}
	if err := reconciliation.writeUndo(domain, input); err != nil {
		return nil, err
	}
	return reconciliation.changes, nil
}

func (self *route53Provider) Apply(domain *dnsDomain, input dnsPlanInput) ([]dnsChange, error) {
	reconciliation, err := self.reconcile(domain, input)
	if err != nil {
		return nil, err
	}
	// the undo before any change, so a run that fails partway leaves it too
	if err := reconciliation.writeUndo(domain, input); err != nil {
		return nil, err
	}
	// health checks first, so the sets can reference them
	for _, config := range reconciliation.createChecks {
		out, err := self.api.CreateHealthCheck(self.ctx, &route53.CreateHealthCheckInput{
			CallerReference: aws.String(fmt.Sprintf("warp-%s-%d", config.Name, time.Now().UnixNano())),
			HealthCheckConfig: &types.HealthCheckConfig{
				Type:                     config.Type,
				IPAddress:                aws.String(config.Address),
				Port:                     aws.Int32(config.Port),
				ResourcePath:             aws.String(config.Path),
				FullyQualifiedDomainName: aws.String(config.Host),
				EnableSNI:                aws.Bool(config.EnableSni),
				RequestInterval:          aws.Int32(route53HealthCheckInterval),
				FailureThreshold:         aws.Int32(route53HealthCheckThreshold),
			},
		})
		if err != nil {
			return nil, fmt.Errorf("route53 create %s: %w", config, err)
		}
		id := aws.ToString(out.HealthCheck.Id)
		reconciliation.reuseChecks[config.key()] = id
		if _, err := self.api.ChangeTagsForResource(self.ctx, &route53.ChangeTagsForResourceInput{
			ResourceType: types.TagResourceTypeHealthcheck,
			ResourceId:   aws.String(id),
			AddTags: []types.Tag{
				{Key: aws.String("Name"), Value: aws.String(config.Name)},
				{Key: aws.String(route53OwnerTag), Value: aws.String(input.Env)},
			},
		}); err != nil {
			return nil, fmt.Errorf("route53 tag health check %s: %w", id, err)
		}
	}
	// route53 refuses an alias to a record the same batch creates ("Tried
	// to create an alias that targets ... but that target was not found":
	// the first `--host` publish of an edge's proxy names, whose wildcard
	// aliases the new name, 2026-11-30). The changes go in passes: the
	// deletes, aliases first, and every set but an alias to a target this
	// run creates; then, once the pass is INSYNC, the aliases to the
	// targets it created, and so on. With no such alias, one pass, as
	// before.
	passes := route53UpsertPasses(reconciliation.upserts, reconciliation.kept)
	if len(passes) == 0 {
		passes = [][]*route53Rrset{nil}
	}
	for i, pass := range passes {
		changes := []types.Change{}
		if i == 0 {
			for _, rrset := range route53DeleteOrder(reconciliation.deletes) {
				changes = append(changes, types.Change{Action: types.ChangeActionDelete, ResourceRecordSet: route53RecordSet(rrset, reconciliation.zoneId, reconciliation.reuseChecks)})
			}
		}
		for _, rrset := range pass {
			changes = append(changes, types.Change{Action: types.ChangeActionUpsert, ResourceRecordSet: route53RecordSet(rrset, reconciliation.zoneId, reconciliation.reuseChecks)})
		}
		changeIds, err := self.changeRecordSets(reconciliation.zoneId, input.Env, changes)
		if err != nil {
			return nil, err
		}
		if i < len(passes)-1 {
			if err := self.waitInsync(changeIds); err != nil {
				return nil, err
			}
		}
	}
	for _, check := range reconciliation.deleteChecks {
		if _, err := self.api.DeleteHealthCheck(self.ctx, &route53.DeleteHealthCheckInput{HealthCheckId: aws.String(check.Id)}); err != nil {
			// a check another zone's set still references (the primary
			// domain has not been synced yet) goes on the next run
			var inUse *types.HealthCheckInUse
			if errors.As(err, &inUse) {
				domain.Notes = append(domain.Notes, fmt.Sprintf("health check %s is still referenced by another record set; left for the next sync", check.Id))
				continue
			}
			return nil, fmt.Errorf("route53 delete health check %s: %w", check.Id, err)
		}
	}
	return reconciliation.changes, nil
}

// changeRecordSets sends the changes in batches of route53ChangeBatchSize, in
// order, and returns the change ids route53 gave the batches.
func (self *route53Provider) changeRecordSets(zoneId string, env string, changes []types.Change) ([]string, error) {
	changeIds := []string{}
	for start := 0; start < len(changes); start += route53ChangeBatchSize {
		end := start + route53ChangeBatchSize
		if len(changes) < end {
			end = len(changes)
		}
		out, err := self.api.ChangeResourceRecordSets(self.ctx, &route53.ChangeResourceRecordSetsInput{
			HostedZoneId: aws.String(zoneId),
			ChangeBatch:  &types.ChangeBatch{Comment: aws.String("warpctl dns sync " + env), Changes: changes[start:end]},
		})
		if err != nil {
			return nil, fmt.Errorf("route53 change record sets: %w", err)
		}
		if out != nil && out.ChangeInfo != nil && out.ChangeInfo.Id != nil {
			changeIds = append(changeIds, aws.ToString(out.ChangeInfo.Id))
		}
	}
	return changeIds, nil
}

// waitInsync waits until route53 reports every change INSYNC, for at most
// route53InsyncTimeout in all.
func (self *route53Provider) waitInsync(changeIds []string) error {
	waiter := route53.NewResourceRecordSetsChangedWaiter(self.api, func(o *route53.ResourceRecordSetsChangedWaiterOptions) {
		o.MinDelay = route53InsyncMinDelay
		o.MaxDelay = route53InsyncMaxDelay
	})
	deadline := time.Now().Add(route53InsyncTimeout)
	for _, changeId := range changeIds {
		if err := waiter.Wait(self.ctx, &route53.GetChangeInput{Id: aws.String(changeId)}, time.Until(deadline)); err != nil {
			return fmt.Errorf("route53 change %s not INSYNC: %w", changeId, err)
		}
	}
	return nil
}

// route53UpsertPasses orders the upserts into passes route53 accepts: an
// alias to a target (name and type) that is not kept (see
// route53Reconciliation) and that this run writes goes in the pass after the
// last one that writes the target. Every other set goes in the first pass,
// and a chain of new aliases takes one pass per link. Aliases that only
// target each other (a cycle, which the derivation never produces) go
// together in a last pass, for route53 to judge.
func route53UpsertPasses(upserts []*route53Rrset, kept map[string]bool) [][]*route53Rrset {
	unwritten := map[string]int{}
	for _, rrset := range upserts {
		unwritten[rrset.Name+"|"+rrset.Type]++
	}
	passes := [][]*route53Rrset{}
	pending := upserts
	for len(pending) > 0 {
		pass := []*route53Rrset{}
		rest := []*route53Rrset{}
		for _, rrset := range pending {
			target := rrset.AliasTarget + "|" + rrset.Type
			if rrset.AliasTarget != "" && !kept[target] && 0 < unwritten[target] {
				rest = append(rest, rrset)
			} else {
				pass = append(pass, rrset)
			}
		}
		if len(pass) == 0 {
			pass, rest = rest, nil
		}
		for _, rrset := range pass {
			unwritten[rrset.Name+"|"+rrset.Type]--
		}
		passes = append(passes, pass)
		pending = rest
	}
	return passes
}

// route53DeleteOrder puts alias deletes before the others, keeping their
// order, so a delete split across batches never removes an alias's target
// before the alias.
func route53DeleteOrder(deletes []*route53Rrset) []*route53Rrset {
	ordered := []*route53Rrset{}
	for _, rrset := range deletes {
		if rrset.AliasTarget != "" {
			ordered = append(ordered, rrset)
		}
	}
	for _, rrset := range deletes {
		if rrset.AliasTarget == "" {
			ordered = append(ordered, rrset)
		}
	}
	return ordered
}

// route53RecordSet renders a normalized set for a change batch: an observed
// set exactly as route53 holds it (a delete must name it so), a desired one as
// the sync writes it.
func route53RecordSet(rrset *route53Rrset, zoneId string, checks map[string]string) *types.ResourceRecordSet {
	set := &types.ResourceRecordSet{Name: aws.String(rrset.Name + "."), Type: types.RRType(rrset.Type)}
	if rrset.SetId != "" {
		set.SetIdentifier = aws.String(rrset.SetId)
		// one routing policy per set: a multivalue or geolocation set takes
		// no weight
		switch {
		case rrset.MultiValue:
			set.MultiValueAnswer = aws.Bool(true)
		case rrset.GeoLocation != "":
			set.GeoLocation = route53GeoLocation(rrset.GeoLocation)
		default:
			set.Weight = aws.Int64(rrset.Weight)
		}
	}
	if rrset.AliasTarget != "" {
		aliasZoneId := zoneId
		if rrset.AliasZoneId != "" {
			aliasZoneId = rrset.AliasZoneId
		}
		set.AliasTarget = &types.AliasTarget{HostedZoneId: aws.String(aliasZoneId), DNSName: aws.String(rrset.AliasTarget + "."), EvaluateTargetHealth: rrset.EvaluateTargetHealth}
	} else {
		set.TTL = aws.Int64(rrset.Ttl)
		for _, value := range rrset.Values {
			set.ResourceRecords = append(set.ResourceRecords, types.ResourceRecord{Value: aws.String(value)})
		}
	}
	switch {
	case rrset.HealthCheck != nil:
		if id, ok := checks[rrset.HealthCheck.key()]; ok {
			set.HealthCheckId = aws.String(id)
		}
	case rrset.HealthCheckId != "":
		set.HealthCheckId = aws.String(rrset.HealthCheckId)
	}
	return set
}
