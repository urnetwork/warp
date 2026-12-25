package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
)

// The names that are never proxied through cloudflare. Each is served from the
// lb fronts under its own certificate, so no sync creates or keeps a proxied
// record of one: its records are unproxied, a proxied record found at one is
// set unproxied, with a note, even when the derivation does not produce the
// name or lists it as unmanaged, and an alias of one carries its target's
// addresses rather than a cname, whose answer would be its target's, proxied
// or not.
var cloudflareNeverProxiedNames = []string{
	// sidecar's key origin (sidecar DESIGN.md §19.5, W10)
	"sidecar.ur.io",
}

func cloudflareNeverProxied(name string) bool {
	return slices.Contains(cloudflareNeverProxiedNames, strings.ToLower(name))
}

// cloudflareProvider reconciles a cloudflare zone through the v4 api. A
// cloudflare record is one address (or one cname) per record, without
// weights or health checks: the lb set becomes round robin, and a single
// family alias becomes the target's addresses of that family.
//
// The HTTPS record of a dns ech_names name is owned like the route53 one: a
// sync writes the one the derivation produces at a name it derives and
// removes any other HTTPS record there, rewriting one in place when only its
// value changes. A proxied name never carries one: cloudflare answers its
// own HTTPS record for a proxied name, with its own ECH configs, and the
// sync never changes a name's proxy flag, so the name is noted and keeps no
// HTTPS record until it is set DNS only.
type cloudflareProvider struct {
	ctx     context.Context
	client  *http.Client
	baseUrl string
	token   string
}

const cloudflareApiUrl = "https://api.cloudflare.com/client/v4"

// cloudflareToken finds the api token: the CLOUDFLARE_API_TOKEN environment
// variable, else the first line of the token file.
func cloudflareToken(tokenFile string) (string, error) {
	if token := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN")); token != "" {
		return token, nil
	}
	if tokenFile == "" {
		return "", fmt.Errorf("no cloudflare token: set CLOUDFLARE_API_TOKEN or pass --cloudflare-token-file")
	}
	data, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", fmt.Errorf("cloudflare token file: %w", err)
	}
	token := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
	if token == "" {
		return "", fmt.Errorf("cloudflare token file %s is empty", tokenFile)
	}
	return token, nil
}

func newCloudflareProvider(ctx context.Context, token string) *cloudflareProvider {
	return &cloudflareProvider{ctx: ctx, client: http.DefaultClient, baseUrl: cloudflareApiUrl, token: token}
}

type cloudflareEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

func (self *cloudflareProvider) call(method string, path string, query url.Values, body any) (*cloudflareEnvelope, error) {
	requestUrl := self.baseUrl + path
	if len(query) > 0 {
		requestUrl += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(self.ctx, method, requestUrl, reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+self.token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("cloudflare %s %s: %w", method, path, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("cloudflare %s %s: %w", method, path, err)
	}
	envelope := &cloudflareEnvelope{}
	if err := json.Unmarshal(data, envelope); err != nil {
		return nil, fmt.Errorf("cloudflare %s %s: status %d: %s", method, path, response.StatusCode, strings.TrimSpace(string(data)))
	}
	if !envelope.Success {
		messages := []string{}
		for _, apiError := range envelope.Errors {
			messages = append(messages, fmt.Sprintf("%d %s", apiError.Code, apiError.Message))
		}
		return nil, fmt.Errorf("cloudflare %s %s: %s", method, path, strings.Join(messages, "; "))
	}
	return envelope, nil
}

func (self *cloudflareProvider) zoneId(domain string) (string, error) {
	envelope, err := self.call(http.MethodGet, "/zones", url.Values{"name": {domain}}, nil)
	if err != nil {
		return "", err
	}
	zones := []struct {
		Id   string `json:"id"`
		Name string `json:"name"`
	}{}
	if err := json.Unmarshal(envelope.Result, &zones); err != nil {
		return "", fmt.Errorf("cloudflare zones: %w", err)
	}
	for _, zone := range zones {
		if strings.ToLower(zone.Name) == domain {
			return zone.Id, nil
		}
	}
	return "", fmt.Errorf("cloudflare has no zone for %s", domain)
}

// cloudflareRecord is one record, desired or observed.
type cloudflareRecord struct {
	Id   string `json:"id,omitempty"`
	Type string `json:"type"`
	Name string `json:"name"`
	// an HTTPS record's value in route53NormalizeHttpsValue's spelling
	Content string `json:"content"`
	Ttl     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment,omitempty"`
	// an HTTPS record's fields, which the api writes it from
	Data *cloudflareHttpsData `json:"data,omitempty"`
}

// The fields of an HTTPS record in the v4 api: the priority, the target
// ("." for the owner name) and the SvcParams in presentation form.
type cloudflareHttpsData struct {
	Priority int    `json:"priority"`
	Target   string `json:"target"`
	Value    string `json:"value"`
}

// The record type of the ECH configs' record (dns ech_names).
const cloudflareTypeHttps = "HTTPS"

// The HTTPS record that publishes configList at name: the route53 record's
// value (route53HttpsEchValue), service mode at priority 1 for the owner
// name with the ech parameter alone.
func cloudflareHttpsEchRecord(name string, configList string, ttl int, comment string) *cloudflareRecord {
	return &cloudflareRecord{
		Type:    cloudflareTypeHttps,
		Name:    name,
		Content: route53HttpsEchValue(configList),
		Ttl:     ttl,
		Comment: comment,
		Data:    &cloudflareHttpsData{Priority: 1, Target: ".", Value: fmt.Sprintf(`ech="%s"`, configList)},
	}
}

// An observed HTTPS record's value in one spelling, as the desired one is:
// from its fields when the api gives them, else from its content.
func cloudflareObservedHttpsValue(record *cloudflareRecord) string {
	if record.Data != nil && (record.Data.Target != "" || record.Data.Value != "") {
		return route53NormalizeHttpsValue(strings.TrimSpace(fmt.Sprintf("%d %s %s", record.Data.Priority, record.Data.Target, record.Data.Value)))
	}
	return route53NormalizeHttpsValue(record.Content)
}

func (r *cloudflareRecord) key() string {
	if r.Type == cloudflareTypeHttps {
		// the ech list is base64, where case matters
		return r.Type + "|" + r.Name + "|" + r.Content
	}
	return r.Type + "|" + r.Name + "|" + strings.ToLower(r.Content)
}

// The body that writes the record: an HTTPS record by its fields, which
// cloudflare never proxies, any other by its content and proxy flag.
func (r *cloudflareRecord) body() map[string]any {
	body := map[string]any{"type": r.Type, "name": r.Name, "ttl": r.Ttl}
	if r.Comment != "" {
		body["comment"] = r.Comment
	}
	if r.Type == cloudflareTypeHttps && r.Data != nil {
		body["data"] = r.Data
		return body
	}
	body["content"] = r.Content
	body["proxied"] = r.Proxied
	return body
}

func (r *cloudflareRecord) String() string {
	proxied := ""
	if r.Proxied {
		proxied = " proxied"
	}
	return fmt.Sprintf("%s %s %s ttl=%d%s", r.Type, r.Name, r.Content, r.Ttl, proxied)
}

// cloudflareDesired renders the derived names of a domain as records.
func cloudflareDesired(domain *dnsDomain, input dnsPlanInput) []*cloudflareRecord {
	ttl := input.ServicesConfig.GetDnsTtl()
	comment := "warpctl dns " + input.Env
	records := []*cloudflareRecord{}
	addAddresses := func(name string, ipv4s []string, ipv6s []string) {
		for _, address := range sortedCopy(ipv4s) {
			records = append(records, &cloudflareRecord{Type: "A", Name: name, Content: address, Ttl: ttl, Comment: comment})
		}
		for _, address := range sortedCopy(ipv6s) {
			records = append(records, &cloudflareRecord{Type: "AAAA", Name: name, Content: address, Ttl: ttl, Comment: comment})
		}
	}
	for _, name := range domain.Names {
		switch name.Kind {
		case dnsAddresses:
			ipv4s, ipv6s := name.Ipv4, name.Ipv6
			if !name.HasIpv4 {
				ipv4s = nil
			}
			if !name.HasIpv6 {
				ipv6s = nil
			}
			addAddresses(name.Name, ipv4s, ipv6s)
		case dnsLbSet:
			ipv4s, ipv6s := []string{}, []string{}
			for _, member := range name.Members {
				ipv4s = append(ipv4s, member.Ipv4)
				if member.Ipv6 != "" {
					ipv6s = append(ipv6s, member.Ipv6)
				}
			}
			addAddresses(name.Name, ipv4s, ipv6s)
		case dnsAliasTo:
			if name.HasIpv4 && name.HasIpv6 && !cloudflareNeverProxied(name.Name) && !name.NeverProxied && name.Ech == "" {
				records = append(records, &cloudflareRecord{Type: "CNAME", Name: name.Name, Content: name.Target, Ttl: ttl, Comment: comment})
				continue
			}
			// a single family name cannot be a cname, a never proxied name
			// must not answer with a proxied target's addresses, and a name
			// with an HTTPS record cannot be a cname, which no other record
			// shares a name with: carry the target's addresses of the
			// name's families
			addAddresses(name.Name, name.Ipv4, name.Ipv6)
		}
		if name.Ech != "" {
			records = append(records, cloudflareHttpsEchRecord(name.Name, name.Ech, ttl, comment))
		}
	}
	return records
}

// The domain with no HTTPS record at the names given: the ech names that are
// proxied in the zone, rendered as they would be without one.
func dnsDomainWithoutEch(domain *dnsDomain, names map[string]bool) *dnsDomain {
	without := *domain
	without.Names = []*dnsName{}
	for _, name := range domain.Names {
		if names[name.Name] {
			unpublished := *name
			unpublished.Ech = ""
			name = &unpublished
		}
		without.Names = append(without.Names, name)
	}
	return &without
}

// observed reads the zone's address, alias and HTTPS records of the read names,
// and, of the names the dns block lists unproxied, those proxied in the zone
// today, read or not.
func (self *cloudflareProvider) observed(zoneId string, read map[string]bool, unproxied map[string]bool) ([]*cloudflareRecord, []string, error) {
	records := []*cloudflareRecord{}
	proxiedUnproxied := []string{}
	for page := 1; ; page++ {
		envelope, err := self.call(http.MethodGet, "/zones/"+zoneId+"/dns_records", url.Values{"per_page": {"100"}, "page": {fmt.Sprint(page)}}, nil)
		if err != nil {
			return nil, nil, err
		}
		pageRecords := []*cloudflareRecord{}
		if err := json.Unmarshal(envelope.Result, &pageRecords); err != nil {
			return nil, nil, fmt.Errorf("cloudflare records: %w", err)
		}
		for _, record := range pageRecords {
			record.Name = strings.ToLower(record.Name)
			switch record.Type {
			case "A", "AAAA", "CNAME":
			case cloudflareTypeHttps:
				record.Content = cloudflareObservedHttpsValue(record)
			default:
				continue
			}
			if record.Proxied && unproxied[record.Name] && !slices.Contains(proxiedUnproxied, record.Name) {
				proxiedUnproxied = append(proxiedUnproxied, record.Name)
			}
			if read[record.Name] {
				records = append(records, record)
			}
		}
		if envelope.ResultInfo.TotalPages <= page || len(pageRecords) == 0 {
			break
		}
	}
	sort.Strings(proxiedUnproxied)
	return records, proxiedUnproxied, nil
}

type cloudflareReconciliation struct {
	zoneId  string
	creates []*cloudflareRecord
	updates []*cloudflareRecord
	deletes []*cloudflareRecord
	changes []dnsChange
}

func (self *cloudflareProvider) reconcile(domain *dnsDomain, input dnsPlanInput) (*cloudflareReconciliation, error) {
	// the declared records (W11) publish on route53 alone until a cloudflare
	// domain needs one, so one here refuses the plan before any call
	for _, name := range domain.Names {
		if name.Kind == dnsRecordSet {
			return nil, fmt.Errorf("dns record %s is on cloudflare domain %s, and declared records publish on route53 alone", name.Name, domain.Domain)
		}
	}
	// with --names, only the records at those names
	render := func(domain *dnsDomain) []*cloudflareRecord {
		desired := []*cloudflareRecord{}
		for _, record := range cloudflareDesired(domain, input) {
			if input.selectsName(record.Name) {
				desired = append(desired, record)
			}
		}
		return desired
	}
	desired := render(domain)
	zoneId, err := self.zoneId(domain.Domain)
	if err != nil {
		return nil, err
	}
	managed := map[string]bool{}
	for _, record := range desired {
		managed[record.Name] = true
	}
	// the never proxied names of the zone are read even when not derived,
	// so a proxied one is found
	read := maps.Clone(managed)
	for _, name := range cloudflareNeverProxiedNames {
		if dnsUnderDomain(name, domain.Domain) && input.selectsName(name) {
			read[name] = true
		}
	}
	unproxied := map[string]bool{}
	for _, host := range input.ServicesConfig.DnsUnproxiedHosts() {
		if dnsUnderDomain(host, domain.Domain) {
			unproxied[host] = true
		}
	}
	observed, proxiedUnproxied, err := self.observed(zoneId, read, unproxied)
	if err != nil {
		return nil, err
	}
	// a proxy terminates the name's tls and could serve it other code, so a
	// name that must never be proxied (QD-012: the key origin) stops the plan
	// for a person to turn the proxy off, rather than being synced past
	if 0 < len(proxiedUnproxied) {
		return nil, fmt.Errorf("cloudflare domain %s proxies %s, which the dns block lists unproxied: turn the proxy off in cloudflare, then plan again", domain.Domain, strings.Join(proxiedUnproxied, ", "))
	}
	// the listed names, and the dns-only names the derivation produces
	neverProxiedNames := map[string]bool{}
	for _, name := range domain.Names {
		if name.NeverProxied {
			neverProxiedNames[name.Name] = true
		}
	}
	neverProxied := func(name string) bool {
		return cloudflareNeverProxied(name) || neverProxiedNames[name]
	}
	reconciliation := &cloudflareReconciliation{zoneId: zoneId}
	observedByKey := map[string]*cloudflareRecord{}
	// whether the name is proxied today: the sync never flips the proxy
	// setting of a name, and a new name starts unproxied. The never proxied
	// names are the exception: they never stay proxied
	proxiedNames := map[string]bool{}
	for _, record := range observed {
		observedByKey[record.key()] = record
		if record.Proxied {
			proxiedNames[record.Type+"|"+record.Name] = true
			if neverProxied(record.Name) {
				domain.Notes = append(domain.Notes, fmt.Sprintf("%s: never proxied, but its %s record is proxied: the sync leaves the name unproxied", record.Name, record.Type))
			}
		}
	}
	// an ech name that is proxied, and stays so, carries no HTTPS record:
	// cloudflare answers its own for a proxied name, with its own ECH
	// configs, and a browser that read ours would offer our config to
	// cloudflare's edge. It is rendered as it would be without one, so its
	// address records, a cname among them, keep their proxy flag.
	proxiedEchNames := map[string]bool{}
	for _, name := range domain.Names {
		if name.Ech == "" || !input.selectsName(name.Name) || neverProxied(name.Name) {
			continue
		}
		for _, recordType := range []string{"A", "AAAA", "CNAME"} {
			if proxiedNames[recordType+"|"+name.Name] {
				proxiedEchNames[name.Name] = true
			}
		}
		if proxiedEchNames[name.Name] {
			domain.Notes = append(domain.Notes, fmt.Sprintf("%s: proxied, and cloudflare answers its own HTTPS record for a proxied name: no HTTPS record (dns ech_names); set it DNS only to publish one", name.Name))
		}
	}
	if 0 < len(proxiedEchNames) {
		desired = render(dnsDomainWithoutEch(domain, proxiedEchNames))
	}
	for _, record := range desired {
		if proxiedNames[record.Type+"|"+record.Name] && !neverProxied(record.Name) {
			// a proxied record carries the automatic ttl
			record.Proxied = true
			record.Ttl = 1
		}
	}
	// every address the zone holds in an address record: a record created
	// with another publishes it for the first time
	zoneAddresses := map[string]bool{}
	for _, record := range observed {
		if record.Type == "A" || record.Type == "AAAA" {
			zoneAddresses[dnsCanonicalAddress(record.Content)] = true
		}
	}
	desiredByKey := map[string]bool{}
	for _, record := range desired {
		desiredByKey[record.key()] = true
	}
	// the HTTPS records at a name that no desired record matches: one is
	// rewritten in place when the name's desired HTTPS record differs, so the
	// name is never without one, and the rest are deleted
	staleHttps := map[string][]*cloudflareRecord{}
	for _, record := range observed {
		if record.Type == cloudflareTypeHttps && managed[record.Name] && !desiredByKey[record.key()] {
			staleHttps[record.Name] = append(staleHttps[record.Name], record)
		}
	}
	rewritten := map[*cloudflareRecord]bool{}
	for _, record := range desired {
		existing, ok := observedByKey[record.key()]
		if !ok && record.Type == cloudflareTypeHttps && 0 < len(staleHttps[record.Name]) {
			existing = staleHttps[record.Name][0]
			staleHttps[record.Name] = staleHttps[record.Name][1:]
			rewritten[existing] = true
			record.Id = existing.Id
			reconciliation.updates = append(reconciliation.updates, record)
			reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "~", What: cloudflareUpdateText(record, existing)})
			continue
		}
		if !ok {
			var publishes []string
			if address := dnsCanonicalAddress(record.Content); (record.Type == "A" || record.Type == "AAAA") && !zoneAddresses[address] {
				publishes = []string{address}
			}
			reconciliation.creates = append(reconciliation.creates, record)
			reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "+", What: record.String(), Publishes: publishes})
			continue
		}
		if existing.Ttl != record.Ttl || existing.Proxied != record.Proxied || existing.Comment != record.Comment {
			record.Id = existing.Id
			reconciliation.updates = append(reconciliation.updates, record)
			reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "~", What: cloudflareUpdateText(record, existing)})
		}
	}
	for _, record := range observed {
		if desiredByKey[record.key()] || rewritten[record] {
			continue
		}
		if !managed[record.Name] {
			// a never proxied name the derivation does not produce: kept as
			// it is, but unproxied
			if record.Proxied {
				unproxied := *record
				unproxied.Proxied = false
				reconciliation.updates = append(reconciliation.updates, &unproxied)
				reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "~", What: unproxied.String() + " (was " + record.String() + ")"})
			}
			continue
		}
		reconciliation.deletes = append(reconciliation.deletes, record)
		reconciliation.changes = append(reconciliation.changes, dnsChange{Op: "-", What: record.String()})
	}
	for _, name := range domain.Names {
		if name.Kind == dnsLbSet && input.selectsName(name.Name) {
			weighted := false
			for _, member := range name.Members {
				if member.Weight != name.Members[0].Weight {
					weighted = true
				}
			}
			if weighted {
				domain.Notes = append(domain.Notes, fmt.Sprintf("%s: cloudflare records carry no weight; the set is round robin", name.Name))
			}
		}
	}
	sort.Slice(reconciliation.changes, func(i int, j int) bool {
		return reconciliation.changes[i].What < reconciliation.changes[j].What
	})
	return reconciliation, nil
}

// The plan line of an update: the record, and the one it replaces with its
// comment when that changes, which the record lines leave out.
func cloudflareUpdateText(record *cloudflareRecord, existing *cloudflareRecord) string {
	was := existing.String()
	if existing.Comment != record.Comment {
		was += fmt.Sprintf(", comment %q", existing.Comment)
	}
	return record.String() + " (was " + was + ")"
}

func (self *cloudflareProvider) Plan(domain *dnsDomain, input dnsPlanInput) ([]dnsChange, error) {
	reconciliation, err := self.reconcile(domain, input)
	if err != nil {
		return nil, err
	}
	return reconciliation.changes, nil
}

func (self *cloudflareProvider) Apply(domain *dnsDomain, input dnsPlanInput) ([]dnsChange, error) {
	reconciliation, err := self.reconcile(domain, input)
	if err != nil {
		return nil, err
	}
	// deletes first: a cname cannot coexist with an address record
	for _, record := range reconciliation.deletes {
		if _, err := self.call(http.MethodDelete, "/zones/"+reconciliation.zoneId+"/dns_records/"+record.Id, nil, nil); err != nil {
			return nil, err
		}
	}
	for _, record := range reconciliation.updates {
		if _, err := self.call(http.MethodPut, "/zones/"+reconciliation.zoneId+"/dns_records/"+record.Id, nil, record.body()); err != nil {
			return nil, err
		}
	}
	for _, record := range reconciliation.creates {
		if _, err := self.call(http.MethodPost, "/zones/"+reconciliation.zoneId+"/dns_records", nil, record.body()); err != nil {
			return nil, err
		}
	}
	return reconciliation.changes, nil
}
