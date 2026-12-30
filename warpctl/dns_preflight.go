package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/warp/yamlerror"
)

// The preflight of `warpctl dns plan|sync`: a sync publishes an lb address
// that no zone holds yet only once every lb host holds a services.yml whose
// head version lists the address among its lb interfaces.
//
// Each host's services read the host's own copy of the vault's services.yml
// (/srv/warp/<env>/vault/services.yml), which the vault delivery (xops)
// installs apart from DNS: the taskworker's dns watch takes the lb interface
// addresses it lists as the answers it expects, and connect places clients on
// the edges it lists. A sync reads the controller's vault. On 2026-12-17 a
// sync published a new edge from the controller's vault, which named it,
// while every other edge still held a copy from before it: their dns watch
// flagged the new edge's addresses as outside the lb's, and their connect
// knew nothing of it until the file was delivered hours later.
//
// The preflight reads only each host's file metadata, never its bytes: its
// sha1, owner and mode (an ansible stat through the xops inventory, which
// carries the hosts' sudo). It resolves each sha1 to the controller's
// services.yml, or to the revision of the vault's history that held those
// bytes, and parses the lb addresses of that copy here. A host it cannot
// read, one that holds no file, or one whose file is no revision of the
// vault refuses the sync too: nothing shows it would know the address. A run
// that publishes no new address (a weight change, a removal) reads no host.
// `dns plan` runs the same preflight and prints what a sync would do.

// What the preflight reads of one host's services.yml: never its bytes.
type dnsEdgeServicesFile struct {
	// why the host could not be read, empty when it was
	Err    string
	Exists bool
	// lower case hex
	Sha1  string
	Owner string
	Group string
	// octal, as stat prints it (0600)
	Mode string
}

// A services.yml the vault holds or has held, by its sha1.
type dnsVaultServices struct {
	// where the bytes come from: the controller's checkout or a revision
	Rev  string
	Data []byte
}

// How the preflight reads the edges and the vault.
type dnsEdgeVaults interface {
	// The services.yml each lb host holds, by the host's name in
	// services.yml. A host the read did not reach has Err set.
	ServicesFiles(hosts []string) (map[string]dnsEdgeServicesFile, error)
	// The vault's services.yml with each of the sha1s, from the
	// controller's checkout and the vault's history. A sha1 missing from
	// the result is no services.yml of the vault.
	VaultServices(sha1s []string) (map[string]dnsVaultServices, error)
	// The command that delivers the controller's services.yml to the hosts,
	// with the owner and mode the hosts' copies have.
	DeliverCommand(hosts []string, file dnsEdgeServicesFile) string
}

// The lb interface addresses of a services.yml's head version (versions[0]),
// as the hosts' services read them (server ParseServicesLbInventory, the dns
// watch's expected answers), each in its canonical form.
func dnsServicesLbAddresses(data []byte) (map[string]bool, error) {
	var document struct {
		Versions []struct {
			Lb *struct {
				Interfaces map[string]map[string]*struct {
					Ipv4 string `yaml:"ipv4"`
					Ipv6 string `yaml:"ipv6"`
				} `yaml:"interfaces"`
			} `yaml:"lb"`
		} `yaml:"versions"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, yamlerror.Decode("services.yml", data, &document, err)
	}
	if len(document.Versions) == 0 {
		return nil, fmt.Errorf("no versions")
	}
	addresses := map[string]bool{}
	if document.Versions[0].Lb == nil {
		return addresses, nil
	}
	for _, interfaces := range document.Versions[0].Lb.Interfaces {
		for _, block := range interfaces {
			if block == nil {
				continue
			}
			for _, address := range []string{block.Ipv4, block.Ipv6} {
				if address = strings.TrimSpace(address); address != "" {
					addresses[dnsCanonicalAddress(address)] = true
				}
			}
		}
	}
	return addresses, nil
}

// An address in one spelling, so an AAAA value route53 returns compares
// equal to the services.yml one; anything that does not parse as itself.
func dnsCanonicalAddress(address string) string {
	if parsed, err := netip.ParseAddr(strings.TrimSpace(address)); err == nil {
		return parsed.String()
	}
	return strings.TrimSpace(address)
}

// The addresses a run's changes publish that their zones hold in no address
// record, sorted, each once.
func dnsPublishedAddresses(changes []dnsChange) []string {
	seen := map[string]bool{}
	addresses := []string{}
	for _, change := range changes {
		for _, address := range change.Publishes {
			if !seen[address] {
				seen[address] = true
				addresses = append(addresses, address)
			}
		}
	}
	sort.Strings(addresses)
	return addresses
}

// The outcome of a preflight: a line per host, and the hosts that refuse.
type dnsPreflightResult struct {
	Addresses []string
	Lines     []string
	Stale     []string
	Deliver   string
}

func (self *dnsPreflightResult) Refused() bool {
	return 0 < len(self.Stale)
}

// The refusal: which hosts lack the addresses, and how to deliver.
func (self *dnsPreflightResult) Error() string {
	return fmt.Sprintf(
		"refusing to publish %d lb address(es) no zone holds yet (%s) before every lb host holds a services.yml that lists them; %d host(s) do not: %s. Deliver the controller's services.yml to them first, --check before the copy:\n  %s\nthen run it without --check and sync again",
		len(self.Addresses), strings.Join(self.Addresses, " "), len(self.Stale), strings.Join(self.Stale, ", "), self.Deliver,
	)
}

// dnsPreflight checks that every host holds a services.yml whose head
// version lists every address.
func dnsPreflight(edges dnsEdgeVaults, hosts []string, addresses []string) (*dnsPreflightResult, error) {
	result := &dnsPreflightResult{Addresses: addresses}
	files, err := edges.ServicesFiles(hosts)
	if err != nil {
		return nil, err
	}
	sha1s := []string{}
	for _, host := range hosts {
		if file, ok := files[host]; ok && file.Err == "" && file.Exists && file.Sha1 != "" {
			sha1s = append(sha1s, file.Sha1)
		}
	}
	vaultServices, err := edges.VaultServices(sha1s)
	if err != nil {
		return nil, err
	}
	// the owner and mode a delivery keeps: the hosts' own, the most common
	// spelling when they differ
	modeCounts := map[dnsEdgeServicesFile]int{}
	for _, host := range hosts {
		file, ok := files[host]
		refuse := func(reason string) {
			result.Lines = append(result.Lines, fmt.Sprintf("%s: %s", host, reason))
			result.Stale = append(result.Stale, host)
		}
		switch {
		case !ok:
			refuse("not read")
			continue
		case file.Err != "":
			refuse("not read: " + file.Err)
			continue
		case !file.Exists:
			refuse("holds no services.yml")
			continue
		}
		modeCounts[dnsEdgeServicesFile{Owner: file.Owner, Group: file.Group, Mode: file.Mode}]++
		vault, ok := vaultServices[file.Sha1]
		if !ok {
			refuse(fmt.Sprintf("holds a services.yml (sha1 %s) that is no revision of the vault's", dnsShortSha1(file.Sha1)))
			continue
		}
		lbAddresses, err := dnsServicesLbAddresses(vault.Data)
		if err != nil {
			refuse(fmt.Sprintf("holds the services.yml of %s, which does not parse: %s", vault.Rev, err))
			continue
		}
		missing := []string{}
		for _, address := range addresses {
			if !lbAddresses[dnsCanonicalAddress(address)] {
				missing = append(missing, address)
			}
		}
		if 0 < len(missing) {
			refuse(fmt.Sprintf("holds the services.yml of %s, whose lb interfaces lack %s", vault.Rev, strings.Join(missing, " ")))
			continue
		}
		result.Lines = append(result.Lines, fmt.Sprintf("%s: holds the services.yml of %s, which lists them", host, vault.Rev))
	}
	if result.Refused() {
		deliverFile := dnsEdgeServicesFile{Owner: "root", Group: "root", Mode: "0600"}
		bestCount := 0
		key := func(file dnsEdgeServicesFile) string {
			return file.Owner + ":" + file.Group + " " + file.Mode
		}
		for file, count := range modeCounts {
			if bestCount < count || (count == bestCount && key(file) < key(deliverFile)) {
				deliverFile, bestCount = file, count
			}
		}
		result.Deliver = edges.DeliverCommand(result.Stale, deliverFile)
	}
	return result, nil
}

func dnsShortSha1(sha1 string) string {
	if 12 < len(sha1) {
		return sha1[:12]
	}
	return sha1
}

func dnsSha1(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

// dnsAnsibleEdgeVaults reads the hosts through the xops ansible inventory of
// the env (<WARP_HOME>/xops/<env>/ansible) and the vault through the
// controller's checkout and its git history.
type dnsAnsibleEdgeVaults struct {
	env    string
	domain string
	// the xops ansible directory of the env, with inventory.yml
	ansibleDir string
	// the controller's services.yml
	vaultFile string
	// where the hosts keep theirs
	remoteFile string
}

func newDnsAnsibleEdgeVaults(env string, domain string, warpHome string, vaultHome string) (*dnsAnsibleEdgeVaults, error) {
	ansibleDir := filepath.Join(warpHome, "xops", env, "ansible")
	if _, err := os.Stat(filepath.Join(ansibleDir, "inventory.yml")); err != nil {
		return nil, fmt.Errorf("the dns preflight reads each lb host's services.yml through the xops inventory, and %s has none: %w", ansibleDir, err)
	}
	vaultFile := filepath.Join(vaultHome, env, "services.yml")
	if _, err := os.Stat(vaultFile); err != nil {
		vaultFile = filepath.Join(vaultHome, "services.yml")
	}
	return &dnsAnsibleEdgeVaults{
		env:        env,
		domain:     domain,
		ansibleDir: ansibleDir,
		vaultFile:  vaultFile,
		remoteFile: fmt.Sprintf("/srv/warp/%s/vault/services.yml", env),
	}, nil
}

// The host's name in the inventory: its services.yml name without the
// primary domain.
func (self *dnsAnsibleEdgeVaults) inventoryHost(host string) string {
	return strings.TrimSuffix(host, "."+self.domain)
}

func (self *dnsAnsibleEdgeVaults) ServicesFiles(hosts []string) (map[string]dnsEdgeServicesFile, error) {
	if len(hosts) == 0 {
		return map[string]dnsEdgeServicesFile{}, nil
	}
	byInventoryHost := map[string]string{}
	inventoryHosts := []string{}
	for _, host := range hosts {
		inventoryHost := self.inventoryHost(host)
		byInventoryHost[inventoryHost] = host
		inventoryHosts = append(inventoryHosts, inventoryHost)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(
		ctx, "ansible", strings.Join(inventoryHosts, ":"),
		"-i", "inventory.yml", "-b", "-f", "8", "-o",
		"-m", "ansible.builtin.stat",
		"-a", fmt.Sprintf("path=%s checksum_algorithm=sha1 get_mime=false get_attributes=false", self.remoteFile),
	)
	cmd.Dir = self.ansibleDir
	cmd.Env = append(os.Environ(), "ANSIBLE_LOOKUP_PLUGINS="+filepath.Join(self.ansibleDir, "lookup_plugins"), "ANSIBLE_NOCOLOR=1")
	if os.Getenv("ANSIBLE_TIMEOUT") == "" {
		cmd.Env = append(cmd.Env, "ANSIBLE_TIMEOUT=90")
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// a host that fails exits non-zero; each host's line says what happened
	runErr := cmd.Run()
	files := dnsParseAnsibleStat(stdout.Bytes(), byInventoryHost)
	for _, host := range hosts {
		if _, ok := files[host]; ok {
			continue
		}
		reason := "no result from ansible"
		if runErr != nil {
			reason = fmt.Sprintf("no result from ansible (%s)", runErr)
		}
		if warning := dnsFirstLine(stderr.String()); warning != "" {
			reason += ": " + warning
		}
		files[host] = dnsEdgeServicesFile{Err: reason}
	}
	return files, nil
}

func dnsFirstLine(text string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	return strings.TrimSpace(line)
}

// The hosts' files from ansible's one line output of a stat (-o): `<host> |
// SUCCESS => {json}` per host read, `<host> | UNREACHABLE!: ...` or `<host>
// | FAILED! => {json}` per host not. A stat result carries the file's
// metadata only.
func dnsParseAnsibleStat(output []byte, byInventoryHost map[string]string) map[string]dnsEdgeServicesFile {
	files := map[string]dnsEdgeServicesFile{}
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		inventoryHost, rest, ok := strings.Cut(scanner.Text(), " | ")
		if !ok {
			continue
		}
		host, ok := byInventoryHost[strings.TrimSpace(inventoryHost)]
		if !ok {
			continue
		}
		status, payload := rest, ""
		if i := strings.Index(rest, " => "); 0 <= i {
			status, payload = rest[:i], rest[i+len(" => "):]
		} else if i := strings.Index(rest, ": "); 0 <= i {
			status, payload = rest[:i], rest[i+len(": "):]
		}
		status = strings.TrimSpace(status)
		if status != "SUCCESS" && status != "CHANGED" {
			// the status and ansible's message, one line of it
			reason := status
			var failed struct {
				Msg string `json:"msg"`
			}
			if json.Unmarshal([]byte(payload), &failed) == nil {
				if failed.Msg != "" {
					reason += ": " + dnsFirstLine(failed.Msg)
				}
			} else if payload != "" {
				reason += ": " + dnsFirstLine(payload)
			}
			if 200 < len(reason) {
				reason = reason[:200] + "..."
			}
			files[host] = dnsEdgeServicesFile{Err: reason}
			continue
		}
		var result struct {
			Stat struct {
				Exists   bool   `json:"exists"`
				Checksum string `json:"checksum"`
				PwName   string `json:"pw_name"`
				GrName   string `json:"gr_name"`
				Mode     string `json:"mode"`
			} `json:"stat"`
		}
		if err := json.Unmarshal([]byte(payload), &result); err != nil {
			files[host] = dnsEdgeServicesFile{Err: fmt.Sprintf("unreadable stat result: %s", err)}
			continue
		}
		if result.Stat.Exists && result.Stat.Checksum == "" {
			files[host] = dnsEdgeServicesFile{Err: "the stat returned no checksum"}
			continue
		}
		files[host] = dnsEdgeServicesFile{
			Exists: result.Stat.Exists,
			Sha1:   strings.ToLower(result.Stat.Checksum),
			Owner:  result.Stat.PwName,
			Group:  result.Stat.GrName,
			Mode:   result.Stat.Mode,
		}
	}
	return files
}

func (self *dnsAnsibleEdgeVaults) VaultServices(sha1s []string) (map[string]dnsVaultServices, error) {
	return dnsVaultServicesFromGit(self.vaultFile, sha1s)
}

// The services.yml with each sha1: the controller's file, else the revision
// of its git history that held those bytes, newest first. git cat-file
// --filters smudges each revision as the checkout does (git-crypt), so its
// bytes hash as a delivered copy does.
func dnsVaultServicesFromGit(vaultFile string, sha1s []string) (map[string]dnsVaultServices, error) {
	found := map[string]dnsVaultServices{}
	wanted := map[string]bool{}
	for _, sha1 := range sha1s {
		wanted[sha1] = true
	}
	data, err := os.ReadFile(vaultFile)
	if err != nil {
		return nil, err
	}
	if sha1 := dnsSha1(data); wanted[sha1] {
		found[sha1] = dnsVaultServices{Rev: "the controller's vault", Data: data}
		delete(wanted, sha1)
	}
	if len(wanted) == 0 {
		return found, nil
	}
	git := func(dir string, args ...string) ([]byte, error) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, dnsFirstLine(stderr.String()))
		}
		return out, nil
	}
	top, err := git(filepath.Dir(vaultFile), "rev-parse", "--show-toplevel")
	if err != nil {
		// not a checkout: the controller's file is the one revision
		return found, nil
	}
	root := strings.TrimSpace(string(top))
	absolute, err := filepath.EvalSymlinks(vaultFile)
	if err != nil {
		return nil, err
	}
	if resolvedRoot, err := filepath.EvalSymlinks(root); err == nil {
		root = resolvedRoot
	}
	path, err := filepath.Rel(root, absolute)
	if err != nil {
		return nil, err
	}
	path = filepath.ToSlash(path)
	revs, err := git(root, "log", "--format=%H", "--", path)
	if err != nil {
		return nil, err
	}
	for _, rev := range strings.Fields(string(revs)) {
		data, err := git(root, "cat-file", "--filters", rev+":"+path)
		if err != nil {
			// a revision that deleted the file
			continue
		}
		if sha1 := dnsSha1(data); wanted[sha1] {
			found[sha1] = dnsVaultServices{Rev: "vault " + rev[:min(len(rev), 9)], Data: data}
			delete(wanted, sha1)
			if len(wanted) == 0 {
				break
			}
		}
	}
	return found, nil
}

// The single-file delivery (xops): an ad-hoc copy of the controller's
// services.yml to the hosts, keeping their owner and mode, never --diff,
// which would print the file.
func (self *dnsAnsibleEdgeVaults) DeliverCommand(hosts []string, file dnsEdgeServicesFile) string {
	inventoryHosts := []string{}
	for _, host := range hosts {
		inventoryHosts = append(inventoryHosts, self.inventoryHost(host))
	}
	return fmt.Sprintf(
		"cd %s && ANSIBLE_LOOKUP_PLUGINS=$PWD/lookup_plugins ANSIBLE_TIMEOUT=90 ansible '%s' -i inventory.yml -b -f 3 -m ansible.builtin.copy -a 'src=%s dest=%s owner=%s group=%s mode=%s' --check",
		self.ansibleDir, strings.Join(inventoryHosts, ":"), self.vaultFile, self.remoteFile, file.Owner, file.Group, file.Mode,
	)
}
