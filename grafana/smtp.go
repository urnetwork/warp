package main

// Grafana's email transport, grafana.ini [smtp], from the smtp section of the
// scoped vault grafana.yml (/srv/warp/secrets/grafana.yml). Without it Grafana
// sends no email: an email contact point accepts alerts and delivers none.
//
// On Main the transport is Amazon SES's SMTP interface, the SES account the
// support mail uses (owner, 2026-12-14: "SES SMTP"). The whole section lives
// in the vault, not only its credential, so turning the transport on, off or
// to another sender is a vault delivery and a grafana restart, with no config
// release:
//
//	smtp:
//	  enabled: true
//	  host: email-smtp.us-west-1.amazonaws.com
//	  port: 587
//	  user: <the SES SMTP user name>
//	  password: <the SES SMTP password>
//	  from_address: <an address of a verified SES identity>
//	  from_name: URnetwork Grafana
//	  startTLS_policy: MandatoryStartTLS
//
// enabled may be left out (the section turns the transport on) and only false
// turns it off. port defaults to 587 and startTLS_policy to MandatoryStartTLS,
// its only accepted value: the credential never crosses the network unless
// the server's certificate verified. from_name is optional (Grafana's default
// is "Grafana").
//
// The section is left out of grafana.ini, so Grafana starts without email as
// before, when the vault has no smtp section, when it says enabled: false, and
// when it is incomplete or invalid. Grafana is the monitoring path: a broken
// email setting must not stop it from starting. The log line says which
// fields are wrong and never prints a value of the section but the host,
// port and from address.

import (
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strconv"
	"strings"

	"github.com/urnetwork/warp"
)

const defaultSmtpPort = 587
const smtpStartTLSPolicy = "MandatoryStartTLS"

// The smtp section of the scoped vault grafana.yml. Only the secret document
// may carry it (mergeGrafanaConfig).
type SmtpConfig struct {
	// nil turns the transport on: the section's presence is the intent
	Enabled     *bool  `yaml:"enabled,omitempty"`
	Host        string `yaml:"host,omitempty"`
	Port        int    `yaml:"port,omitempty"`
	User        string `yaml:"user,omitempty"`
	Password    string `yaml:"password,omitempty"`
	FromAddress string `yaml:"from_address,omitempty"`
	FromName    string `yaml:"from_name,omitempty"`
	// Grafana's own key name
	StartTLSPolicy string `yaml:"startTLS_policy,omitempty"`
}

// A DNS host name: letters, digits and hyphens in dot-separated labels, with
// no scheme, port or space.
var smtpHostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// Grafana expands $__<provider>{...} and ${...} in every grafana.ini value
// after it reads the file (pkg/setting expanders), so such a value would not
// reach the SMTP server as written.
var grafanaIniExpansionPattern = regexp.MustCompile(`\$(__\w+)?\{`)

// validateSmtpConfig names every problem of an smtp section by its field,
// never by its value, so the error is safe to log.
func validateSmtpConfig(smtp *SmtpConfig) error {
	problems := []string{}
	if smtp.Host == "" {
		problems = append(problems, "smtp.host is missing")
	} else if len(smtp.Host) > 253 || !smtpHostPattern.MatchString(smtp.Host) {
		problems = append(problems, "smtp.host must be a bare host name, without a scheme or port (port goes in smtp.port)")
	}
	if smtp.Port < 0 || 65535 < smtp.Port {
		problems = append(problems, "smtp.port must be between 1 and 65535")
	}
	for _, field := range []struct {
		name     string
		value    string
		required bool
	}{
		{"smtp.user", smtp.User, true},
		{"smtp.password", smtp.Password, true},
		{"smtp.from_address", smtp.FromAddress, true},
		{"smtp.from_name", smtp.FromName, false},
	} {
		if field.value == "" {
			if field.required {
				problems = append(problems, fmt.Sprintf("%s is missing", field.name))
			}
			continue
		}
		if problem := grafanaIniQuotedValueProblem(field.value); problem != "" {
			problems = append(problems, fmt.Sprintf("%s %s", field.name, problem))
		}
	}
	if smtp.FromAddress != "" {
		parsed, err := mail.ParseAddress(smtp.FromAddress)
		if err != nil || parsed.Name != "" || parsed.Address != smtp.FromAddress {
			problems = append(problems, "smtp.from_address must be one bare email address")
		}
	}
	if smtp.StartTLSPolicy != "" && smtp.StartTLSPolicy != smtpStartTLSPolicy {
		problems = append(problems, fmt.Sprintf("smtp.startTLS_policy must be %s (or left out), so the credential is never sent unencrypted", smtpStartTLSPolicy))
	}
	if 0 < len(problems) {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// grafanaIniQuotedValueProblem says why a value cannot be written as a
// """-quoted grafana.ini value and read back unchanged, or "" when it can.
// Inside the quotes Grafana's ini reader keeps ; and # as they are, which an
// unquoted value would cut off as a comment.
func grafanaIniQuotedValueProblem(value string) string {
	switch {
	case strings.TrimSpace(value) != value:
		return "starts or ends with white space"
	case strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return "contains a control character or line break"
	case strings.Contains(value, `"""`):
		return `contains """, which ends a quoted grafana.ini value`
	case grafanaIniExpansionPattern.MatchString(value):
		return "contains ${ or $__name{, which Grafana expands in grafana.ini values"
	default:
		return ""
	}
}

// renderSmtpSection is grafana.ini's [smtp] from the vault smtp section, or ""
// when the transport stays off: no section, enabled: false, or a section that
// does not validate. The log line never carries the user name or password.
func renderSmtpSection(smtp *SmtpConfig) string {
	if smtp == nil {
		warp.Err.Printf("grafana.yml has no smtp section: Grafana's email transport stays off, so email contact points cannot send.\n")
		return ""
	}
	if smtp.Enabled != nil && !*smtp.Enabled {
		warp.Err.Printf("grafana.yml smtp.enabled is false: Grafana's email transport stays off, so email contact points cannot send.\n")
		return ""
	}
	if err := validateSmtpConfig(smtp); err != nil {
		warp.Err.Printf("grafana.yml smtp is left out, so Grafana's email transport stays off: %s.\n", err)
		return ""
	}
	port := smtp.Port
	if port == 0 {
		port = defaultSmtpPort
	}
	hostPort := smtp.Host + ":" + strconv.Itoa(port)
	lines := []string{
		"[smtp]",
		"enabled = true",
		fmt.Sprintf("host = %s", hostPort),
		fmt.Sprintf(`user = """%s"""`, smtp.User),
		fmt.Sprintf(`password = """%s"""`, smtp.Password),
		fmt.Sprintf(`from_address = """%s"""`, smtp.FromAddress),
	}
	if smtp.FromName != "" {
		lines = append(lines, fmt.Sprintf(`from_name = """%s"""`, smtp.FromName))
	}
	lines = append(lines,
		fmt.Sprintf("startTLS_policy = %s", smtpStartTLSPolicy),
		"skip_verify = false",
	)
	warp.Err.Printf("Grafana's email transport is on: [smtp] through %s, STARTTLS required, from %s.\n", hostPort, smtp.FromAddress)
	return strings.Join(lines, "\n")
}
