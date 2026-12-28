package main

// Grafana's email transport: grafana.ini [smtp] from the vault grafana.yml
// smtp section, left out without it, and never a credential in a log line.

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/warp"
)

// What the scoped vault grafana.yml holds today: no smtp section.
const vaultGrafanaYamlWithoutSmtp = `
grafana:
  admin_password: admin-secret-1
postgres:
  password: database-secret-1
users:
  - name: fluent-bit
    password: push-secret-1
`

// The same document once the SES SMTP credential is stored, in the form the
// owner's store command appends it (comments, then quoted strings). The
// values are made up; the user name and password are shaped like SES's.
const vaultGrafanaYamlWithSmtp = vaultGrafanaYamlWithoutSmtp + `# Grafana's email transport (warp grafana/smtp.go), added 2026-12-14T22:00:00Z:
# Never print this file.
smtp:
  enabled: true
  host: "email-smtp.us-west-1.amazonaws.com"
  port: 587
  user: "AKIAEXAMPLESMTPUSER1"
  password: "BExampleSmtpPassword/With+Base64Chars0123456789"
  from_address: "grafana@example.org"
  from_name: "URnetwork Grafana"
  startTLS_policy: "MandatoryStartTLS"
`

const testSmtpUser = "AKIAEXAMPLESMTPUSER1"
const testSmtpPassword = "BExampleSmtpPassword/With+Base64Chars0123456789"

func ordinaryGrafanaConfigForSmtpTests() GrafanaConfig {
	return GrafanaConfig{
		LocalPort: 3100,
		Postgres:  &PostgresConfig{Port: 5432, User: "grafana", Database: "grafana"},
		Users:     []*ServiceUser{{Name: "fluent-bit", Roles: []string{"push"}}},
	}
}

// mergedSmtpConfig reads a vault-shaped secret document the way main does:
// unmarshalSecretYaml, then mergeGrafanaConfig over ordinary config.
func mergedSmtpConfig(t *testing.T, vaultYaml string) GrafanaConfig {
	t.Helper()
	var secrets GrafanaConfig
	if err := unmarshalSecretYaml("grafana.yml", []byte(vaultYaml), &secrets); err != nil {
		t.Fatal(err)
	}
	merged, err := mergeGrafanaConfig(ordinaryGrafanaConfigForSmtpTests(), secrets)
	if err != nil {
		t.Fatal(err)
	}
	return merged
}

func renderTestGrafanaIni(smtpSection string) string {
	return renderGrafanaIni(3000, "main-grafana.primary.example", "[database]\ntype = sqlite3", "", "", "password", "", smtpSection)
}

// A """-quoted grafana.ini value as Grafana's ini reader returns it.
func unquoteIniValue(value string) string {
	if 6 <= len(value) && strings.HasPrefix(value, `"""`) && strings.HasSuffix(value, `"""`) {
		return value[3 : len(value)-3]
	}
	return value
}

// A log destination safe to read while the logger writes.
type lockedBuffer struct {
	mutex  sync.Mutex
	buffer bytes.Buffer
}

func (self *lockedBuffer) Write(data []byte) (int, error) {
	self.mutex.Lock()
	defer self.mutex.Unlock()
	return self.buffer.Write(data)
}

func (self *lockedBuffer) String() string {
	self.mutex.Lock()
	defer self.mutex.Unlock()
	return self.buffer.String()
}

// captureWarpErr sends warp.Err, the service's log, to a buffer for the test.
func captureWarpErr(t *testing.T) *lockedBuffer {
	t.Helper()
	buffer := &lockedBuffer{}
	previous := warp.Err.Writer()
	warp.Err.SetOutput(buffer)
	t.Cleanup(func() { warp.Err.SetOutput(previous) })
	return buffer
}

// Without the vault fields, grafana.ini has no [smtp] at all: Grafana keeps
// its default, no email transport, exactly as before this change.
func TestGrafanaIniHasNoSmtpWithoutVaultFields(t *testing.T) {
	log := captureWarpErr(t)
	merged := mergedSmtpConfig(t, vaultGrafanaYamlWithoutSmtp)
	if merged.Smtp != nil {
		t.Fatalf("a vault grafana.yml without smtp produced %+v", merged.Smtp)
	}
	section := renderSmtpSection(merged.Smtp)
	if section != "" {
		t.Fatalf("smtp section without vault fields = %q", section)
	}
	ini := renderTestGrafanaIni(section)
	if strings.Contains(ini, "[smtp]") {
		t.Fatalf("grafana.ini has [smtp] without vault fields:\n%s", ini)
	}
	if _, ok := parseIni(t, ini)["smtp"]; ok {
		t.Fatal("grafana.ini has an smtp section without vault fields")
	}
	if !strings.Contains(log.String(), "no smtp section") {
		t.Fatalf("the log does not say the email transport is off: %q", log.String())
	}
}

// With the vault fields, grafana.ini's [smtp] sends through host:port with
// STARTTLS required and the server's certificate verified.
func TestGrafanaIniRendersSmtpFromVaultFields(t *testing.T) {
	captureWarpErr(t)
	merged := mergedSmtpConfig(t, vaultGrafanaYamlWithSmtp)
	ini := parseIni(t, renderTestGrafanaIni(renderSmtpSection(merged.Smtp)))
	smtp, ok := ini["smtp"]
	if !ok {
		t.Fatal("grafana.ini has no [smtp] with the vault fields")
	}
	want := map[string]string{
		"enabled":         "true",
		"host":            "email-smtp.us-west-1.amazonaws.com:587",
		"user":            testSmtpUser,
		"password":        testSmtpPassword,
		"from_address":    "grafana@example.org",
		"from_name":       "URnetwork Grafana",
		"startTLS_policy": "MandatoryStartTLS",
		"skip_verify":     "false",
	}
	for key, value := range want {
		if got := unquoteIniValue(smtp[key]); got != value {
			t.Errorf("[smtp] %s = %q, want %q", key, got, value)
		}
	}
	for key := range smtp {
		if _, ok := want[key]; !ok {
			t.Errorf("[smtp] has an unexpected key %s", key)
		}
	}
	// the other sections are unchanged by the transport
	if ini["security"]["cookie_samesite"] != "strict" || ini["server"]["http_addr"] != "127.0.0.1" {
		t.Fatalf("[smtp] changed another section: %+v", ini)
	}
}

// Left out, enabled, port and startTLS_policy take their defaults: on, 587
// and MandatoryStartTLS. Without from_name Grafana keeps its own.
func TestSmtpDefaults(t *testing.T) {
	captureWarpErr(t)
	smtp := &SmtpConfig{
		Host:        "email-smtp.us-west-1.amazonaws.com",
		User:        testSmtpUser,
		Password:    testSmtpPassword,
		FromAddress: "grafana@example.org",
	}
	ini := parseIni(t, renderTestGrafanaIni(renderSmtpSection(smtp)))
	if got := ini["smtp"]["enabled"]; got != "true" {
		t.Errorf("enabled = %q, want true", got)
	}
	if got := ini["smtp"]["host"]; got != "email-smtp.us-west-1.amazonaws.com:587" {
		t.Errorf("host = %q, want port 587", got)
	}
	if got := ini["smtp"]["startTLS_policy"]; got != "MandatoryStartTLS" {
		t.Errorf("startTLS_policy = %q", got)
	}
	if got, ok := ini["smtp"]["from_name"]; ok {
		t.Errorf("from_name = %q without a vault from_name", got)
	}

	smtp.Port = 2587
	ini = parseIni(t, renderTestGrafanaIni(renderSmtpSection(smtp)))
	if got := ini["smtp"]["host"]; got != "email-smtp.us-west-1.amazonaws.com:2587" {
		t.Errorf("host = %q, want the vault port", got)
	}
}

// enabled: false keeps the transport off without removing the credential.
func TestSmtpEnabledFalseLeavesTransportOff(t *testing.T) {
	log := captureWarpErr(t)
	merged := mergedSmtpConfig(t, strings.Replace(vaultGrafanaYamlWithSmtp, "enabled: true", "enabled: false", 1))
	if merged.Smtp == nil || merged.Smtp.Enabled == nil || *merged.Smtp.Enabled {
		t.Fatalf("enabled: false did not parse: %+v", merged.Smtp)
	}
	if section := renderSmtpSection(merged.Smtp); section != "" {
		t.Fatalf("smtp section with enabled: false = %q", section)
	}
	if !strings.Contains(log.String(), "smtp.enabled is false") {
		t.Fatalf("the log does not say why the email transport is off: %q", log.String())
	}
}

// An incomplete or invalid section is left out, Grafana starts without email,
// and the log names each wrong field.
func TestSmtpIncompleteOrInvalidIsLeftOut(t *testing.T) {
	valid := func() *SmtpConfig {
		return &SmtpConfig{
			Host:        "email-smtp.us-west-1.amazonaws.com",
			Port:        587,
			User:        testSmtpUser,
			Password:    testSmtpPassword,
			FromAddress: "grafana@example.org",
			FromName:    "URnetwork Grafana",
		}
	}
	for _, testCase := range []struct {
		name   string
		change func(*SmtpConfig)
		field  string
	}{
		{"no host", func(smtp *SmtpConfig) { smtp.Host = "" }, "smtp.host"},
		{"host with port", func(smtp *SmtpConfig) { smtp.Host = "email-smtp.us-west-1.amazonaws.com:587" }, "smtp.host"},
		{"host with scheme", func(smtp *SmtpConfig) { smtp.Host = "smtp://email-smtp.us-west-1.amazonaws.com" }, "smtp.host"},
		{"port out of range", func(smtp *SmtpConfig) { smtp.Port = 70000 }, "smtp.port"},
		{"no user", func(smtp *SmtpConfig) { smtp.User = "" }, "smtp.user"},
		{"no password", func(smtp *SmtpConfig) { smtp.Password = "" }, "smtp.password"},
		{"no from address", func(smtp *SmtpConfig) { smtp.FromAddress = "" }, "smtp.from_address"},
		{"from address with a name", func(smtp *SmtpConfig) { smtp.FromAddress = "Grafana <grafana@example.org>" }, "smtp.from_address"},
		{"from address not an address", func(smtp *SmtpConfig) { smtp.FromAddress = "grafana" }, "smtp.from_address"},
		{"opportunistic starttls", func(smtp *SmtpConfig) { smtp.StartTLSPolicy = "OpportunisticStartTLS" }, "smtp.startTLS_policy"},
		{"no starttls", func(smtp *SmtpConfig) { smtp.StartTLSPolicy = "NoStartTLS" }, "smtp.startTLS_policy"},
		{"password with a line break", func(smtp *SmtpConfig) { smtp.Password = "first\nsecond" }, "smtp.password"},
		{"password with trailing space", func(smtp *SmtpConfig) { smtp.Password = testSmtpPassword + " " }, "smtp.password"},
		{"password ending the quote", func(smtp *SmtpConfig) { smtp.Password = `ab"""cd` }, "smtp.password"},
		{"password Grafana would expand", func(smtp *SmtpConfig) { smtp.Password = "ab${HOME}cd" }, "smtp.password"},
		{"user Grafana would expand", func(smtp *SmtpConfig) { smtp.User = "$__file{/etc/passwd}" }, "smtp.user"},
		{"from name with a line break", func(smtp *SmtpConfig) { smtp.FromName = "URnetwork\r\nBcc: someone@example.org" }, "smtp.from_name"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			log := captureWarpErr(t)
			smtp := valid()
			testCase.change(smtp)
			if section := renderSmtpSection(smtp); section != "" {
				t.Fatalf("an invalid smtp section was rendered:\n%s", section)
			}
			if !strings.Contains(log.String(), testCase.field) {
				t.Fatalf("the log does not name %s: %q", testCase.field, log.String())
			}
			if !strings.Contains(log.String(), "email transport stays off") {
				t.Fatalf("the log does not say the email transport is off: %q", log.String())
			}
		})
	}
}

// ; and # inside a value are kept: the """ quotes keep Grafana's ini reader
// from cutting them off as a comment.
func TestSmtpQuotedValuesKeepCommentCharacters(t *testing.T) {
	captureWarpErr(t)
	smtp := &SmtpConfig{
		Host:        "email-smtp.us-west-1.amazonaws.com",
		User:        testSmtpUser,
		Password:    "pass;word#with=comment+chars",
		FromAddress: "grafana@example.org",
		FromName:    "URnetwork; Grafana #1",
	}
	section := renderSmtpSection(smtp)
	if !strings.Contains(section, `password = """pass;word#with=comment+chars"""`) {
		t.Fatalf("the password is not quoted whole:\n%s", section)
	}
	if !strings.Contains(section, `from_name = """URnetwork; Grafana #1"""`) {
		t.Fatalf("from_name is not quoted whole:\n%s", section)
	}
}

// Neither the SMTP user name nor its password reaches the log: not when the
// transport turns on, not when it is off, and not when a field is invalid.
func TestSmtpLogsNoSecret(t *testing.T) {
	log := captureWarpErr(t)

	merged := mergedSmtpConfig(t, vaultGrafanaYamlWithSmtp)
	if renderSmtpSection(merged.Smtp) == "" {
		t.Fatal("the vault fields did not turn the transport on")
	}
	disabled := *merged.Smtp
	enabled := false
	disabled.Enabled = &enabled
	renderSmtpSection(&disabled)
	invalidPassword := *merged.Smtp
	invalidPassword.Password = testSmtpPassword + "${X}"
	renderSmtpSection(&invalidPassword)
	invalidHost := *merged.Smtp
	invalidHost.Host = testSmtpPassword
	renderSmtpSection(&invalidHost)
	missingUser := *merged.Smtp
	missingUser.User = ""
	renderSmtpSection(&missingUser)

	output := log.String()
	if !strings.Contains(output, "email transport is on") || !strings.Contains(output, "email-smtp.us-west-1.amazonaws.com:587") {
		t.Fatalf("the log does not say the transport is on and where: %q", output)
	}
	for _, secret := range []string{testSmtpUser, testSmtpPassword, testSmtpUser[:7], testSmtpPassword[:7]} {
		if strings.Contains(output, secret) {
			t.Fatalf("the log carries an SMTP credential: %q", output)
		}
	}
}

// A YAML error in the secret file names its line, not the value: here a
// password written where the port belongs. yaml.v3 quotes a mistyped value's
// first 7 characters ("cannot unmarshal !!str `BExampl...` into int").
func TestSecretYamlErrorQuotesNoValue(t *testing.T) {
	document := strings.Replace(vaultGrafanaYamlWithSmtp, "port: 587", "port: "+testSmtpPassword, 1)
	var secrets GrafanaConfig
	err := unmarshalSecretYaml("grafana.yml", []byte(document), &secrets)
	if err == nil {
		t.Fatal("a password in smtp.port decoded")
	}
	if strings.Contains(err.Error(), testSmtpPassword[:7]) {
		t.Fatalf("the YAML error quotes the value: %v", err)
	}
	if !strings.Contains(err.Error(), "line ") {
		t.Fatalf("the YAML error does not name the line: %v", err)
	}
}

// Only the scoped secret file may carry smtp. In the broadly mounted ordinary
// config it fails, as a credential there does, and the error quotes nothing.
func TestMergeGrafanaConfigTakesSmtpFromSecretsOnly(t *testing.T) {
	ordinary := ordinaryGrafanaConfigForSmtpTests()
	ordinary.Smtp = &SmtpConfig{Host: "smtp.example.org", Password: testSmtpPassword}
	_, err := mergeGrafanaConfig(ordinary, GrafanaConfig{})
	if err == nil {
		t.Fatal("expected smtp in ordinary config to fail")
	}
	if strings.Contains(err.Error(), testSmtpPassword) {
		t.Fatalf("the error quotes the password: %v", err)
	}

	secrets := GrafanaConfig{
		Users: []*ServiceUser{{Name: "fluent-bit", Password: "push-secret-1"}},
		Smtp:  &SmtpConfig{Host: "email-smtp.us-west-1.amazonaws.com", User: testSmtpUser, Password: testSmtpPassword, FromAddress: "grafana@example.org"},
	}
	merged, err := mergeGrafanaConfig(ordinaryGrafanaConfigForSmtpTests(), secrets)
	if err != nil {
		t.Fatal(err)
	}
	if merged.Smtp == nil || *merged.Smtp != *secrets.Smtp {
		t.Fatalf("smtp from the secret file = %+v", merged.Smtp)
	}
	// the transport does not disturb the other overlays
	if merged.LocalPort != 3100 || merged.Postgres.Port != 5432 {
		t.Fatalf("smtp changed ordinary topology: %+v", merged)
	}
}
