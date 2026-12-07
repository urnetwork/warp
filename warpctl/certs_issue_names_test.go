package main

import (
	"slices"
	"strings"
	"testing"
)

// `certs issue --names` issues only the listed names, each under one of the
// env's domains, including names no expose alias carries yet.
func TestCertsIssueHostnames(t *testing.T) {
	all := []string{"example.com", "test-lb.example.com", "test-api.example.com"}
	domains := []string{"example.com", "example.net"}

	got, err := certsIssueHostnames(all, domains, "")
	if err != nil || !slices.Equal(got, all) {
		t.Fatalf("no names = %v, %v; want every hostname", got, err)
	}

	got, err = certsIssueHostnames(all, domains, " edge-9.example.com, *.Edge-9.example.com,,edge-9.example.com ,x.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"edge-9.example.com", "*.edge-9.example.com", "x.example.net"}; !slices.Equal(got, want) {
		t.Fatalf("names = %v, want %v", got, want)
	}

	if _, err := certsIssueHostnames(all, domains, "edge-9.example.org"); err == nil || !strings.Contains(err.Error(), "under none of the env's domains") {
		t.Fatalf("a name outside the domains: err = %v", err)
	}
	if _, err := certsIssueHostnames(all, domains, "notexample.com"); err == nil {
		t.Fatal("a name that only ends like a domain was accepted")
	}
	if _, err := certsIssueHostnames(all, domains, " , "); err == nil || !strings.Contains(err.Error(), "no hostname") {
		t.Fatalf("an empty list: err = %v", err)
	}
}
