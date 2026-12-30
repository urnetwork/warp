package yamlerror

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Why the error of a decode is right as it is.
const (
	// the error is this package's
	namesTheLine = "yamlerror"
	// the caller says something of its own and drops the decoder's error
	ownText = "own text"
	// a file that anyone may read: a config or settings file without secrets
	publicFile = "public file"
)

// Every file of the module that decodes yaml, with how many times it does.
var yamlDecodeSources = map[string]struct {
	count  int
	reason string
}{
	"grafana/main.go": {3, namesTheLine},
	"lbmap.go":        {1, ownText},
	"log_id_key.go":   {1, ownText},
	// a fragment's three, which anyone may read; those of services.yml are this package's
	"services/fragment.go": {6, publicFile},
	// the vault's two; the config's grafana.yml, sidecar.yml and smtpedge.yml are public
	"services/load.go":         {5, namesTheLine},
	"services/settings.go":     {3, publicFile},
	"switches/switches.go":     {2, publicFile},
	"warpctl/dns_ech.go":       {1, ownText},
	"warpctl/dns_preflight.go": {1, namesTheLine},
	"warpctl/main.go":          {1, namesTheLine},
	"warpctl/oauth.go":         {3, namesTheLine},
	"warpctl/run.go":           {1, publicFile},
	"yamlerror/yamlerror.go":   {1, namesTheLine},
}

var yamlDecodeCall = regexp.MustCompile(`\byaml\.(?:Unmarshal|NewDecoder)\(`)

// A file that decodes yaml itself decides what the error says. A new one, or one
// more decode in a listed one, is looked at once: for a file of the vault, or any
// other that not everyone may read, the error is Decode's or a text of its own.
func TestEveryYamlDecodeHasAnErrorThatWasLookedAt(t *testing.T) {
	counts := map[string]int{}
	err := filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := filepath.ToSlash(strings.TrimPrefix(path, ".."+string(filepath.Separator)))
		if entry.IsDir() {
			if name == "third_party" || path != ".." && strings.HasPrefix(entry.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if count := len(yamlDecodeCall.FindAll(source, -1)); 0 < count {
			counts[name] = count
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if counts["services/load.go"] == 0 {
		t.Fatal("the walk did not reach the module's own files")
	}
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		source, ok := yamlDecodeSources[name]
		if !ok {
			t.Errorf("%s decodes yaml itself: give it yamlerror.Decode's error or a text of its own, then list it here", name)
		} else if source.count != counts[name] {
			t.Errorf("%s decodes yaml %d times, %d are listed: look at the error of each, then change the count", name, counts[name], source.count)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(yamlDecodeSources)) {
		if _, err := os.Stat(filepath.Dir(filepath.Join("..", name))); err == nil && counts[name] == 0 {
			t.Errorf("%s no longer decodes yaml: take it off the list", name)
		}
	}
}
