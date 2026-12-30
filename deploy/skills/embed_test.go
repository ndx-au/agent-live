package skills

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestCanonicalNamesAndBundleVersion(t *testing.T) {
	want := []string{
		"al-chat-orchestrator",
		"al-chat-liaison",
		"al-chat-setup",
		"al-chat-ops",
		"al-chat-wargame",
	}
	got := CanonicalNames()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CanonicalNames() = %v, want %v", got, want)
	}
	// Mutating returned slice must not mutate package state.
	got[0] = "mutated"
	if CanonicalNames()[0] != "al-chat-orchestrator" {
		t.Fatal("CanonicalNames() returned aliased slice")
	}

	v1 := BundleVersion()
	v2 := BundleVersion()
	if v1 != v2 {
		t.Fatalf("BundleVersion() not deterministic: %q != %q", v1, v2)
	}
	if !strings.HasPrefix(v1, "sha256:") || len(v1) != len("sha256:")+64 {
		t.Fatalf("unexpected BundleVersion format: %q", v1)
	}
}

func TestEmbeddedBundleByteParityWithDiskAndExcludesLegacy(t *testing.T) {
	// Verify all five canonical directories on disk match embedded bundle byte-for-byte.
	diskFiles := map[string][]byte{}
	for _, skill := range CanonicalNames() {
		err := filepath.WalkDir(skill, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_") {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_") {
				return nil
			}
			data, readErr := os.ReadFile(p)
			if readErr != nil {
				return readErr
			}
			diskFiles[filepath.ToSlash(p)] = data
			return nil
		})
		if err != nil {
			t.Fatalf("walk disk skill %q: %v", skill, err)
		}
	}

	embeddedList, err := ListFiles()
	if err != nil {
		t.Fatalf("ListFiles() error: %v", err)
	}
	if !sort.StringsAreSorted(embeddedList) {
		t.Fatalf("ListFiles() not sorted: %v", embeddedList)
	}
	if len(embeddedList) != len(diskFiles) {
		t.Fatalf("embedded file count = %d (%v), disk count = %d", len(embeddedList), embeddedList, len(diskFiles))
	}

	for _, rel := range embeddedList {
		wantBytes, ok := diskFiles[rel]
		if !ok {
			t.Fatalf("embedded file %q not found among canonical disk files", rel)
		}
		gotBytes, err := ReadFile(rel)
		if err != nil {
			t.Fatalf("ReadFile(%q) error: %v", rel, err)
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("embedded file %q differs from disk copy", rel)
		}
	}

	// Verify each canonical skill includes its SKILL.md.
	for _, skill := range CanonicalNames() {
		if _, err := ReadFile(skill + "/SKILL.md"); err != nil {
			t.Fatalf("missing embedded %s/SKILL.md: %v", skill, err)
		}
	}

	// Strictly exclude legacy alchat/ and non-skill files from embed.FS.
	for _, excluded := range []string{
		"alchat",
		"alchat/SKILL.md",
		"README.md",
		"embed.go",
		"embed_test.go",
	} {
		if _, err := Files.Open(excluded); err == nil {
			t.Fatalf("excluded path %q must NOT be present in embed.FS", excluded)
		}
		if _, err := ReadFile(excluded); err == nil {
			t.Fatalf("ReadFile(%q) must fail for excluded path", excluded)
		}
	}

	// Reject path traversal and absolute paths.
	for _, bad := range []string{
		"",
		"/al-chat-orchestrator/SKILL.md",
		"../README.md",
		"al-chat-orchestrator/../alchat/SKILL.md",
		`al-chat-orchestrator\SKILL.md`,
	} {
		if _, err := ReadFile(bad); err == nil {
			t.Fatalf("ReadFile(%q) unexpectedly succeeded", bad)
		}
	}
}
