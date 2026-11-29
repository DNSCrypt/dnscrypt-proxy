package main

import "testing"

func TestPatternMatcherGlobs(t *testing.T) {
	tests := []struct {
		pattern   string
		qName     string
		wantMatch bool
		wantErr   bool
	}{
		// \- must also work on Windows, where filepath.Match took the backslash as a separator.
		{`[a-z0-9\-_]*.example.com`, "-sub.example.com", true, false},
		// The unclosed bracket comes after a part that already fails to match.
		{`ads*.example[0-9`, "", false, true},
		// Rules are lowercased, so old mixed case ranges keep their meaning.
		{`[a-Z]*.compat1.test`, "sub.compat1.test", true, false},
		{`[A-z]*.compat2.test`, "_dmarc.compat2.test", false, false},
		{`[0-_]*.compat3.test`, "a.compat3.test", false, false},
		// A catch-all rule must not match the root name.
		{`*.*`, ".", false, false},
	}
	for _, tt := range tests {
		pm := NewPatternMatcher()
		if err := pm.Add(tt.pattern, nil, 1); err != nil || tt.wantErr {
			if (err != nil) != tt.wantErr {
				t.Errorf("Add(%q) error = %v, want error: %v", tt.pattern, err, tt.wantErr)
			}
			continue
		}
		if matched, _, _ := pm.Eval(tt.qName); matched != tt.wantMatch {
			t.Errorf("%q matched %q: %v, want %v", tt.pattern, tt.qName, matched, tt.wantMatch)
		}
	}
}

// Rules that only differ by case are the same rule, and the last value wins.
func TestPatternMatcherDeduplicatesRules(t *testing.T) {
	tests := []struct {
		name           string
		first, second  string
		qName          string
		storedPatterns func(*PatternMatcher) []string
	}{
		{"substring", `*dup*`, `*dup*`, "mydup.test", func(pm *PatternMatcher) []string { return pm.substrings }},
		{"glob", `Ads*.CaseGlob.Test`, `ads*.caseglob.test`, "ads1.caseglob.test", func(pm *PatternMatcher) []string { return pm.patterns }},
	}
	for _, tt := range tests {
		pm := NewPatternMatcher()
		if err := pm.Add(tt.first, "first", 1); err != nil {
			t.Fatal(err)
		}
		if err := pm.Add(tt.second, "second", 2); err != nil {
			t.Fatal(err)
		}
		if stored := tt.storedPatterns(pm); len(stored) != 1 {
			t.Errorf("%s: stored %v, want a single entry", tt.name, stored)
		}
		if _, _, val := pm.Eval(tt.qName); val != "second" {
			t.Errorf("%s: value = %v, want the last one", tt.name, val)
		}
	}
}
