package organization_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/altshiftab/altshift_domain_tools/pkg/organization"
)

func TestDistinctive(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		given    string
		expected string
	}{
		{name: "a company form is dropped", given: "Kivra AB", expected: "Kivra"},
		{name: "however it is punctuated", given: "Google, Inc.", expected: "Google"},
		{name: "and however it is cased", given: "Example LTD", expected: "Example"},
		{name: "a dotted form is one word rather than two", given: "Example S.A.", expected: "Example"},
		{
			name:     "the words every company shares go too, the shorter term matching more",
			given:    "Nordic Snipe Group AB",
			expected: "Nordic Snipe",
		},
		{name: "a hyphenated name is one word", given: "Alt-Shift AB", expected: "Alt-Shift"},
		{name: "nothing but form and shared words leaves nothing", given: "Data Group AB", expected: ""},
		{name: "a name that is only a company form leaves nothing", given: "AB", expected: ""},
		{name: "an empty name stays empty", given: "", expected: ""},
		{
			name:     "an airline is not a company form, whatever France thinks",
			given:    "SAS",
			expected: "SAS",
		},
		{name: "surrounding space is not a word", given: "  Kivra   AB  ", expected: "Kivra"},
		{
			// Taking it out would leave "True Scandinavia", which the party's name does not contain
			// and a substring search would not find it by.
			name:     "a shared word between two others stays",
			given:    "True Software Scandinavia AB",
			expected: "True Software Scandinavia",
		},
		{name: "shared words go from the front as well", given: "Group Data Kivra Services AB", expected: "Kivra"},
		{name: "what is no word at all goes from the ends", given: "Example & Co AB", expected: "Example"},
		{name: "and stays between words", given: "Johnson & Johnson Services Inc.", expected: "Johnson & Johnson"},
		{name: "punctuation between words stays", given: "Example (Sweden) Holding AB", expected: "Example (Sweden)"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got := organization.Distinctive(testCase.given)
			if got != testCase.expected {
				t.Errorf("%s: expected %q, got %q", testCase.name, testCase.expected, got)
			}

			// Whatever it is, it is a part of the name as written, which is what a substring search
			// needs it to be.
			if !strings.Contains(testCase.given, got) {
				t.Errorf("%s: %q is not a part of %q", testCase.name, got, testCase.given)
			}
		})
	}
}

// TestWithoutCompanyForm holds what a registry's name is searched for as: itself, without the
// company form another registry may spell differently, and with every other word kept.
func TestWithoutCompanyForm(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		given    string
		expected string
	}{
		{name: "the form is dropped and a shared word kept", given: "Bonnier Group Aktiebolag", expected: "Bonnier Group"},
		{name: "a shared word in the middle stays", given: "True Software Scandinavia AB", expected: "True Software Scandinavia"},
		{name: "every form at the end goes", given: "Telia Company AB", expected: "Telia"},
		{name: "a form at the front goes", given: "AB Volvo", expected: "Volvo"},
		{name: "as does its definite form", given: "Aktiebolaget Volvo", expected: "Volvo"},
		{name: "a public company's form goes whole", given: "Example AB (publ)", expected: "Example"},
		{name: "and written out", given: "Example Aktiebolag (publ)", expected: "Example"},
		{name: "a branch's marker goes with its company's form", given: "Example Ltd, filial", expected: "Example"},
		{name: "the other Swedish forms go", given: "Example Handelsbolag", expected: "Example"},
		{name: "case is the registry's", given: "VOLVO PERSONVAGNAR AB", expected: "VOLVO PERSONVAGNAR"},
		{
			// The registry writes the names it holds with a space after them.
			name:     "a name without a form loses only its space",
			given:    "Stiftelsen för internetinfrastruktur ",
			expected: "Stiftelsen för internetinfrastruktur",
		},
		{name: "shared words alone are kept", given: "Data Group AB", expected: "Data Group"},
		{name: "however the form is punctuated", given: "Google, Inc.", expected: "Google"},
		{name: "a name that is only a form leaves nothing", given: "AB", expected: ""},
		{name: "an empty name stays empty", given: "", expected: ""},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got := organization.WithoutCompanyForm(testCase.given)
			if got != testCase.expected {
				t.Errorf("%s: expected %q, got %q", testCase.name, testCase.expected, got)
			}
			if !strings.Contains(testCase.given, got) {
				t.Errorf("%s: %q is not a part of %q", testCase.name, got, testCase.given)
			}
		})
	}
}

// TestCheck holds the first of the two gates: what a name could not possibly discriminate on is
// caught here, before a search is made, because the search would bill for the privilege.
func TestCheck(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		given    string
		expected error
	}{
		{name: "a real name passes", given: "Kivra AB"},
		{name: "a hyphenated one passes", given: "Alt-Shift AB"},
		{
			name:  "a three-letter name passes, real companies having them",
			given: "SEB",
		},
		{name: "two letters cannot identify anyone", given: "AI", expected: organization.ErrTooShort},
		{
			name:     "nor can a name of nothing but shared words",
			given:    "Data Group AB",
			expected: organization.ErrTooGeneric,
		},
		{
			// Rather than "(publ)" being left to pass as the distinctive part.
			name:     "however public the company is",
			given:    "Data Group AB (publ)",
			expected: organization.ErrTooGeneric,
		},
		{
			name:     "nor can a company form on its own",
			given:    "Ltd",
			expected: organization.ErrTooGeneric,
		},
		{
			name:     "the length is counted in letters rather than in characters",
			given:    "A B",
			expected: organization.ErrTooShort,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			err := organization.Check(testCase.given)

			if testCase.expected == nil {
				if err != nil {
					t.Errorf("expected the name to pass, got %v", err)
				}

				return
			}

			if !errors.Is(err, testCase.expected) {
				t.Errorf("expected %v, got %v", testCase.expected, err)
			}
		})
	}
}

func TestLabel(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		given    string
		expected string
	}{
		{name: "a plain domain", given: "kivra.com", expected: "kivra"},
		{name: "a multi-part suffix", given: "example.co.uk", expected: "example"},
		{name: "a host under the domain", given: "www.kivra.se", expected: "kivra"},
		{name: "a trailing dot", given: "kivra.se.", expected: "kivra"},
		{name: "cased and spaced", given: "  KIVRA.SE ", expected: "kivra"},
		{name: "nothing is nothing", given: "", expected: ""},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := organization.Label(testCase.given); got != testCase.expected {
				t.Errorf("expected %q, got %q", testCase.expected, got)
			}
		})
	}
}

// TestMinimumLengthAdmitsRealNames records why the gate is set where it is. Three-letter companies
// exist and are exactly the ones worth searching for; what a three-letter substring drags in with it
// is caught by the match count instead, which no reading of the name could have predicted.
func TestMinimumLengthAdmitsRealNames(t *testing.T) {
	t.Parallel()

	if organization.MinimumLength > 3 {
		t.Errorf("expected a minimum that admits SEB and IBM, got %d", organization.MinimumLength)
	}
	if organization.MinimumLength < 2 {
		t.Errorf("expected a minimum that rejects a single letter, got %d", organization.MinimumLength)
	}
}
