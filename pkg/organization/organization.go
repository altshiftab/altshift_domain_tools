// Package organization decides whether a party's name is worth searching a registry on.
//
// A name is a poor thing to attribute anything on, and a bad name is worse than no name at all. An
// organisation search matches a substring, so a term of two characters, or of nothing but the words
// every company shares -- "Group", "Holding", "AB" -- answers with whoever happens to contain it,
// and answers at the same price as a good term. This is what stands between such a term and the
// query that would bill for it.
//
// Two gates catch two different things, and only the first of them is here. What a name cannot
// possibly discriminate on is caught before anything is spent: a name of one letter, or of nothing
// but company-form words. What a name merely turns out not to discriminate on is caught by how many
// domains its search previews as matching -- which no amount of reading the name can tell you, and
// which the search is free to ask. So the length gate below is deliberately permissive, admitting
// the three-letter names real companies have, and leaves the rest to the count.
package organization

import (
	"errors"
	"strings"
	"unicode"

	"github.com/altshiftab/utils_go/pkg/net/types/domain_parts"
)

// MinimumLength is the shortest distinctive name worth searching on, counted in letters and digits.
//
// Three rather than four, because three-letter names are real -- SEB, SAS, IBM -- and rejecting
// them outright would lose the companies most likely to be searched for. A three-letter substring
// does match a great deal that has nothing to do with the party, but that shows up as a match count
// no portfolio could have, which is where it is caught.
const MinimumLength = 3

// legalForms are the company-form words a name carries that say nothing about which company it is.
// They are stripped before anything is judged, so that "Kivra AB" is searched for as "Kivra" --
// which matches the record either way, the search being a substring one, and matches the records
// that spell the form differently as well.
// The keys are what key() reduces a word to -- lower case, letters and digits only -- so "S.A." is
// looked up as "sa" and "sp. z o.o." as "spzoo".
//
// Deliberately absent is "sas", which is a company form in France and an airline in Scandinavia.
// Stripping it would leave that airline with no name at all, and this library is likelier to be
// pointed at the airline.
//
// The Swedish forms are written out as the .se registry writes them, since its names are searched
// with nothing but the form removed: "Aktiebolaget" in front of the oldest companies' names, the
// "(publ)" every public company carries after its "AB", and the "filial" after a foreign company's
// name that marks its Swedish branch. A form left in the term keeps the form beside it there too,
// only the ends being trimmed, so "Example AB (publ)" would be searched for whole and miss every
// record written "Example AB".
var legalForms = map[string]struct{}{
	"ab": {}, "aktiebolag": {}, "aktiebolaget": {}, "ag": {}, "aps": {}, "as": {}, "asa": {},
	"bhd": {}, "bv": {}, "co": {}, "company": {}, "corp": {}, "corporation": {}, "filial": {},
	"gk": {}, "gmbh": {}, "handelsbolag": {}, "inc": {}, "incorporated": {}, "kb": {}, "kft": {},
	"kg": {}, "kk": {}, "kommanditbolag": {}, "limited": {}, "llc": {}, "llp": {}, "ltd": {},
	"ltda": {}, "nv": {}, "oy": {}, "oyj": {}, "plc": {}, "pte": {}, "pty": {}, "publ": {},
	"sa": {}, "sarl": {}, "sdn": {}, "se": {}, "spa": {}, "spzoo": {}, "srl": {}, "ug": {},
}

// genericWords are the words a great many companies share. A name is not rejected for containing
// one -- most names do -- but one made of nothing else identifies no party, and the words are
// dropped from the term either way, a shorter substring matching strictly more.
var genericWords = map[string]struct{}{
	"agency": {}, "capital": {}, "cloud": {}, "consulting": {}, "data": {}, "digital": {},
	"enterprises": {}, "global": {}, "group": {}, "holding": {}, "holdings": {}, "industries": {},
	"international": {}, "internet": {}, "invest": {}, "investments": {}, "labs": {},
	"marketing": {}, "media": {}, "net": {}, "online": {}, "partners": {}, "security": {},
	"service": {}, "services": {}, "software": {}, "solution": {}, "solutions": {}, "studio": {},
	"studios": {}, "system": {}, "systems": {}, "tech": {}, "technologies": {}, "technology": {},
	"trading": {}, "ventures": {}, "web": {}, "works": {}, "worldwide": {},
}

var (
	// ErrTooShort is a name with too little to it to identify anyone.
	ErrTooShort = errors.New("the name is too short to identify a party")
	// ErrTooGeneric is a name of nothing but the words every company carries.
	ErrTooGeneric = errors.New("the name is too generic to identify a party")
)

// separator reports the runes a name's words are divided by. The full stop is not among them: it
// belongs to the forms written with one, and "S.A." is one word rather than two.
func separator(value rune) bool {
	return unicode.IsSpace(value) || value == ',' || value == ';'
}

// key is a word reduced to what it is looked up by, so that "Inc.", "inc" and "INC" are one word
// and "S.A." is "sa".
func key(word string) string {
	return strings.Map(
		func(value rune) rune {
			if unicode.IsLetter(value) || unicode.IsDigit(value) {
				return unicode.ToLower(value)
			}

			return -1
		},
		word,
	)
}

// significant counts the letters and digits in a name, which is what its length is measured in: the
// spaces and hyphens between words are not what a search matches on.
func significant(name string) int {
	count := 0
	for _, value := range name {
		if unicode.IsLetter(value) || unicode.IsDigit(value) {
			count++
		}
	}

	return count
}

// word is one word of a name, where it sits in the name as written, and what it is looked up by.
type word struct {
	start  int
	end    int
	lookup string
}

// words divides a name into its words, keeping where each one sits so that a part of the name can
// be cut out of it as written rather than put back together.
func words(name string) []*word {
	found := make([]*word, 0)

	start := -1
	for index, value := range name {
		if separator(value) {
			if start >= 0 {
				found = append(found, &word{start: start, end: index, lookup: key(name[start:index])})
				start = -1
			}

			continue
		}

		if start < 0 {
			start = index
		}
	}
	if start >= 0 {
		found = append(found, &word{start: start, end: len(name), lookup: key(name[start:])})
	}

	return found
}

// trimmed is the name with the words drop selects taken off its two ends, and never from between
// them, along with whatever is no word at all -- an ampersand, a dash. What is left is cut out of the
// name as written, so it is a part of the name exactly: the search is a substring one, and a term
// that is not a substring of the party's name -- "True Scandinavia", put together from "True
// Software Scandinavia AB" -- matches nothing the party registered.
func trimmed(name string, drop func(string) bool) string {
	found := words(name)

	dropped := func(candidate *word) bool {
		return candidate == nil || candidate.lookup == "" || drop(candidate.lookup)
	}

	first, last := 0, len(found)
	for first < last && dropped(found[first]) {
		first++
	}
	for last > first && dropped(found[last-1]) {
		last--
	}

	if first == last {
		return ""
	}

	head, tail := found[first], found[last-1]
	if head == nil || tail == nil {
		return ""
	}

	// Trimmed of the punctuation the ends carry, the term being matched against a record rather than
	// read; the punctuation between the words is the name's and stays.
	return strings.Trim(name[head.start:tail.end], ".,;:")
}

// legalForm reports whether a word, as key() reduces it, is a company form.
func legalForm(lookup string) bool {
	_, ok := legalForms[lookup]

	return ok
}

// shared reports whether a word, as key() reduces it, is a company form or a word many companies
// share.
func shared(lookup string) bool {
	_, ok := genericWords[lookup]

	return ok || legalForm(lookup)
}

// Distinctive is the part of a name that says which party it is.
//
// It is the name with its company form and its shared words taken off its ends -- "Nordic Snipe
// Group AB" becomes "Nordic Snipe" -- which is both a better search term and a fairer thing to
// judge. Better, because the search matches a substring and the shorter term matches every record
// the longer one does and the records that spell the rest differently besides. Fairer, because what
// is left is what the name actually contributes.
//
// Only off its ends: a shared word between two others is part of what the name is, and taking it out
// would leave a term the name does not contain. "True Software Scandinavia AB" is "True Software
// Scandinavia".
func Distinctive(name string) string {
	return trimmed(name, shared)
}

// WithoutCompanyForm is the name with only its company form taken off its ends: "Bonnier Group
// Aktiebolag" is "Bonnier Group", and "AB Volvo" is "Volvo".
//
// It is for a name a registry gave rather than one someone typed or guessed. That is the party's
// name as registered, and taking the shared words off it as well would search for more than the
// party -- "Bonnier" finds every company with Bonnier in its name. The company form goes all the
// same, because another registry may spell it differently: the .se registry writes "Aktiebolag" out
// where a .com record says "AB", and the name without either matches both.
func WithoutCompanyForm(name string) string {
	return trimmed(name, legalForm)
}

// Check reports whether the name is worth searching on, and says why where it is not.
//
// An empty name is the caller's business rather than this one's, and is not judged here.
func Check(name string) error {
	distinctive := Distinctive(name)

	if distinctive == "" {
		return ErrTooGeneric
	}

	if significant(distinctive) < MinimumLength {
		return ErrTooShort
	}

	return nil
}

// Label is the domain's own name, without what it is registered under: kivra.com is Kivra.
//
// It is the name a party is guessed to be called where nothing better was handed over, and it
// carries most of them -- a party is usually registered under the name it puts in its domain. It is
// still a guess, which is what Check is for.
func Label(domain string) string {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))

	registered := domain
	if parts := domain_parts.New(domain); parts != nil && parts.RegisteredDomain != "" {
		registered = parts.RegisteredDomain
	}

	first, _, _ := strings.Cut(registered, ".")

	return first
}
