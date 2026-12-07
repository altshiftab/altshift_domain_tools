package rdap

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/altshiftab/altshift_domain_tools/pkg/cidr"
	"github.com/altshiftab/altshift_domain_tools/pkg/email"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/types/fetch_config"
	altshiftHttpUtils "github.com/altshiftab/utils_go/pkg/http/utils"
)

// NetworkPath is where the network an address belongs to is read (RFC 9082, section 3.1.1).
const NetworkPath = "/ip"

// IANA's lists of which registry answers for which addresses (RFC 9224).
//
// The lists are coarse -- a /8 at a time for IPv4 -- and older than many of the transfers between
// registries, which is not the problem it looks: every registry answers a question about space it
// does not hold with a redirect to the one that does, so the list only has to name a registry that
// knows where to send it.
const (
	DefaultIpv4BootstrapUrl = "https://data.iana.org/rdap/ipv4.json"
	DefaultIpv6BootstrapUrl = "https://data.iana.org/rdap/ipv6.json"
)

// maxContactDepth bounds how far the contacts of contacts are followed.
//
// Two levels, because that is where the addresses are. RIPE writes a network's contacts on the
// network itself; ARIN writes the organisation there and its abuse and technical contacts under it,
// so a network's addresses are a level down. A third level would be the contacts of those, which
// say nothing more about the network.
const maxContactDepth = 2

// Field names where on a record an address was written.
type Field string

const (
	// FieldEmail is a contact card's address.
	FieldEmail Field = "email"
	// FieldRemarks is free text: a network's or a contact's description and remarks.
	FieldRemarks Field = "remarks"
)

// Network is a registry's record of the network an address range belongs to.
//
// It is the most specific object the registry holds that covers the whole of what was asked about.
// For a range inside a customer's assignment that is the assignment; for a range spanning two, it is
// whatever holds both -- often the provider's allocation.
type Network struct {
	Handle string `json:"handle,omitzero"`
	// Name is the registry's name for it: a netname, as RIPE writes it.
	Name string `json:"name,omitzero"`
	// Status is the registry's status for it -- "ASSIGNED PA", "DIRECT ALLOCATION" -- which is what
	// says whether the party holds the space or only uses it.
	Status       string `json:"status,omitzero"`
	StartAddress string `json:"start_address,omitzero"`
	EndAddress   string `json:"end_address,omitzero"`
	Country      string `json:"country,omitzero"`
	// Networks is the record's range expressed as CIDR.
	Networks []string `json:"networks,omitzero"`
	// Remarks are the free text written on the network, line by line.
	Remarks []string `json:"remarks,omitzero"`
	// Contacts are the parties the network names, and the contacts each of them names in turn, each
	// once.
	Contacts []*Contact `json:"contacts,omitzero"`
}

// Contact is a party a network names.
type Contact struct {
	Handle string `json:"handle,omitzero"`
	Name   string `json:"name,omitzero"`
	Kind   string `json:"kind,omitzero"`
	// Roles are what the party is to whatever named it: registrant, administrative, technical, abuse.
	Roles []string `json:"roles,omitzero"`
	// Emails are every address on its card.
	Emails []string `json:"emails,omitzero"`
	// Remarks are the free text written on it, line by line.
	Remarks []string `json:"remarks,omitzero"`
}

// Address is an e-mail address a network's record carries, and where on it.
type Address struct {
	Address string `json:"address"`
	Field   Field  `json:"field"`
	// Contact is whom it was written on, or nil where it was written on the network itself.
	Contact *Contact `json:"contact,omitzero"`
}

// Addresses returns every e-mail address on the record, each once, wherever it was written: on a
// contact's card, or in the free text of the network or of a contact.
//
// Both, because the people filling a record in put the address that matters wherever they please.
// RIPE gives an assignment's abuse contact as its provider's, inherited, and the customer's own abuse
// address turns up in the description: "Please report improper use to abuse@...".
//
// Where an address is written more than once it is reported where it was first found, a card before
// free text, so that the more definite reason is the one kept.
func (network *Network) Addresses() []*Address {
	if network == nil {
		return nil
	}

	found := make([]*Address, 0)
	seen := make(map[string]struct{})

	add := func(text string, field Field, contact *Contact) {
		for _, address := range email.Extract(text) {
			if _, ok := seen[address]; ok {
				continue
			}
			seen[address] = struct{}{}

			found = append(found, &Address{Address: address, Field: field, Contact: contact})
		}
	}

	for _, contact := range network.Contacts {
		if contact == nil {
			continue
		}

		for _, written := range contact.Emails {
			add(written, FieldEmail, contact)
		}
	}

	for _, line := range network.Remarks {
		add(line, FieldRemarks, nil)
	}

	for _, contact := range network.Contacts {
		if contact == nil {
			continue
		}

		for _, line := range contact.Remarks {
			add(line, FieldRemarks, contact)
		}
	}

	return found
}

// server is one registry and the addresses it answers for.
type server struct {
	prefix  netip.Prefix
	baseUrl *url.URL
}

// remarkLines flattens free text into its lines, leaving out the empty ones.
//
// A remark's title is left out: it is the registry's label for the text -- "description",
// "remarks" -- rather than anything somebody wrote.
func remarkLines(remarks []*remark) []string {
	lines := make([]string, 0)

	for _, item := range remarks {
		if item == nil {
			continue
		}

		for _, line := range item.Description {
			if line = strings.TrimSpace(line); line != "" {
				lines = append(lines, line)
			}
		}
	}

	return lines
}

// contacts flattens the parties a record names, and the parties they name in turn, into one list
// with each party once.
//
// A party named twice keeps the roles of both: RIPE names one person as the administrative and the
// technical contact in two places, and they are one contact in two roles.
func contacts(entities []*entity) []*Contact {
	byHandle := make(map[string]*Contact)
	found := make([]*Contact, 0)

	var walk func(entities []*entity, depth int)
	walk = func(entities []*entity, depth int) {
		if depth > maxContactDepth {
			return
		}

		for _, item := range entities {
			if item == nil {
				continue
			}

			roles := make([]string, 0, len(item.Roles))
			for _, role := range item.Roles {
				if role = strings.ToLower(strings.TrimSpace(role)); role != "" {
					roles = append(roles, role)
				}
			}

			// A party without a handle cannot be told from another, so each such one is its own.
			//
			// One named twice is one party, and what each mention says of it is kept: a registry may
			// mention a party first as a stub -- its handle and its roles, under the organisation it
			// belongs to -- and give its card only where it lists it in full.
			existing, ok := byHandle[item.Handle]
			if ok && item.Handle != "" {
				existing.Roles = append(existing.Roles, roles...)
				slices.Sort(existing.Roles)
				existing.Roles = slices.Compact(existing.Roles)

				if existing.Name == "" {
					existing.Name = vcardProperty(item.VcardArray, "fn")
				}

				if existing.Kind == "" {
					existing.Kind = strings.ToLower(vcardProperty(item.VcardArray, "kind"))
				}

				existing.Emails = appendNew(existing.Emails, vcardProperties(item.VcardArray, "email")...)
				existing.Remarks = appendNew(existing.Remarks, remarkLines(item.Remarks)...)
			} else {
				slices.Sort(roles)

				contact := &Contact{
					Handle:  item.Handle,
					Name:    vcardProperty(item.VcardArray, "fn"),
					Kind:    strings.ToLower(vcardProperty(item.VcardArray, "kind")),
					Roles:   slices.Compact(roles),
					Emails:  vcardProperties(item.VcardArray, "email"),
					Remarks: remarkLines(item.Remarks),
				}

				if item.Handle != "" {
					byHandle[item.Handle] = contact
				}
				found = append(found, contact)
			}

			walk(item.Entities, depth+1)
		}
	}

	walk(entities, 1)

	return found
}

// appendNew appends the values not already there, in order.
func appendNew(values []string, more ...string) []string {
	for _, value := range more {
		if !slices.Contains(values, value) {
			values = append(values, value)
		}
	}

	return values
}

// servers returns which registry answers for which addresses of the family, reading the list the
// first time with the client's options and the call's.
func (client *Client) servers(ctx context.Context, ipv6 bool, options []fetch_config.Option) ([]*server, error) {
	client.mutex.Lock()
	defer client.mutex.Unlock()

	cached := client.ipv4Servers
	bootstrapUrl := DefaultIpv4BootstrapUrl
	configured := client.config.Ipv4BootstrapUrl
	if ipv6 {
		cached = client.ipv6Servers
		bootstrapUrl = DefaultIpv6BootstrapUrl
		configured = client.config.Ipv6BootstrapUrl
	}

	if cached != nil {
		return cached, nil
	}

	if configured != nil {
		bootstrapUrl = configured.String()
	}

	// The client's own options without the RDAP content type: the list is plain JSON, served by IANA
	// rather than by a registry.
	_, list, err := altshiftHttpUtils.FetchJson[*bootstrap](
		ctx,
		bootstrapUrl,
		slices.Concat(client.config.FetchOptions, options)...,
	)
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("fetch json: %w", err), bootstrapUrl)
	}
	if list == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("bootstrap"), bootstrapUrl)
	}

	found := make([]*server, 0)

	for _, service := range list.Services {
		if len(service) < 2 || len(service[1]) == 0 {
			continue
		}

		// A registry may list several addresses. The HTTPS one is preferred where there is one.
		base := service[1][0]
		for _, candidate := range service[1] {
			if strings.HasPrefix(candidate, "https://") {
				base = candidate

				break
			}
		}

		baseUrl, err := url.Parse(base)
		if err != nil {
			continue
		}

		for _, written := range service[0] {
			prefix, err := netip.ParsePrefix(written)
			if err != nil {
				continue
			}

			found = append(found, &server{prefix: prefix.Masked(), baseUrl: baseUrl})
		}
	}

	// A list with nothing in it is not kept. Kept, it would answer every later lookup with "no
	// registry holds this" for as long as the process lived, which is a broken read passing for an
	// answer.
	if len(found) == 0 {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("bootstrap services"), bootstrapUrl)
	}

	if ipv6 {
		client.ipv6Servers = found
	} else {
		client.ipv4Servers = found
	}

	return found, nil
}

// bootstrap is the shape of a bootstrap list: each service is the keys it answers for -- here,
// prefixes -- then its base URLs.
type bootstrap struct {
	Services [][][]string `json:"services"`
}

// networkBaseUrl is the server to ask about the prefix: the client's own where it was given one, and
// otherwise the registry the bootstrap list names for the most specific prefix covering it. Nil is
// no registry: space nobody was allocated, such as a private range.
func (client *Client) networkBaseUrl(
	ctx context.Context,
	prefix netip.Prefix,
	options []fetch_config.Option,
) (*url.URL, error) {
	if client.baseUrl != nil {
		return client.baseUrl, nil
	}

	servers, err := client.servers(ctx, prefix.Addr().Is6(), options)
	if err != nil {
		return nil, fmt.Errorf("servers: %w", err)
	}

	var best *server
	for _, candidate := range servers {
		if candidate == nil || candidate.prefix.Bits() > prefix.Bits() || !candidate.prefix.Contains(prefix.Addr()) {
			continue
		}

		if best == nil || candidate.prefix.Bits() > best.prefix.Bits() {
			best = candidate
		}
	}

	if best == nil {
		return nil, nil
	}

	return best.baseUrl, nil
}

// Network returns the registry's record of the network the range or address belongs to, or nil where
// no registry holds one.
//
// The registry is the client's own where it was given one, and otherwise found from the bootstrap
// lists. Either way a registry asked about space another holds answers with a redirect, which is
// followed.
func (client *Client) Network(
	ctx context.Context,
	written string,
	options ...fetch_config.Option,
) (*Network, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("context err: %w", err)
	}

	if client == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("client"))
	}

	if strings.TrimSpace(written) == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("network"))
	}

	prefix, err := cidr.Parse(written)
	if err != nil {
		return nil, fmt.Errorf("cidr parse: %w", err)
	}

	baseUrl, err := client.networkBaseUrl(ctx, prefix, options)
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("network base url: %w", err), prefix.String())
	}
	if baseUrl == nil {
		return nil, nil
	}

	// The address and the length as two segments, so that the slash between them stays a slash.
	requestUrlString, err := joinUrl(baseUrl, NetworkPath, prefix.Addr().String(), strconv.Itoa(prefix.Bits()))
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("join url: %w", err), prefix.String())
	}

	_, response, err := altshiftHttpUtils.FetchJson[*network](
		ctx,
		requestUrlString,
		client.fetchOptions(options)...,
	)
	if err != nil {
		if notFound(err) {
			return nil, nil
		}

		return nil, altshiftErrors.New(fmt.Errorf("fetch json: %w", err), requestUrlString)
	}

	if response == nil {
		return nil, nil
	}

	networks, err := response.networks()
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("networks: %w", err), response.Handle)
	}

	return &Network{
		Handle:       response.Handle,
		Name:         response.Name,
		Status:       response.Type,
		StartAddress: response.StartAddress,
		EndAddress:   response.EndAddress,
		Country:      response.Country,
		Networks:     networks,
		Remarks:      remarkLines(response.Remarks),
		Contacts:     contacts(response.Entities),
	}, nil
}
