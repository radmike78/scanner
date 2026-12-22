package access

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"github.com/radmike78/scanner/internal/fileguard"
)

// Sign-in with SAML 2.0, which is how AWS IAM Identity Center, Google
// Workspace, Microsoft Entra ID, Okta, Ping, ADFS and Keycloak can all
// vouch for someone. Krino sends the browser to the provider with a
// request; the provider signs the person in and has the browser post back a
// signed statement of who they are. Krino never sees their password.
//
// The statement is believed only when all of this holds:
//
//   - it, or the response carrying it, is signed with one of the
//     certificates recorded when the provider was set up, and that
//     certificate is within its dates. A certificate that arrives inside
//     the message is ignored;
//   - what is read is exactly what was signed. The signature library hands
//     back the signed part as it was signed, and that is what the name,
//     groups and conditions are read from. Anything else in the message
//     is never looked at;
//   - it was issued by this provider, for this console, for the sign-in
//     this browser began, and is within its time limits.
//
// The signature itself is checked by github.com/russellhaering/goxmldsig,
// the library other SAML implementations in Go are built on, and not by
// code of Krino's own. Krino's part is what goes on around it: deciding
// which one signature is allowed to count and refusing every shape of
// message that leaves that in doubt, before the library sees it, and
// reading only what the library says was signed, after.
//
// Only sign-in that starts at Krino is accepted. A statement that arrives
// without having been asked for is refused.

const (
	nsSAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsSAML  = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsMD    = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsDS    = "http://www.w3.org/2000/09/xmldsig#"
	nsEC    = "http://www.w3.org/2001/10/xml-exc-c14n#"

	algExclusive = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algEnveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	bindRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	bindPost     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"

	samlMax = 512 << 10
)

// signatureAlgs are the signature methods accepted. SHA-1 is not among
// them.
var signatureAlgs = map[string]bool{
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":   true,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":   true,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": true,
}

// digestAlgs are the digests accepted. SHA-1 is not among them.
var digestAlgs = map[string]bool{
	"http://www.w3.org/2001/04/xmlenc#sha256":       true,
	"http://www.w3.org/2001/04/xmldsig-more#sha384": true,
	"http://www.w3.org/2001/04/xmlenc#sha512":       true,
}

// certificates reads the provider's signing certificates.
func (p Provider) certificates() ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, text := range p.IDPCerts {
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
		if err != nil {
			return nil, errors.New("one of the provider's certificates could not be read")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New("one of the provider's certificates could not be read")
		}
		if k, ok := cert.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
			return nil, errors.New("the provider signs with an RSA key under 2048 bits, which is not accepted")
		}
		out = append(out, cert)
	}
	return out, nil
}

type samlPending struct {
	request string
	binding [32]byte
	began   time.Time
}

type samlTicket struct {
	id      Identity
	err     error
	binding [32]byte
	made    time.Time
}

// SAML carries out sign-in through one SAML provider.
type SAML struct {
	cfg    Provider
	entity string
	acs    string
	certs  []*x509.Certificate
	now    func() time.Time

	mu      sync.Mutex
	waiting map[string]samlPending
	tickets map[string]samlTicket
}

// NewSAML prepares sign-in through a SAML provider. base is the address
// people open the console at.
func NewSAML(p Provider, base string) (*SAML, error) {
	if p.Kind != KindSAML {
		return nil, fmt.Errorf("%q is not a SAML provider", p.Name)
	}
	if _, err := endpoint(base); err != nil {
		return nil, fmt.Errorf("the console's own address %w", err)
	}
	certs, err := p.certificates()
	if err != nil {
		return nil, err
	}
	base = strings.TrimSuffix(base, "/") + "/auth/saml/" + p.Name
	return &SAML{cfg: p, entity: base + "/metadata", acs: base + "/acs", certs: certs, now: time.Now,
		waiting: map[string]samlPending{}, tickets: map[string]samlTicket{}}, nil
}

// Entity is the name the console goes by at the provider, and ACS the
// address the provider posts back to. Both are registered at the provider.
func (s *SAML) Entity() string { return s.entity }
func (s *SAML) ACS() string    { return s.acs }

// Expires says when the first of the provider's certificates runs out.
func (s *SAML) Expires() time.Time {
	var first time.Time
	for _, c := range s.certs {
		if first.IsZero() || c.NotAfter.Before(first) {
			first = c.NotAfter
		}
	}
	return first
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Metadata describes the console to the provider, in the form providers
// can import.
func (s *SAML) Metadata() []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<md:EntityDescriptor xmlns:md="` + nsMD + `" entityID="` + xmlText(s.entity) + `">` +
		`<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="` + nsSAMLP + `">` +
		`<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>` +
		`<md:AssertionConsumerService Binding="` + bindPost + `" Location="` + xmlText(s.acs) + `" index="0" isDefault="true"/>` +
		`</md:SPSSODescriptor></md:EntityDescriptor>` + "\n")
}

// Begin starts a sign-in. It returns the address at the provider to send
// the browser to, and a value to leave in that browser so that only it can
// finish what it began.
func (s *SAML) Begin() (addr, binding string, err error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	request := "_" + hex.EncodeToString(raw)
	relay, err := token()
	if err != nil {
		return "", "", err
	}
	if binding, err = token(); err != nil {
		return "", "", err
	}
	now := s.now()
	s.mu.Lock()
	for k, p := range s.waiting {
		if now.Sub(p.began) > providerWait {
			delete(s.waiting, k)
		}
	}
	if len(s.waiting) >= providerPending {
		s.mu.Unlock()
		return "", "", errors.New("too many sign-ins are waiting on the provider; try again in a few minutes")
	}
	s.waiting[relay] = samlPending{request: request, binding: sha256.Sum256([]byte(binding)), began: now}
	s.mu.Unlock()

	doc := `<samlp:AuthnRequest xmlns:samlp="` + nsSAMLP + `" xmlns:saml="` + nsSAML + `" ID="` + request + `" Version="2.0" IssueInstant="` +
		now.UTC().Format("2006-01-02T15:04:05Z") + `" Destination="` + xmlText(s.cfg.SSOURL) + `" AssertionConsumerServiceURL="` + xmlText(s.acs) +
		`" ProtocolBinding="` + bindPost + `"><saml:Issuer>` + xmlText(s.entity) + `</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>`
	var packed bytes.Buffer
	w, _ := flate.NewWriter(&packed, flate.DefaultCompression)
	_, _ = w.Write([]byte(doc))
	_ = w.Close()
	u, err := url.Parse(s.cfg.SSOURL)
	if err != nil {
		return "", "", err
	}
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(packed.Bytes()))
	q.Set("RelayState", relay)
	u.RawQuery = q.Encode()
	return u.String(), binding, nil
}

// Receive takes what the provider had the browser post back. When the
// statement in it can be believed, it returns a one-time ticket: the post
// comes from the provider's site, so the browser's own proof that it began
// this sign-in is only seen on the next step, Claim.
func (s *SAML) Receive(response, relay string) (string, error) {
	s.mu.Lock()
	p, ok := s.waiting[relay]
	delete(s.waiting, relay)
	s.mu.Unlock()
	if !ok || relay == "" || s.now().Sub(p.began) > providerWait {
		return "", errors.New("that sign-in was not started here, or took too long. Start again")
	}
	if len(response) > samlMax {
		return "", errors.New("the provider's answer is too large")
	}
	doc, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(response), ""))
	if err != nil {
		return "", errors.New("the provider's answer could not be read")
	}
	id, err := s.verify(doc, p.request)
	if err != nil {
		return "", err
	}
	ticket, terr := token()
	if terr != nil {
		return "", terr
	}
	now := s.now()
	s.mu.Lock()
	for k, t := range s.tickets {
		if now.Sub(t.made) > 2*time.Minute {
			delete(s.tickets, k)
		}
	}
	s.tickets[ticket] = samlTicket{id: id, err: err, binding: p.binding, made: now}
	s.mu.Unlock()
	return ticket, nil
}

// Claim finishes a sign-in for the browser that began it, and returns who
// signed in. ErrNoRole comes with the identity, so it can be recorded.
func (s *SAML) Claim(ticket, binding string) (Identity, error) {
	s.mu.Lock()
	t, ok := s.tickets[ticket]
	delete(s.tickets, ticket)
	s.mu.Unlock()
	got := sha256.Sum256([]byte(binding))
	if !ok || subtle.ConstantTimeCompare(got[:], t.binding[:]) != 1 || s.now().Sub(t.made) > 2*time.Minute {
		return Identity{}, errors.New("that sign-in was not started in this browser, or took too long. Start again")
	}
	return t.id, t.err
}

func samlRefused(why string) error {
	return fmt.Errorf("the provider's statement of who signed in was not accepted: %s", why)
}

// named reports whether an element has this name in this namespace.
func named(e *etree.Element, ns, tag string) bool {
	return e != nil && e.Tag == tag && e.NamespaceURI() == ns
}

// only returns the one child with this name, or nil when there is none or
// more than one.
func only(e *etree.Element, ns, tag string) *etree.Element {
	var found *etree.Element
	for _, c := range e.ChildElements() {
		if named(c, ns, tag) {
			if found != nil {
				return nil
			}
			found = c
		}
	}
	return found
}

// every visits an element and everything in it.
func every(e *etree.Element, visit func(*etree.Element)) {
	visit(e)
	for _, c := range e.ChildElements() {
		every(c, visit)
	}
}

// signedPart finds the one part of a response whose signature is allowed to
// count, has the signature library check it, and returns that part exactly
// as it was signed. Everything read afterwards is read from what this
// returns.
//
// The library answers one question: is this element signed by this
// certificate. Which element to ask about, and whether the message leaves
// any doubt about that, is settled here first, on the same reading of the
// message the library is then given.
func (s *SAML) signedPart(doc []byte) ([]byte, error) {
	tree := etree.NewDocument()
	tree.ReadSettings = etree.ReadSettings{ValidateInput: true, MaxDepth: xmlDepth}
	if err := tree.ReadFromBytes(doc); err != nil || !named(tree.Root(), nsSAMLP, "Response") {
		return nil, samlRefused("it is not a SAML response")
	}
	top := tree.Root()
	assertion := only(top, nsSAML, "Assertion")
	if assertion == nil {
		return nil, samlRefused("it does not hold exactly one statement")
	}
	// The statement's own signature counts when it has one. Otherwise the
	// signature on the whole response does.
	target := top
	if only(assertion, nsDS, "Signature") != nil {
		target = assertion
	}
	// Exactly one signature anywhere in that part, and in the usual
	// place: nothing for a second reader to choose differently.
	sig := only(target, nsDS, "Signature")
	signatures := 0
	every(target, func(e *etree.Element) {
		if e.Tag == "Signature" {
			signatures++
		}
	})
	switch {
	case sig == nil && signatures == 0:
		return nil, samlRefused("it is not signed. Set the provider to sign its assertions")
	case sig == nil || signatures != 1:
		return nil, samlRefused("it is not signed in the usual place")
	}
	info := only(sig, nsDS, "SignedInfo")
	if info == nil || only(sig, nsDS, "SignatureValue") == nil {
		return nil, samlRefused("its signature is incomplete")
	}
	if method := only(info, nsDS, "CanonicalizationMethod"); method == nil || method.SelectAttrValue("Algorithm", "") != algExclusive {
		return nil, samlRefused("it is written out for signing in a way Krino does not accept")
	}
	sigAlg := ""
	if m := only(info, nsDS, "SignatureMethod"); m != nil {
		sigAlg = m.SelectAttrValue("Algorithm", "")
	}
	if !signatureAlgs[sigAlg] {
		if strings.HasSuffix(sigAlg, "sha1") {
			return nil, samlRefused("it is signed with SHA-1, which is no longer safe. Set the provider to sign with SHA-256")
		}
		return nil, samlRefused("it is signed in a way Krino does not accept")
	}
	// The signature names what it covers by ID. It has to name this part,
	// and no other part may carry that ID: the same ID on two elements is
	// how a signed part is swapped for an unsigned one.
	id, ids := "", 0
	for _, a := range target.Attr {
		if a.Key == "ID" {
			id, ids = a.Value, ids+1
			if a.Space != "" {
				ids++
			}
		}
	}
	ref := only(info, nsDS, "Reference")
	if ref == nil || ids != 1 || id == "" || ref.SelectAttrValue("URI", "") != "#"+id {
		return nil, samlRefused("its signature does not cover it")
	}
	same := 0
	every(top, func(e *etree.Element) {
		for _, a := range e.Attr {
			if a.Key == "ID" && a.Value == id {
				same++
			}
		}
	})
	if same != 1 {
		return nil, samlRefused("two parts of it carry the same ID")
	}
	transforms := only(ref, nsDS, "Transforms")
	if transforms == nil {
		return nil, samlRefused("its signature is incomplete")
	}
	enveloped, exclusive := false, false
	for _, t := range transforms.ChildElements() {
		switch {
		case !named(t, nsDS, "Transform"):
			return nil, samlRefused("its signature is incomplete")
		case t.SelectAttrValue("Algorithm", "") == algEnveloped:
			enveloped = true
		case t.SelectAttrValue("Algorithm", "") == algExclusive:
			exclusive = true
		default:
			return nil, samlRefused("it is prepared for signing in a way Krino does not accept")
		}
	}
	if !enveloped || !exclusive {
		return nil, samlRefused("it is written out for signing in a way Krino does not accept")
	}
	if m := only(ref, nsDS, "DigestMethod"); m == nil || !digestAlgs[m.SelectAttrValue("Algorithm", "")] {
		return nil, samlRefused("it is summarised for signing in a way Krino does not accept")
	}

	// The part is lifted out with the namespaces it was written under.
	around, err := etreeutils.NSBuildParentContext(target)
	if err != nil {
		return nil, samlRefused("it could not be read")
	}
	part, err := etreeutils.NSDetatch(around, target)
	if err != nil {
		return nil, samlRefused("it could not be read")
	}
	// A certificate inside the message is not part of what is signed and
	// is never used: only the certificates recorded for the provider are.
	if own := only(part, nsDS, "Signature"); own != nil {
		for _, c := range own.ChildElements() {
			if c.Tag == "KeyInfo" {
				own.RemoveChild(c)
			}
		}
	}
	now, current := s.now(), 0
	for _, cert := range s.certs {
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			continue
		}
		current++
		check := &dsig.ValidationContext{
			CertificateStore: &dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}},
			IdAttribute:      "ID",
			Clock:            dsig.NewFakeClockAt(now),
		}
		signed, err := check.Validate(part)
		if err != nil || signed == nil {
			continue
		}
		// What comes back is the signed part and nothing else. It is
		// written out once more in the one form, for Krino's own reader.
		exact, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(signed)
		if err != nil {
			return nil, samlRefused("it could not be read back")
		}
		return exact, nil
	}
	if current == 0 {
		return nil, samlRefused("the provider's signing certificate recorded here has passed its end date. Set the provider up again with its current metadata")
	}
	return nil, samlRefused("it was changed after it was signed, or is not signed with the provider's certificate. If the provider replaced its certificate, set the provider up again")
}

// attrOr is attr for an element that may be missing.
func (n *xnode) attrOr(local string) string {
	if n == nil {
		return ""
	}
	return n.attr(local)
}

func samlTime(v string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, v)
	return t, err == nil
}

// verify believes a response only after every check has passed.
func (s *SAML) verify(doc []byte, request string) (Identity, error) {
	root, err := parseXML(doc)
	if err != nil || !root.is(nsSAMLP, "Response") {
		return Identity{}, samlRefused("it is not a SAML response")
	}
	if code := root.one(nsSAMLP, "Status").one2(nsSAMLP, "StatusCode").attrOr("Value"); code != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		return Identity{}, errors.New("the provider did not sign the person in")
	}
	if len(root.all(nsSAML, "EncryptedAssertion")) > 0 {
		return Identity{}, samlRefused("it is encrypted, which Krino does not read. Turn assertion encryption off at the provider; the connection is already encrypted")
	}
	assertion := root.one(nsSAML, "Assertion")
	if assertion == nil {
		return Identity{}, samlRefused("it does not hold exactly one statement")
	}
	// Either the statement is signed, or the whole response carrying it is.
	exact, err := s.signedPart(doc)
	if err != nil {
		return Identity{}, err
	}
	signed, err := parseXML(exact)
	switch {
	case err != nil:
		return Identity{}, samlRefused("it could not be read back")
	case signed.is(nsSAML, "Assertion"):
		assertion = signed
	case signed.is(nsSAMLP, "Response"):
		// The whole response was signed, so its status is read again
		// from what was signed.
		if code := signed.one(nsSAMLP, "Status").one2(nsSAMLP, "StatusCode").attrOr("Value"); code != "urn:oasis:names:tc:SAML:2.0:status:Success" {
			return Identity{}, errors.New("the provider did not sign the person in")
		}
		if assertion = signed.one(nsSAML, "Assertion"); assertion == nil {
			return Identity{}, samlRefused("it does not hold exactly one statement")
		}
	default:
		return Identity{}, samlRefused("it could not be read back")
	}

	// From here on, only the signed statement is read.
	now, skew := s.now(), clockSkew
	if assertion.attr("Version") != "2.0" || assertion.one(nsSAML, "Issuer").text() != s.cfg.IDPEntity {
		return Identity{}, samlRefused("it was issued by somebody else")
	}
	cond := assertion.one(nsSAML, "Conditions")
	if cond == nil {
		return Identity{}, samlRefused("it does not say who it is for")
	}
	if v := cond.attr("NotBefore"); v != "" {
		if t, ok := samlTime(v); !ok || now.Add(skew).Before(t) {
			return Identity{}, samlRefused("it is not valid yet; check this machine's clock")
		}
	}
	if t, ok := samlTime(cond.attr("NotOnOrAfter")); !ok || !now.Add(-skew).Before(t) {
		return Identity{}, samlRefused("it has expired")
	}
	restrictions := cond.all(nsSAML, "AudienceRestriction")
	if len(restrictions) == 0 {
		return Identity{}, samlRefused("it does not say who it is for")
	}
	for _, r := range restrictions {
		forUs := false
		for _, a := range r.all(nsSAML, "Audience") {
			forUs = forUs || a.text() == s.entity
		}
		if !forUs {
			return Identity{}, samlRefused("it was issued for a different application. At the provider, the audience (entity ID) for Krino is " + s.entity)
		}
	}
	subject := assertion.one(nsSAML, "Subject")
	nameID := subject.one2(nsSAML, "NameID")
	if subject == nil || nameID.text() == "" {
		return Identity{}, samlRefused("it does not say who signed in")
	}
	answered := false
	for _, c := range subject.all(nsSAML, "SubjectConfirmation") {
		data := c.one(nsSAML, "SubjectConfirmationData")
		t, ok := samlTime(data.attrOr("NotOnOrAfter"))
		answered = answered || c.attr("Method") == "urn:oasis:names:tc:SAML:2.0:cm:bearer" && ok && now.Add(-skew).Before(t) &&
			data.attrOr("Recipient") == s.acs && subtle.ConstantTimeCompare([]byte(data.attrOr("InResponseTo")), []byte(request)) == 1
	}
	if !answered {
		return Identity{}, samlRefused("it does not answer the sign-in this browser began")
	}

	attrs := map[string][]string{}
	for _, st := range assertion.all(nsSAML, "AttributeStatement") {
		for _, a := range st.all(nsSAML, "Attribute") {
			var values []string
			for _, v := range a.all(nsSAML, "AttributeValue") {
				if t := v.text(); t != "" && len(values) < 2000 {
					values = append(values, t)
				}
			}
			for _, name := range []string{a.attr("Name"), a.attr("FriendlyName")} {
				if name != "" {
					attrs[name] = append(attrs[name], values...)
					if lower := strings.ToLower(name); lower != name {
						attrs["\x00"+lower] = append(attrs["\x00"+lower], values...)
					}
				}
			}
		}
	}
	// pick reads the attribute an administrator named, or else the first
	// of the usual names that is there, whatever its capitals.
	pick := func(named string, usual ...string) []string {
		if named != "" {
			return attrs[named]
		}
		var out []string
		for _, u := range usual {
			out = append(out, attrs[u]...)
			if lower := strings.ToLower(u); lower != u || len(attrs[u]) == 0 {
				out = append(out, attrs["\x00"+lower]...)
			}
		}
		return out
	}
	first := func(v []string) string {
		if len(v) > 0 {
			return v[0]
		}
		return ""
	}
	id := Identity{Subject: nameID.text()}
	id.Email = strings.ToLower(first(pick(s.cfg.EmailAttribute, "email", "mail", "emailaddress",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "urn:oid:0.9.2342.19200300.100.1.3")))
	format := nameID.attr("Format")
	if id.Email == "" && (strings.HasSuffix(format, ":emailAddress") || strings.Count(id.Subject, "@") == 1 && !strings.ContainsAny(id.Subject, " <>")) {
		id.Email = strings.ToLower(id.Subject)
	}
	id.Name = id.Subject
	if id.Email != "" && (strings.HasSuffix(format, ":transient") || strings.HasSuffix(format, ":persistent")) {
		id.Name = id.Email // the subject is a made-up identifier
	}
	id.Name = clip(strings.ToLower(strings.TrimSpace(id.Name)))
	id.Display = first(pick("", "displayName", "name", "http://schemas.microsoft.com/identity/claims/displayname",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "urn:oid:2.16.840.1.113730.3.1.241", "cn"))
	if id.Display == "" {
		id.Display = strings.TrimSpace(first(pick("", "givenName", "firstName", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname")) + " " +
			first(pick("", "surname", "sn", "lastName", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname")))
	}
	id.Groups = pick(s.cfg.GroupsAttribute, "groups", "group", "memberOf", "Role", "roles",
		"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
		"http://schemas.xmlsoap.org/claims/Group", "urn:oid:1.3.6.1.4.1.5923.1.5.1.1")
	return id, nil
}

// one2 is one for an element that may be missing.
func (n *xnode) one2(ns, local string) *xnode {
	if n == nil {
		return nil
	}
	return n.one(ns, local)
}

// IDPMetadata is what Krino needs from a provider's description of itself.
type IDPMetadata struct {
	Entity string
	SSOURL string
	Certs  []string
}

// ParseIDPMetadata reads a SAML provider's metadata file.
func ParseIDPMetadata(data []byte) (IDPMetadata, error) {
	var out IDPMetadata
	root, err := parseXML(data)
	if err != nil {
		return out, errors.New("that is not SAML metadata: " + err.Error())
	}
	entity := root
	if root.is(nsMD, "EntitiesDescriptor") {
		entity = nil
		for _, e := range root.all(nsMD, "EntityDescriptor") {
			if len(e.all(nsMD, "IDPSSODescriptor")) > 0 && entity == nil {
				entity = e
			}
		}
	}
	if !entity.is(nsMD, "EntityDescriptor") {
		return out, errors.New("that is not SAML metadata for an identity provider")
	}
	idp := entity.one(nsMD, "IDPSSODescriptor")
	if idp == nil {
		return out, errors.New("that metadata does not describe an identity provider. Use the provider's metadata, not the console's own")
	}
	out.Entity = entity.attr("entityID")
	for _, sso := range idp.all(nsMD, "SingleSignOnService") {
		if sso.attr("Binding") == bindRedirect && out.SSOURL == "" {
			out.SSOURL = sso.attr("Location")
		}
	}
	if out.SSOURL == "" {
		return out, errors.New("the provider's metadata offers no sign-in address Krino can send a browser to (HTTP-Redirect)")
	}
	for _, key := range idp.all(nsMD, "KeyDescriptor") {
		if key.attr("use") == "encryption" {
			continue
		}
		key.walk(func(n *xnode) {
			if n.is(nsDS, "X509Certificate") {
				out.Certs = append(out.Certs, strings.Join(strings.Fields(n.text()), ""))
			}
		})
	}
	if out.Entity == "" || len(out.Certs) == 0 {
		return out, errors.New("the provider's metadata is missing its entity ID or its signing certificate")
	}
	return out, nil
}

// ReadIDPMetadata reads a provider's metadata from a file, or from an
// https address. It is read once, when the provider is set up, and what it
// says is recorded: the certificate is not fetched again at sign-in.
func ReadIDPMetadata(ctx context.Context, from, caFile string) (IDPMetadata, error) {
	var data []byte
	if !strings.Contains(from, "://") {
		raw, err := fileguard.Read(from, samlMax, false)
		if err != nil {
			return IDPMetadata{}, fmt.Errorf("the metadata file %s could not be read: %w", from, err)
		}
		data = raw
	} else {
		u, err := endpoint(from)
		if err != nil {
			return IDPMetadata{}, fmt.Errorf("the metadata address %w", err)
		}
		client, err := providerClient(caFile)
		if err != nil {
			return IDPMetadata{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return IDPMetadata{}, err
		}
		res, err := client.Do(req)
		if err != nil {
			return IDPMetadata{}, fmt.Errorf("the provider's metadata could not be fetched: %w", err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return IDPMetadata{}, fmt.Errorf("the provider answered %s for its metadata", res.Status)
		}
		if data, err = io.ReadAll(io.LimitReader(res.Body, samlMax)); err != nil {
			return IDPMetadata{}, err
		}
	}
	return ParseIDPMetadata(data)
}
