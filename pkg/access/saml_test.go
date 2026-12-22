package access

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestXMLIsWrittenOutInTheOneFormSignaturesUse(t *testing.T) {
	// The first is the example in the Exclusive XML Canonicalization
	// recommendation: only the namespaces the part itself uses are kept.
	for _, c := range []struct{ doc, part, want string }{
		{`<n0:local xmlns:n0="foo:bar" xmlns:n3="ftp://example.org"><n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"/></n1:elem2></n0:local>`, "elem2",
			`<n1:elem2 xmlns:n1="http://example.net" xml:lang="en"><n3:stuff xmlns:n3="ftp://example.org"></n3:stuff></n1:elem2>`},
		{`<e b="2"  a='1' xmlns:z="u:z" z:c="3" xmlns:unused="u:u">a &amp; b &lt; c > d<!-- gone --><![CDATA[<x>]]></e>`, "e",
			`<e xmlns:z="u:z" a="1" b="2" z:c="3">a &amp; b &lt; c &gt; d&lt;x&gt;</e>`},
		{`<a xmlns="u:a"><b xmlns=""><c/></b><d/></a>`, "a", `<a xmlns="u:a"><b xmlns=""><c></c></b><d></d></a>`},
		{`<p:a xmlns:p="u:p" xmlns="u:d"><b at="x&#10;y&quot;"/></p:a>`, "a", `<p:a xmlns:p="u:p"><b xmlns="u:d" at="x&#xA;y&quot;"></b></p:a>`},
		{`<p:a xmlns:p="u:p" xmlns:q="u:q"><p:b q:x="1"/><p:c/></p:a>`, "b", `<p:b xmlns:p="u:p" xmlns:q="u:q" q:x="1"></p:b>`},
	} {
		root, err := parseXML([]byte(c.doc))
		if err != nil {
			t.Fatalf("%s: %v", c.doc, err)
		}
		var part *xnode
		root.walk(func(n *xnode) {
			if n.local == c.part && part == nil {
				part = n
			}
		})
		if got := string(part.canonical(nil, nil)); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.doc, got, c.want)
		}
	}
	// A prefix the signer asked to keep is kept even where unused.
	root, _ := parseXML([]byte(`<p:a xmlns:p="u:p" xmlns:xs="u:xs"><p:b>xs:string</p:b></p:a>`))
	if got := string(root.canonical(nil, []string{"xs"})); got != `<p:a xmlns:p="u:p" xmlns:xs="u:xs"><p:b>xs:string</p:b></p:a>` {
		t.Errorf("with a kept prefix: %s", got)
	}
	for what, bad := range map[string]string{
		"a document type":          `<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`,
		"an entity of its own":     `<a>&nope;</a>`,
		"a processing instruction": `<a><?php echo 1 ?></a>`,
		"two documents":            `<a/><b/>`,
		"an unclosed element":      `<a><b></a>`,
		"an undeclared prefix":     `<p:a/>`,
		"the same attribute twice": `<a xmlns:p="u" xmlns:q="u" p:x="1" q:x="2"/>`,
		"text outside":             `<a/>trailing`,
		"another encoding":         `<?xml version="1.0" encoding="UTF-16"?><a/>`,
		"not XML":                  `hello`,
	} {
		if _, err := parseXML([]byte(bad)); err == nil {
			t.Errorf("%s was read", what)
		}
	}
}

// idp is a SAML identity provider for tests. It signs real statements with
// a real key; what goes in them is up to each test.
type idp struct {
	t    *testing.T
	key  *rsa.PrivateKey
	cert string
}

func newIDP(t *testing.T) *idp {
	t.Helper()
	return newIDPUntil(t, time.Now().Add(24*time.Hour))
}

// newIDPUntil is a provider whose certificate ends at a time of the test's
// choosing.
func newIDPUntil(t *testing.T, end time.Time) *idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"}, NotBefore: end.Add(-48 * time.Hour), NotAfter: end}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &idp{t: t, key: key, cert: base64.StdEncoding.EncodeToString(der)}
}

const (
	idpEntity = "https://idp.example.com/metadata"
	spBase    = "https://krino.example.com"
)

func (i *idp) provider(change func(*Provider)) *SAML {
	i.t.Helper()
	p := Provider{Name: "corp", Kind: KindSAML, IDPEntity: idpEntity, SSOURL: "https://idp.example.com/sso?tenant=1", IDPCerts: []string{i.cert},
		Groups: map[string]Role{"platform": Admin, "audit": Auditor}}
	if change != nil {
		change(&p)
	}
	if err := p.check(func(r Role) bool { return r.BuiltIn() }); err != nil {
		i.t.Fatal(err)
	}
	s, err := NewSAML(p, spBase)
	if err != nil {
		i.t.Fatal(err)
	}
	return s
}

// statement is what goes into a response; the zero value is a good one.
type statement struct {
	request, nameID, issuer, audience, recipient, status string
	groups                                               []string
	notOnOrAfter                                         time.Time
	signResponse, unsigned                               bool
	// signBoth signs the statement and then the response around it.
	signBoth bool
	sigAlg   string
	key      *rsa.PrivateKey
	// advice is put inside the statement before it is signed.
	advice string
	// sigEdit changes the signature's own settings before signing, so
	// that what is signed says something Krino should not accept.
	sigEdit func(string) string
}

const sigTemplate = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="SIGALG"/><ds:Reference URI="#REFID"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="xs"/></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>DIGEST-REFID</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>SIGVALUE-REFID</ds:SignatureValue></ds:Signature>`

// response builds and signs a response the way a provider does.
func (i *idp) response(st statement) string {
	i.t.Helper()
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&st.nameID, "Ada.L@corp.example")
	def(&st.issuer, idpEntity)
	def(&st.audience, spBase+"/auth/saml/corp/metadata")
	def(&st.recipient, spBase+"/auth/saml/corp/acs")
	def(&st.status, "urn:oasis:names:tc:SAML:2.0:status:Success")
	def(&st.sigAlg, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
	if st.groups == nil {
		st.groups = []string{"staff", "platform"}
	}
	if st.notOnOrAfter.IsZero() {
		st.notOnOrAfter = time.Now().Add(5 * time.Minute)
	}
	if st.key == nil {
		st.key = i.key
	}
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	now := time.Now()
	var groups string
	for _, g := range st.groups {
		groups += `<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">` + g + `</saml:AttributeValue>`
	}
	sigA, sigR := "", ""
	if !st.unsigned {
		tmpl := strings.ReplaceAll(sigTemplate, "SIGALG", st.sigAlg)
		if st.signResponse || st.signBoth {
			sigR = strings.Replace(strings.ReplaceAll(tmpl, "REFID", "resp1"), "#resp1", "#REF", 1)
		}
		if !st.signResponse || st.signBoth {
			sigA = strings.Replace(strings.ReplaceAll(tmpl, "REFID", "assert1"), "#assert1", "#REF", 1)
		}
		if st.sigEdit != nil {
			sigA, sigR = st.sigEdit(sigA), st.sigEdit(sigR)
		}
		sigA, sigR = strings.Replace(sigA, "#REF", "#assert1", 1), strings.Replace(sigR, "#REF", "#resp1", 1)
	}
	if st.advice != "" {
		st.advice = "<saml:Advice>" + st.advice + "</saml:Advice>"
	}
	doc := `<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="resp1" Version="2.0" IssueInstant="` + stamp(now) + `" Destination="` + st.recipient + `" InResponseTo="` + st.request + `">
  <saml:Issuer>` + st.issuer + `</saml:Issuer>` + sigR + `
  <samlp:Status><samlp:StatusCode Value="` + st.status + `"/></samlp:Status>
  <saml:Assertion ID="assert1" Version="2.0" IssueInstant="` + stamp(now) + `">
    <saml:Issuer>` + st.issuer + `</saml:Issuer>` + sigA + `
    <saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">` + st.nameID + `</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="` + st.request + `" NotOnOrAfter="` + stamp(st.notOnOrAfter) + `" Recipient="` + st.recipient + `"/></saml:SubjectConfirmation></saml:Subject>
    <saml:Conditions NotBefore="` + stamp(now.Add(-time.Minute)) + `" NotOnOrAfter="` + stamp(st.notOnOrAfter) + `"><saml:AudienceRestriction><saml:Audience>` + st.audience + `</saml:Audience></saml:AudienceRestriction></saml:Conditions>` + st.advice + `
    <saml:AuthnStatement AuthnInstant="` + stamp(now) + `"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="displayName"><saml:AttributeValue>Ada Lovelace</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><saml:AttributeValue>Ada@Corp.Example</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="Groups">` + groups + `</saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`
	if st.unsigned {
		return doc
	}
	// sign fills in one part's signature: the digest of the part without
	// its signature, then the signature over that.
	sign := func(doc, id string, whole bool) string {
		find := func(doc string) (target, sig *xnode) {
			root, err := parseXML([]byte(doc))
			if err != nil {
				i.t.Fatal(err)
			}
			target = root
			if !whole {
				target = root.one(nsSAML, "Assertion")
			}
			for _, p := range target.parts {
				if p.node != nil && p.node.local == "Signature" {
					return target, p.node
				}
			}
			i.t.Fatal("nothing to sign with")
			return nil, nil
		}
		// The signer does what its settings say, weak ones included, so
		// that a weak setting is refused for being weak and not because
		// the arithmetic happened not to match.
		summed := func(weak bool, data []byte) (crypto.Hash, []byte) {
			if weak {
				sum := sha1.Sum(data)
				return crypto.SHA1, sum[:]
			}
			sum := sha256.Sum256(data)
			return crypto.SHA256, sum[:]
		}
		target, sig := find(doc)
		settings := string(sig.canonical(nil, nil))
		_, digest := summed(strings.Contains(settings, `DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"`), target.canonical(sig, []string{"xs"}))
		doc = strings.Replace(doc, "DIGEST-"+id, base64.StdEncoding.EncodeToString(digest), 1)
		_, sig = find(doc)
		var info *xnode
		for _, p := range sig.parts {
			if p.node != nil && p.node.local == "SignedInfo" {
				info = p.node
			}
		}
		// Written out the older way, every namespace in reach is carried.
		var carried []string
		if strings.Contains(settings, "REC-xml-c14n-20010315") {
			carried = []string{"saml", "samlp"}
		}
		hash, sum := summed(strings.HasSuffix(st.sigAlg, "rsa-sha1"), info.canonical(nil, carried))
		value, err := rsa.SignPKCS1v15(rand.Reader, st.key, hash, sum)
		if err != nil {
			i.t.Fatal(err)
		}
		return strings.Replace(doc, "SIGVALUE-"+id, base64.StdEncoding.EncodeToString(value), 1)
	}
	// The statement first: the response's signature covers the signed statement.
	if sigA != "" {
		doc = sign(doc, "assert1", false)
	}
	if sigR != "" {
		doc = sign(doc, "resp1", true)
	}
	return doc
}

// begin starts a sign-in and returns what the provider would be sent.
func begin(t *testing.T, s *SAML) (request, relay, binding string) {
	t.Helper()
	addr, binding, err := s.Begin()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(addr)
	q := u.Query()
	if u.Host != "idp.example.com" || q.Get("tenant") != "1" || len(q.Get("RelayState")) < 40 {
		t.Fatalf("the browser is sent to %s", addr)
	}
	packed, err := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(packed)))
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseXML(raw)
	if err != nil || !root.is(nsSAMLP, "AuthnRequest") || root.attr("AssertionConsumerServiceURL") != spBase+"/auth/saml/corp/acs" ||
		root.one(nsSAML, "Issuer").text() != spBase+"/auth/saml/corp/metadata" || root.attr("Destination") != "https://idp.example.com/sso?tenant=1" {
		t.Fatalf("the request to the provider: %s (%v)", raw, err)
	}
	return root.attr("ID"), q.Get("RelayState"), binding
}

// through takes one statement all the way: asked for, posted back, claimed.
func through(t *testing.T, i *idp, s *SAML, change func(*statement), tamper func(string) string) (vouched, error) {
	t.Helper()
	request, relay, binding := begin(t, s)
	st := statement{request: request}
	if change != nil {
		change(&st)
	}
	doc := i.response(st)
	if tamper != nil {
		doc = tamper(doc)
	}
	ticket, err := s.Receive(base64.StdEncoding.EncodeToString([]byte(doc)), relay)
	if err != nil {
		return vouched{}, err
	}
	id, err := s.Claim(ticket, binding)
	return roled(s.cfg, id, err)
}

func TestSigningInWithSAMLGivesTheMappedRoles(t *testing.T) {
	i := newIDP(t)
	for _, whole := range []bool{false, true} {
		id, err := through(t, i, i.provider(nil), func(st *statement) { st.signResponse = whole }, nil)
		if err != nil {
			t.Fatalf("signed response=%v: %v", whole, err)
		}
		if len(id.Roles) != 1 || id.Roles[0] != Admin || id.Name != "ada.l@corp.example" || id.Display != "Ada Lovelace" || id.Email != "ada@corp.example" || len(id.Groups) != 2 {
			t.Errorf("signed response=%v: %+v", whole, id)
		}
	}
	// A provider set to sign both the statement and the response.
	if id, err := through(t, i, i.provider(nil), func(st *statement) { st.signBoth = true }, nil); err != nil || id.Name != "ada.l@corp.example" || id.Roles[0] != Admin {
		t.Errorf("statement and response both signed: %+v %v", id, err)
	}
	// A certificate that comes inside the message is not looked at, so
	// whatever is put there changes nothing about a statement the
	// provider did sign.
	for what, inside := range map[string]string{"a name only": `<ds:KeyName>some-key</ds:KeyName>`, "nothing": ``, "something that is not a certificate": `<ds:X509Data><ds:X509Certificate>bm90IGEgY2VydGlmaWNhdGU=</ds:X509Certificate></ds:X509Data>`,
		"somebody else's certificate": `<ds:X509Data><ds:X509Certificate>` + newIDP(t).cert + `</ds:X509Certificate></ds:X509Data>`} {
		tamper := func(doc string) string {
			return strings.Replace(doc, `</ds:SignatureValue>`, `</ds:SignatureValue><ds:KeyInfo>`+inside+`</ds:KeyInfo>`, 1)
		}
		if id, err := through(t, i, i.provider(nil), nil, tamper); err != nil || id.Name != "ada.l@corp.example" {
			t.Errorf("a signed statement carrying %s as its key: %+v %v", what, id, err)
		}
	}
	// A provider that is replacing its certificate has two for a while.
	// Either signs; a third does not.
	old, stranger := newIDP(t), newIDP(t)
	both := i.provider(func(p *Provider) { p.IDPCerts = []string{old.cert, i.cert} })
	for what, signer := range map[string]*idp{"the new certificate": i, "the old certificate": old} {
		if id, err := through(t, signer, both, nil, nil); err != nil || id.Name != "ada.l@corp.example" {
			t.Errorf("two certificates recorded, signed with %s: %+v %v", what, id, err)
		}
	}
	if id, err := through(t, stranger, both, nil, nil); err == nil || id.Name != "" {
		t.Errorf("two certificates recorded, signed with neither: %+v %v", id, err)
	}
	// A certificate past its end date is not believed, and the reason
	// given is that one, so whoever runs Krino knows what to do.
	lapsed := newIDPUntil(t, time.Now().Add(-time.Hour))
	if id, err := through(t, lapsed, lapsed.provider(nil), nil, nil); err == nil || id.Name != "" || !strings.Contains(err.Error(), "end date") {
		t.Errorf("signed with a certificate past its end date: %+v %v", id, err)
	}
	// With one lapsed and one current, the current one still signs people in.
	if id, err := through(t, i, i.provider(func(p *Provider) { p.IDPCerts = []string{lapsed.cert, i.cert} }), nil, nil); err != nil || id.Name != "ada.l@corp.example" {
		t.Errorf("a lapsed certificate beside a current one: %+v %v", id, err)
	}
	if id, err := through(t, lapsed, i.provider(func(p *Provider) { p.IDPCerts = []string{lapsed.cert, i.cert} }), nil, nil); err == nil || id.Name != "" {
		t.Errorf("signed with the lapsed one of two certificates: %+v %v", id, err)
	}
	// In no mapped group: vouched for, but given nothing.
	id, err := through(t, i, i.provider(nil), func(st *statement) { st.groups = []string{"sales"} }, nil)
	if !errors.Is(err, ErrNoRole) || len(id.Roles) != 0 || id.Name != "ada.l@corp.example" {
		t.Errorf("no mapped group: %+v %v", id, err)
	}
	// By address, by domain, and by a named attribute.
	if id, err := through(t, i, i.provider(func(p *Provider) { p.Groups, p.People = nil, map[string]Role{"ADA@corp.example": Auditor} }), nil, nil); err != nil || id.Roles[0] != Auditor {
		t.Errorf("by address: %+v %v", id, err)
	}
	if id, err := through(t, i, i.provider(func(p *Provider) { p.Groups, p.Domains = nil, map[string]Role{"corp.example": User} }), nil, nil); err != nil || id.Roles[0] != User {
		t.Errorf("by domain: %+v %v", id, err)
	}
	if _, err := through(t, i, i.provider(func(p *Provider) { p.GroupsAttribute = "memberOf" }), nil, nil); !errors.Is(err, ErrNoRole) {
		t.Errorf("groups read from an attribute that was not the one named: %v", err)
	}
	// What the console tells the provider about itself.
	md := string(i.provider(nil).Metadata())
	if !strings.Contains(md, `entityID="https://krino.example.com/auth/saml/corp/metadata"`) || !strings.Contains(md, `Location="https://krino.example.com/auth/saml/corp/acs"`) {
		t.Errorf("metadata: %s", md)
	}
	if _, err := parseXML([]byte(md)); err != nil {
		t.Errorf("the console's own metadata is not XML: %v", err)
	}
}

func TestASAMLStatementThatCannotBeTrustedSignsNobodyIn(t *testing.T) {
	i := newIDP(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	evil := `<saml:Assertion ID="evil" Version="2.0"><saml:Issuer>` + idpEntity + `</saml:Issuer><saml:Subject><saml:NameID>root@corp.example</saml:NameID></saml:Subject></saml:Assertion>`
	type attack struct {
		change func(*statement)
		tamper func(string) string
	}
	edit := func(old, new string) func(string) string {
		return func(doc string) string {
			if !strings.Contains(doc, old) {
				t.Fatalf("nothing to change: %q", old)
			}
			return strings.Replace(doc, old, new, 1)
		}
	}
	for what, a := range map[string]attack{
		"not signed":                                             {change: func(st *statement) { st.unsigned = true }},
		"signed by somebody else":                                {change: func(st *statement) { st.key = other }},
		"signed with SHA-1":                                      {change: func(st *statement) { st.sigAlg = "http://www.w3.org/2000/09/xmldsig#rsa-sha1" }},
		"the name changed after signing":                         {tamper: edit("Ada.L@corp.example", "root@corp.example")},
		"a group added after signing":                            {change: func(st *statement) { st.groups = []string{"staff"} }, tamper: edit(">staff<", ">platform<")},
		"a group added, whole response":                          {change: func(st *statement) { st.signResponse, st.groups = true, []string{"staff"} }, tamper: edit(">staff<", ">platform<")},
		"an unsigned statement slipped in beside the signed one": {tamper: edit(`<saml:Assertion ID="assert1"`, evil+`<saml:Assertion ID="assert1"`)},
		"the signed statement hidden inside an unsigned one": {tamper: func(doc string) string {
			at, end := strings.Index(doc, `<saml:Assertion ID="assert1"`), strings.Index(doc, `</saml:Assertion>`)+len(`</saml:Assertion>`)
			return doc[:at] + strings.Replace(evil, `</saml:Assertion>`, `<saml:Advice>`+doc[at:end]+`</saml:Advice></saml:Assertion>`, 1) + doc[end:]
		}},
		"an unsigned statement carrying the signed one's ID and signature": {tamper: func(doc string) string {
			sa, se := strings.Index(doc, "<ds:Signature"), strings.Index(doc, "</ds:Signature>")+len("</ds:Signature>")
			at, end := strings.Index(doc, `<saml:Assertion ID="assert1"`), strings.Index(doc, `</saml:Assertion>`)+len(`</saml:Assertion>`)
			forged := strings.Replace(strings.Replace(evil, `ID="evil"`, `ID="assert1"`, 1), `</saml:Assertion>`, doc[sa:se]+`<saml:Advice>`+doc[at:end]+`</saml:Advice></saml:Assertion>`, 1)
			return doc[:at] + forged + doc[end:]
		}},
		"issued by somebody else":                 {change: func(st *statement) { st.issuer = "https://elsewhere.example.com" }},
		"issued for another application":          {change: func(st *statement) { st.audience = "https://billing.example.com" }},
		"sent to another address":                 {change: func(st *statement) { st.recipient = "https://evil.example.com/acs" }},
		"answers a different sign-in":             {change: func(st *statement) { st.request = "_0000000000000000000000000000beef" }},
		"expired":                                 {change: func(st *statement) { st.notOnOrAfter = time.Now().Add(-10 * time.Minute) }},
		"the provider said no":                    {change: func(st *statement) { st.status = "urn:oasis:names:tc:SAML:2.0:status:Responder" }},
		"a document type":                         {tamper: edit(`<samlp:Response`, `<!DOCTYPE r [<!ENTITY x "y">]><samlp:Response`)},
		"encrypted":                               {tamper: edit(`<samlp:Status>`, `<saml:EncryptedAssertion/><samlp:Status>`)},
		"not a response":                          {tamper: func(string) string { return "<hello/>" }},
		"the provider said no, whole response":    {change: func(st *statement) { st.signResponse, st.status = true, "urn:oasis:names:tc:SAML:2.0:status:Responder" }},
		"signed by somebody else, whole response": {change: func(st *statement) { st.signResponse, st.key = true, other }},
		"signed by somebody else, with their own certificate inside": {change: func(st *statement) { st.key = other }, tamper: edit(`</ds:SignatureValue>`,
			`</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>`+selfSigned(t, other)+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`)},
		// What the provider signed is in order, but the message is shaped
		// so that two readers could disagree about which signature counts,
		// or what it covers. Krino refuses the shape, whoever signed it.
		"a second signature inside the signed statement": {change: func(st *statement) {
			st.advice = strings.ReplaceAll(strings.ReplaceAll(sigTemplate, "REFID", "x"), "SIGALG", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
		}},
		"a second signature inside the signed response": {change: func(st *statement) {
			st.signResponse, st.advice = true, strings.ReplaceAll(strings.ReplaceAll(sigTemplate, "REFID", "x"), "SIGALG", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
		}},
		"a signature that names nothing in particular": {change: func(st *statement) {
			st.sigEdit = func(sig string) string { return strings.Replace(sig, `URI="#REF"`, `URI=""`, 1) }
		}},
		"a signature that names another part": {change: func(st *statement) {
			st.sigEdit = func(sig string) string { return strings.Replace(sig, `URI="#REF"`, `URI="#resp1"`, 1) }
		}},
		"written out for signing with comments kept": {change: func(st *statement) {
			st.sigEdit = func(sig string) string {
				return strings.Replace(sig, `<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">`, `<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#WithComments">`, 1)
			}
		}},
		"the signature's own settings written out another way": {change: func(st *statement) {
			st.sigEdit = func(sig string) string {
				return strings.Replace(sig, `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>`, `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>`, 1)
			}
		}},
		"summarised with SHA-1": {change: func(st *statement) {
			st.sigEdit = func(sig string) string {
				return strings.Replace(sig, `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2000/09/xmldsig#sha1`, 1)
			}
		}},
		"a signature that does not take itself out": {change: func(st *statement) {
			st.sigEdit = func(sig string) string {
				return strings.Replace(sig, `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`, ``, 1)
			}
		}},
		"a signature in a namespace of its own": {change: func(st *statement) {
			st.sigEdit = func(sig string) string {
				return strings.Replace(sig, `xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`, `xmlns:ds="http://www.w3.org/2000/09/xmldsig-more#"`, 1)
			}
		}},
		"the same ID on a part outside the signed one": {tamper: edit(`<samlp:Status>`, `<samlp:Extensions><x ID="assert1"/></samlp:Extensions><samlp:Status>`)},
	} {
		id, err := through(t, i, i.provider(nil), a.change, a.tamper)
		if err == nil || errors.Is(err, ErrNoRole) || len(id.Roles) != 0 || id.Name != "" {
			t.Errorf("%s: signed in as %+v (%v)", what, id, err)
		}
	}
	// A comment inside the name is how one name has been passed off as
	// another. What was signed, and so what is read, is the name without it.
	id, err := through(t, i, i.provider(func(p *Provider) { p.Groups, p.Everyone = nil, User }), func(st *statement) { st.nameID = "ada@corp.example<!-- -->.evil.example" }, nil)
	if err != nil || id.Name != "ada@corp.example.evil.example" {
		t.Errorf("a comment in the name: %+v %v", id, err)
	}
}

func TestOnlyTheBrowserThatBeganASAMLSignInCanFinishIt(t *testing.T) {
	i := newIDP(t)
	s := i.provider(nil)
	request, relay, binding := begin(t, s)
	doc := base64.StdEncoding.EncodeToString([]byte(i.response(statement{request: request})))

	if _, err := s.Receive(doc, "made-up-relay"); err == nil {
		t.Error("a statement nobody asked for was taken")
	}
	ticket, err := s.Receive(doc, relay)
	if err != nil {
		t.Fatal(err)
	}
	// The same statement posted again is not taken a second time.
	if _, err := s.Receive(doc, relay); err == nil {
		t.Error("a statement was taken twice")
	}
	if _, err := s.Claim(ticket, "another-browser"); err == nil {
		t.Error("a sign-in was finished by a browser that did not begin it")
	}
	if _, err := s.Claim(ticket, binding); err == nil {
		t.Error("a ticket was good after it had been tried")
	}
	// Left too long, on either step.
	request, relay, binding = begin(t, s)
	doc = base64.StdEncoding.EncodeToString([]byte(i.response(statement{request: request})))
	ticket, _ = s.Receive(doc, relay)
	s.now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	if _, err := s.Claim(ticket, binding); err == nil {
		t.Error("a ticket left for three minutes was good")
	}
	s.now = time.Now
	_, relay, _ = begin(t, s)
	s.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if _, err := s.Receive(doc, relay); err == nil {
		t.Error("a sign-in left for eleven minutes was finished")
	}
}

func TestAProvidersMetadataIsReadOnceAndItsCertificateKept(t *testing.T) {
	i := newIDP(t)
	md := `<?xml version="1.0"?><md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:EntityDescriptor entityID="https://idp.example.com/metadata">
 <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  <md:KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>
` + i.cert[:60] + "\n" + i.cert[60:] + `
  </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/post"/>
  <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
 </md:IDPSSODescriptor></md:EntityDescriptor></md:EntitiesDescriptor>`
	got, err := ParseIDPMetadata([]byte(md))
	if err != nil || got.Entity != "https://idp.example.com/metadata" || got.SSOURL != "https://idp.example.com/sso" || len(got.Certs) != 1 || got.Certs[0] != i.cert {
		t.Fatalf("%+v %v", got, err)
	}
	for what, bad := range map[string]string{
		"the console's own metadata": string(i.provider(nil).Metadata()),
		"not metadata":               `<html/>`,
		"no certificate":             strings.Replace(md, `use="signing"`, `use="encryption"`, 1),
	} {
		if _, err := ParseIDPMetadata([]byte(bad)); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	// A weak key is refused when the provider is set up.
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &weak.PublicKey, weak)
	p := Provider{Name: "weak", Kind: KindSAML, IDPEntity: idpEntity, SSOURL: "https://idp.example.com/sso", IDPCerts: []string{base64.StdEncoding.EncodeToString(der)}, Everyone: User}
	if err := p.check(func(Role) bool { return true }); err == nil {
		t.Error("a provider signing with a 1024-bit key was accepted")
	}
}

// Statements signed by a real Keycloak, kept as they arrived. They prove the
// canonical form written here is the one a real provider signs, which
// tests that sign with this package's own code cannot.
func TestStatementsSignedByARealKeycloakAreAccepted(t *testing.T) {
	var kc struct {
		Entity string `json:"idp_entity"`
		SSO    string `json:"sso_url"`
		Cert   string `json:"certificate"`
		Base   string `json:"base"`
		Cases  map[string]struct {
			Request string `json:"request"`
			Issued  string `json:"issued"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile("testdata/keycloak.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &kc); err != nil {
		t.Fatal(err)
	}
	type want struct {
		name, display, email string
		roles                []Role
		change               func(*Provider)
	}
	for name, w := range map[string]want{
		// The assertion is signed; groups arrive by short name.
		"kc-saml": {name: "alan", display: "Alan Turing", email: "alan@corp.example", roles: []Role{User},
			change: func(p *Provider) { p.Groups = map[string]Role{"krino-users": User, "krino-admins": Admin} }},
		// The whole response is signed; groups arrive as paths in memberOf.
		"kc-saml2": {name: "edsger@corp.example", email: "edsger@corp.example", roles: []Role{Auditor, User},
			change: func(p *Provider) {
				p.GroupsAttribute, p.Groups, p.Domains = "memberOf", map[string]Role{"/krino-auditors": Auditor}, map[string]Role{"corp.example": User}
			}},
	} {
		c := kc.Cases[name]
		doc, err := os.ReadFile("testdata/keycloak-" + name + ".xml")
		if err != nil {
			t.Fatal(err)
		}
		p := Provider{Name: name, Kind: KindSAML, IDPEntity: kc.Entity, SSOURL: kc.SSO, IDPCerts: []string{kc.Cert}}
		w.change(&p)
		if err := p.check(func(r Role) bool { return r.BuiltIn() }); err != nil {
			t.Fatal(err)
		}
		s, err := NewSAML(p, kc.Base)
		if err != nil {
			t.Fatal(err)
		}
		issued, err := time.Parse(time.RFC3339Nano, c.Issued)
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return issued.Add(5 * time.Second) }
		got, err := s.verify(doc, c.Request)
		id, err := roled(s.cfg, got, err)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if id.Name != w.name || id.Display != w.display || id.Email != w.email || len(id.Roles) != len(w.roles) || id.Roles[0] != w.roles[0] {
			t.Errorf("%s: %+v", name, id)
		}
		// The same statement, a letter changed, an hour later, or for
		// another sign-in, is not.
		who := map[string]string{"kc-saml": ">alan<", "kc-saml2": ">edsger@corp.example<"}[name]
		if !bytes.Contains(doc, []byte(who)) {
			t.Fatalf("%s: the name is not where the test expects it", name)
		}
		if id, err := s.verify(bytes.Replace(doc, []byte(who), []byte(">grace<"), 1), c.Request); err == nil {
			t.Errorf("%s: a changed name was accepted: %+v", name, id)
		}
		if _, err := s.verify(doc, "ID_somebody-elses-request"); err == nil {
			t.Errorf("%s: accepted as the answer to another sign-in", name)
		}
		s.now = func() time.Time { return issued.Add(time.Hour) }
		if _, err := s.verify(doc, c.Request); err == nil {
			t.Errorf("%s: accepted an hour later", name)
		}
	}
}

// selfSigned is a certificate for a key, as it would be put inside a message.
func selfSigned(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "somebody else"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}
