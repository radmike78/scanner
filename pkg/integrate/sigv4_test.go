package integrate

import (
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
)

// AWS's published SigV4 example: IAM ListUsers, 2015-08-30T12:36:00Z, with
// the documentation's example key. If any part of the canonicalisation is
// wrong, the signature differs.
func TestSigV4MatchesAWSsPublishedExample(t *testing.T) {
	cred := AWSCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	if got := hex.EncodeToString(signingKey(cred.SecretAccessKey, "20150830", "us-east-1", "iam")); got != "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9" {
		t.Errorf("signing key = %s", got)
	}
	req, _ := http.NewRequest("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	signAWS(req, nil, cred, "us-east-1", "iam", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, want) || !strings.Contains(got, "SignedHeaders=content-type;host;x-amz-date") {
		t.Errorf("authorization = %s", got)
	}
}
