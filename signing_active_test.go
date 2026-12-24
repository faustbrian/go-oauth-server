package oauthserver_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-oauth-server"
)

// ActiveKeyID reports only usable local custody: none before activation, the
// active kid after it, and none once that key is compromised.
func TestSigningAuthorityActiveKeyID(t *testing.T) {
	var none *oauth.SigningAuthority
	if none.ActiveKeyID() != "" {
		t.Fatal("nil authority reported custody")
	}
	authority, err := oauth.NewSigningAuthority(clockFunc(time.Now), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil || authority.AddKey("k1", key) != nil {
		t.Fatal(err)
	}
	if authority.ActiveKeyID() != "" {
		t.Fatal("unactivated key reported active")
	}
	if _, err := authority.PublicKeys(context.Background()); err != nil || authority.Activate("k1") != nil || authority.ActiveKeyID() != "k1" {
		t.Fatal("activated key not reported", err)
	}
	if err := authority.Compromise("k1"); err != nil || authority.ActiveKeyID() != "" {
		t.Fatal("compromised key still reported active", err)
	}
}

// MaximumTTL reports the authority's signing bound, and zero for none.
func TestSigningAuthorityMaximumTTL(t *testing.T) {
	var none *oauth.SigningAuthority
	if none.MaximumTTL() != 0 {
		t.Fatal("nil authority reported a bound")
	}
	authority, err := oauth.NewSigningAuthority(clockFunc(time.Now), 90*time.Second)
	if err != nil || authority.MaximumTTL() != 90*time.Second {
		t.Fatal("maximum TTL", err)
	}
}
