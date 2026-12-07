package westcn

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEndpointTransportPreservesSignedRequest(t *testing.T) {
	base, _ := url.Parse("https://dns.example.test/custom/v2/")
	req, _ := http.NewRequest(http.MethodPost, "https://api.west.cn/api/v2/domain/?act=adddnsrecord", strings.NewReader("token=signed&host=_acme-challenge"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	transport := &endpointTransport{base: base, next: roundTripFunc(func(got *http.Request) (*http.Response, error) {
		if got.URL.String() != "https://dns.example.test/custom/v2/domain/?act=adddnsrecord" {
			t.Fatalf("unexpected endpoint: %s", got.URL)
		}
		body, _ := io.ReadAll(got.Body)
		if string(body) != "token=signed&host=_acme-challenge" || got.Method != http.MethodPost || got.Header.Get("Content-Type") != req.Header.Get("Content-Type") {
			t.Fatal("signed request was modified")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	if _, err := transport.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if req.URL.Host != "api.west.cn" {
		t.Fatal("original request was mutated")
	}
}

func TestEndpointTransportRejectsUnexpectedOrigin(t *testing.T) {
	base, _ := url.Parse("https://dns.example.test/api/v2")
	transport := &endpointTransport{base: base, next: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected request was transmitted")
		return nil, nil
	})}
	for _, raw := range []string{"https://other.test/api/v2/domain/", "http://api.west.cn/api/v2/domain/", "https://api.west.cn/other/"} {
		req, _ := http.NewRequest(http.MethodPost, raw, nil)
		if _, err := transport.RoundTrip(req); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestCustomEndpointValidation(t *testing.T) {
	for _, raw := range []string{"http://dns.example.test", "https://user:pass@dns.example.test", "https://dns.example.test?key=value", "https://dns.example.test#fragment", "dns.example.test"} {
		if _, err := NewChallenger(&ChallengerConfig{Username: "test", ApiPassword: "test", ApiBaseUrl: raw}); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, raw := range []string{"", "https://dns.example.test", "https://dns.example.test/custom/v2"} {
		if _, err := NewChallenger(&ChallengerConfig{Username: "test", ApiPassword: "test", ApiBaseUrl: raw}); err != nil {
			t.Fatalf("rejected %s: %v", raw, err)
		}
	}
}
