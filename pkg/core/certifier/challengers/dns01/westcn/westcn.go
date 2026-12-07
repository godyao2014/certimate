package westcn

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/providers/dns/westcn"

	"github.com/certimate-go/certimate/pkg/core"
)

type ChallengerConfig struct {
	Username              string `json:"username"`
	ApiPassword           string `json:"apiPassword"`
	ApiBaseUrl            string `json:"apiBaseUrl,omitempty"`
	DnsPropagationTimeout int    `json:"dnsPropagationTimeout,omitempty"`
	DnsTTL                int    `json:"dnsTTL,omitempty"`
}

func NewChallenger(config *ChallengerConfig) (core.ACMEChallenger, error) {
	if config == nil {
		return nil, fmt.Errorf("the configuration of the acme challenge provider is nil")
	}

	providerConfig := westcn.NewDefaultConfig()
	providerConfig.Username = config.Username
	providerConfig.Password = config.ApiPassword
	if config.ApiBaseUrl != "" {
		endpoint, err := url.Parse(config.ApiBaseUrl)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
			return nil, fmt.Errorf("westcn: API base URL must be an HTTPS URL without credentials, query or fragment")
		}
		if endpoint.Path == "" || endpoint.Path == "/" {
			endpoint.Path = "/api/v2"
		}
		providerConfig.HTTPClient.Transport = &endpointTransport{base: endpoint, next: http.DefaultTransport}
		providerConfig.HTTPClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	}
	if config.DnsPropagationTimeout != 0 {
		providerConfig.PropagationTimeout = time.Duration(config.DnsPropagationTimeout) * time.Second
	}
	if config.DnsTTL != 0 {
		providerConfig.TTL = config.DnsTTL
	}

	provider, err := westcn.NewDNSProviderConfig(providerConfig)
	if err != nil {
		return nil, err
	}

	return provider, nil
}

// Rewrite only the upstream West.cn API origin; lego keeps signing and record handling.
type endpointTransport struct {
	base *url.URL
	next http.RoundTripper
}

func (t *endpointTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "api.west.cn" || !strings.HasPrefix(req.URL.Path, "/api/v2/") {
		return nil, fmt.Errorf("westcn: unexpected API request origin or path")
	}
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = t.base.Scheme
	cloned.URL.Host = t.base.Host
	cloned.URL.Path = strings.TrimRight(t.base.Path, "/") + strings.TrimPrefix(req.URL.Path, "/api/v2")
	cloned.URL.RawPath = ""
	cloned.Host = ""
	return t.next.RoundTrip(cloned)
}
