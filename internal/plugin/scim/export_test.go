package scim

import (
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/openkcm/common-sdk/pkg/commoncfg"
	"github.com/stretchr/testify/assert"

	"github.com/openkcm/identity-management-plugins/pkg/clients/scim"
)

// ValidateSCIMHost exports the unexported validateSCIMHost for testing.
var ValidateSCIMHost = validateSCIMHost

// ExtractAuthContext exports the unexported extractAuthContext for testing.
func (p *Plugin) ExtractAuthContext(authContextData map[string]string) (string, map[string]string) {
	return p.extractAuthContext(authContextData)
}

// SetAuthContextParams configures the plugin's AuthContext params for testing.
func (p *Plugin) SetAuthContextParams(baseHost, hostField, basePath string, hostSuffixes []string) {
	p.logger = getLogger()
	p.params.BaseHost = baseHost
	p.params.AuthContext.HostField = hostField
	p.params.AuthContext.BasePath = basePath
	p.params.AuthContext.HostSuffixes = hostSuffixes
}

func getLogger() hclog.Logger {
	return hclog.New(&hclog.LoggerOptions{Level: hclog.Error})
}

func (p *Plugin) SetTestClient(t *testing.T, host string, groupFilterAttribute, userFilterAttribute string) {
	t.Helper()

	secretRef := commoncfg.SecretRef{
		Type: commoncfg.BasicSecretType,
		Basic: commoncfg.BasicAuth{
			Username: commoncfg.SourceRef{
				Source: commoncfg.EmbeddedSourceValue,
				Value:  "",
			},
			Password: commoncfg.SourceRef{
				Source: commoncfg.EmbeddedSourceValue,
				Value:  "",
			},
		},
	}

	client, err := scim.NewClient(secretRef, nil, getLogger())
	assert.NoError(t, err)

	p.scimClient = client
	p.logger = getLogger()
	p.params = Params{
		BaseHost:       host,
		GroupAttribute: groupFilterAttribute,
		UserAttribute:  userFilterAttribute,
	}
}
