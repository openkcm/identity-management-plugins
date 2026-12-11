package scim

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/openkcm/common-sdk/pkg/commoncfg"
	"github.com/openkcm/common-sdk/pkg/commonhttp"
	"github.com/openkcm/common-sdk/pkg/pointers"

	"github.com/openkcm/identity-management-plugins/pkg/utils/errs"
	"github.com/openkcm/identity-management-plugins/pkg/utils/httpclient"
)

const (
	ApplicationSCIMJson = "application/scim+json"

	SearchRequestSchema = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"

	BasePathGroups = "/Groups"
	BasePathUsers  = "/Users"
	PostSearchPath = ".search"

	HeaderAuthorization = "Authorization"
)

var (
	ErrAuthNotImplemented       = errors.New("API Auth not implemented")
	ErrGetUser                  = errors.New("error getting SCIM user")
	ErrUserDoesNotExist         = errors.New("user does not exist on scim")
	ErrListUsers                = errors.New("error listing SCIM users")
	ErrGetGroup                 = errors.New("error getting SCIM group")
	ErrListGroups               = errors.New("error listing SCIM groups")
	ErrClientID                 = errors.New("failed to load the client id")
	ErrClientSecret             = errors.New("failed to load the client secret")
	ErrParsingClientCertificate = errors.New("failed to parse client certificate x509 pair")
)

type RequestParams struct {
	Host    string
	Method  string
	Filter  FilterExpression
	Cursor  *string
	Count   *int
	Headers map[string]string
}

type Client struct {
	logger     hclog.Logger
	httpClient *http.Client

	basicAuth *basicAuth
}
type basicAuth struct {
	clientID     string
	clientSecret string
}

func NewClient(authRef commoncfg.SecretRef, httpCfg *commoncfg.HTTPClient, logger hclog.Logger) (*Client, error) {
	cfg := scimDefaults(httpCfg)

	switch authRef.Type {
	case commoncfg.BasicSecretType:
		clientId, err := commoncfg.LoadValueFromSourceRef(authRef.Basic.Username)
		if err != nil {
			return nil, ErrClientID
		}

		clientSecret, err := commoncfg.LoadValueFromSourceRef(authRef.Basic.Password)
		if err != nil {
			return nil, ErrClientSecret
		}

		// cfg.BasicAuth is left unset: doRequest sets Authorization with
		// RawStdEncoding, which commonhttp's padded SetBasicAuth would not match.
		httpClient, err := commonhttp.NewHTTPClient(&cfg)
		if err != nil {
			return nil, err
		}

		return &Client{
			logger:     logger,
			httpClient: httpClient,
			basicAuth: &basicAuth{
				clientID:     string(clientId),
				clientSecret: string(clientSecret),
			},
		}, nil
	case commoncfg.MTLSSecretType:
		cfg.MTLS = &authRef.MTLS

		httpClient, err := commonhttp.NewHTTPClient(&cfg)
		if err != nil {
			return nil, errs.Wrap(ErrParsingClientCertificate, err)
		}

		return &Client{
			logger:     logger,
			httpClient: httpClient,
		}, nil
	default:
		return nil, ErrAuthNotImplemented
	}
}

// scimDefaults tunes retry/backoff to the documented SCIM throttling limits.
//
// IAS SCIM: <=200 rpm normal, 201-280 rpm delayed 1s, 281+ rpm rejected with HTTP
// 429 for 60s. IPS proxy/real-time: slowdown at 150 rpm, hard 429 at 200 rpm.
//
// The ~1.1s total backoff rides out the transient 1s delay band but stays well under
// the 60s hard-429 penalty, so a genuinely rate-limited tenant exhausts retries and
// the error surfaces instead of being retried into the lockout. That exhaustion is the
// degradation signal — no circuit breaker; Retry-After is not honoured.
func scimDefaults(in *commoncfg.HTTPClient) commoncfg.HTTPClient {
	cfg := commoncfg.HTTPClient{}
	if in != nil {
		cfg = *in
	}

	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}

	if cfg.Retry.MaxAttempts == 0 {
		cfg.Retry.MaxAttempts = 3
	}

	if cfg.Retry.InitialBackoff == 0 {
		cfg.Retry.InitialBackoff = 100 * time.Millisecond
	}

	if cfg.Retry.MaxBackoff == 0 {
		cfg.Retry.MaxBackoff = time.Second
	}

	if len(cfg.Retry.RetryableStatusCodes) == 0 {
		cfg.Retry.RetryableStatusCodes = []int{
			http.StatusTooManyRequests,
			http.StatusInternalServerError,
			http.StatusBadGateway,
			http.StatusServiceUnavailable,
			http.StatusGatewayTimeout,
		}
	}

	return cfg
}

// GetUser retrieves a SCIM user by its ID.
func (c *Client) GetUser(ctx context.Context, id string, params RequestParams) (*User, error) {
	resp, err := c.baseCreateAndExecuteHTTPRequest(
		ctx, params.Host, http.MethodGet, BasePathUsers+"/"+id, nil, nil, params.Headers,
	)

	if resp != nil {
		defer func() {
			err := resp.Body.Close()
			if err != nil {
				c.logger.Error("failed to close GetUser response body", "error", err)
			}
		}()
	}

	if err != nil {
		return nil, errs.Wrap(ErrGetUser, err)
	}

	// User not found on SCIM
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrUserDoesNotExist
	}

	user, err := httpclient.DecodeResponse[User](ctx, "SCIM", resp, http.StatusOK)
	if err != nil {
		return nil, errs.Wrap(ErrGetUser, err)
	}

	return user, nil
}

// ListUsers retrieves a list of SCIM users.
// It supports filtering, pagination (using cursor), and count parameters.
// The useHTTPPost parameter determines whether to use POST method + /.search path for the request.
func (c *Client) ListUsers(ctx context.Context, params RequestParams) (*UserList, error) {
	resp, err := c.createAndExecuteHTTPRequest(ctx, params, BasePathUsers)
	if err != nil {
		return nil, errs.Wrap(ErrListUsers, err)
	}

	defer func() {
		err := resp.Body.Close()
		if err != nil {
			c.logger.Error("failed to close ListUsers response body", "error", err)
		}
	}()

	users, err := httpclient.DecodeResponse[UserList](ctx, "SCIM", resp, http.StatusOK)
	if err != nil {
		return nil, errs.Wrap(ErrListUsers, err)
	}

	return users, nil
}

// GetGroup retrieves a SCIM group by its ID.
func (c *Client) GetGroup(
	ctx context.Context,
	id string,
	groupMemberAttribute string,
	params RequestParams,
) (*Group, error) {
	var queryString *string

	if groupMemberAttribute != "" {
		queryString = pointers.String("attributes=" + groupMemberAttribute)
	}

	resp, err := c.baseCreateAndExecuteHTTPRequest(
		ctx, params.Host, http.MethodGet, BasePathGroups+"/"+id, queryString, nil, params.Headers,
	)

	if resp != nil {
		defer func() {
			err := resp.Body.Close()
			if err != nil {
				c.logger.Error("failed to close GetGroup response body", "error", err)
			}
		}()
	}

	if err != nil {
		return nil, errs.Wrap(ErrGetGroup, err)
	}

	group, err := httpclient.DecodeResponse[Group](ctx, "SCIM", resp, http.StatusOK)
	if err != nil {
		return nil, errs.Wrap(ErrGetGroup, err)
	}

	return group, nil
}

// ListGroups retrieves a list of SCIM groups.
// It supports filtering, pagination (using cursor), and count parameters.
// The useHTTPPost parameter determines whether to use POST method + /.search path for the request.
func (c *Client) ListGroups(
	ctx context.Context,
	params RequestParams,
) (*GroupList, error) {
	resp, err := c.createAndExecuteHTTPRequest(ctx, params, BasePathGroups)

	if resp != nil {
		defer func() {
			err := resp.Body.Close()
			if err != nil {
				c.logger.Error("failed to close ListGroups response body", "error", err)
			}
		}()
	}

	if err != nil {
		return nil, errs.Wrap(ErrListGroups, err)
	}

	groups, err := httpclient.DecodeResponse[GroupList](ctx, "SCIM", resp, http.StatusOK)
	if err != nil {
		return nil, errs.Wrap(ErrListGroups, err)
	}

	return groups, nil
}

func (c *Client) doRequest(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost || req.Method == http.MethodPut || req.Method == http.MethodPatch {
		req.Header.Set("Content-Type", ApplicationSCIMJson)
	}

	req.Header.Set("Accept", ApplicationSCIMJson)

	if c.basicAuth != nil {
		basicCreds := []byte(c.basicAuth.clientID + ":" + c.basicAuth.clientSecret)
		req.Header.Set(HeaderAuthorization, "Basic "+base64.RawStdEncoding.EncodeToString(basicCreds))
	}

	return c.httpClient.Do(req)
}

func (c *Client) baseCreateAndExecuteHTTPRequest(
	ctx context.Context,
	host string,
	method string,
	resourcePath string,
	queryString *string,
	body io.Reader,
	headers map[string]string,
) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, host+resourcePath, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	if queryString != nil {
		req.URL.RawQuery = *queryString
	}

	for key, value := range headers {
		req.Header.Set(key, value)
	}

	resp, err := c.doRequest(req)
	if err != nil {
		return nil, fmt.Errorf("failed to make request: %w", err)
	}

	return resp, nil
}

// createAndExecuteHTTPRequest create a request to list SCIM resources (users or groups).
// It uses either GET or POST method based on the useHTTPPost parameter.
// It builds the request with the provided filter, cursor, and count parameters.
// For GET method, parameters are added to the query string.
// For POST method, parameters are included in the request body.
func (c *Client) createAndExecuteHTTPRequest(
	ctx context.Context,
	params RequestParams,
	basePath string,
) (*http.Response, error) {
	resourcePath := basePath + "/"

	var (
		body        io.Reader
		queryString string
	)

	if params.Method == http.MethodPost || params.Method == http.MethodPut || params.Method == http.MethodPatch {
		resourcePath += PostSearchPath

		var err error

		body, err = buildBodyFromParams(params.Filter, params.Count, params.Cursor)
		if err != nil {
			return nil, fmt.Errorf("failed to build request: %w", err)
		}
	} else {
		queryString = buildQueryStringFromParams(params.Filter, params.Cursor, params.Count)
	}

	return c.baseCreateAndExecuteHTTPRequest(
		ctx, params.Host, params.Method, resourcePath, pointers.String(queryString), body, params.Headers,
	)
}
