package scim_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openkcm/common-sdk/pkg/pointers"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	idmangv1 "github.com/openkcm/plugin-sdk/proto/plugin/identity_management/v1"

	plugin "github.com/openkcm/identity-management-plugins/internal/plugin/scim"
	"github.com/openkcm/identity-management-plugins/pkg/clients/scim"
)

const (
	NonExistentField = "Non-existent"
	GetUserResponse  = `{"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",` +
		`"meta":{"created":"2020-04-10T11:29:36Z","lastModified":"2021-05-18T15:18:00Z",` +
		`"location":"https://dummy.domain.com/scim/Users/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",` +
		`"resourceType":"User", "groups.cnt":0}, "schemas":["urn:ietf:params:scim:schemas:core:2.0:User",` +
		`"urn:ietf:params:scim:schemas:extension:comp:2.0:User"], "userName":"cloudanalyst",` +
		`"name":{"familyName":"Analyst", "givenName":"Cloud"}, "displayName":"None", "userType":"employee",` +
		`"active":true, "emails":[{"value":"cloud.analyst@example.com", "primary":true}],` +
		`"groups":[{"value":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "display":"CloudAnalyst"}],` +
		`"urn:ietf:params:scim:schemas:extension:comp:2.0:User":` +
		`{"emails":[{"verified":false, "value":"cloud.analyst@example.com", "primary":true}],` +
		`"sourceSystem":0, "userUuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",` +
		`"mailVerified":false, "userId":"P000011", "status":"active",` +
		`"passwordDetails":{"failedLoginAttempts":0, "setTime":"2020-04-10T11:29:36Z",` +
		`"status":"initial", "policy":"https://dummy.domain.com/policy/passwords/comp/web/1.1"}}}`
	ListUsersResponse = `{"Resources":[` + GetUserResponse + `],` +
		`"totalResults":1, "startIndex": 1, "itemsPerPage":1,` +
		`"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"]}`

	GetGroupResponse = `{"id":"16e720aa-a009-4949-9bf9-aaaaaaaaaaaa",` +
		`"meta":{"created":"2020-11-12T14:55:12Z","lastModified":"2021-03-31T14:56:01Z",` +
		`"location":"https://dummy.domain.com.com/scim/Groups/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",` +
		`"version":"f5c7bafe-b86f-4741-a35a-b53fe07b25e6","resourceType":"Group"},` +
		`"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group",` +
		`"urn:comp:cloud:scim:schemas:extension:custom:2.0:Group"],"displayName":"KeyAdmin",` +
		`"members":[{"value":"11111111-bbbb-cccc-dddd-ffffffffffff","type":"User"}],` +
		`"urn:comp:cloud:scim:schemas:extension:custom:2.0:Group":{"name":"KeyAdmin",` +
		`"additionalId":"5f079f17cbf5f51daaaaaaaa","description":""}}`
	ListGroupsResponse = `{"Resources":[` + GetGroupResponse + `],` +
		`"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],` +
		`"totalResults":1,"itemsPerPage":1,"startIndex":1}`
	EmptyResponse = `{"Resources":[],` +
		`"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],` +
		`"totalResults":0,"itemsPerPage":1,"startIndex":0}`
)

var (
	NonExistentFieldPtr *string = pointers.To(NonExistentField)
	buildInfo                   = "{}"
)

func setupTest(t *testing.T, url string, groupFilterAttribute, userFilterAttribute string) *plugin.Plugin {
	t.Helper()

	p := plugin.NewPlugin(buildInfo)
	p.SetTestClient(t, url, groupFilterAttribute, userFilterAttribute)
	assert.NotNil(t, p)

	return p
}

func TestNoScimClient(t *testing.T) {
	p := plugin.NewPlugin(buildInfo)

	groupRequest := idmangv1.GetUsersForGroupRequest{}
	_, err := p.GetUsersForGroup(t.Context(), &groupRequest)

	assert.Error(t, err)
	assert.ErrorIs(t, err, plugin.ErrNoScimClient)

	userRequest := idmangv1.GetGroupsForUserRequest{}
	_, err = p.GetGroupsForUser(t.Context(), &userRequest)

	assert.Error(t, err)
	assert.ErrorIs(t, err, plugin.ErrNoScimClient)
}

func TestGetAllGroups(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := w.Write([]byte(ListGroupsResponse))

		assert.NoError(t, err)

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	tests := []struct {
		name              string
		serverUrl         string
		testNumGroups     int
		testGroupId       string
		testGroupName     string
		testExpectedError *error
	}{
		{
			name:              "Bad Server",
			serverUrl:         "badurl",
			testNumGroups:     0,
			testGroupId:       "",
			testGroupName:     "",
			testExpectedError: &scim.ErrListGroups,
		},
		{
			name:              "Good request",
			serverUrl:         server.URL,
			testNumGroups:     1,
			testGroupId:       "16e720aa-a009-4949-9bf9-aaaaaaaaaaaa",
			testGroupName:     "KeyAdmin",
			testExpectedError: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := setupTest(t, tt.serverUrl, "", "")

			responseMsg, err := p.GetAllGroups(t.Context(),
				&idmangv1.GetAllGroupsRequest{})

			if tt.testExpectedError == nil {
				assert.NoError(t, err)
				assert.Len(t, responseMsg.GetGroups(), tt.testNumGroups)

				if tt.testNumGroups > 0 {
					assert.Equal(
						t,
						&idmangv1.GetAllGroupsResponse{
							Groups: []*idmangv1.Group{{
								Id:   tt.testGroupId,
								Name: tt.testGroupName,
							}},
						},
						responseMsg,
					)
				}
			} else {
				assert.ErrorIs(t, err, *tt.testExpectedError)
			}
		})
	}
}

func TestGetUsersForGroup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// GET /Groups/{id} → return single group with members
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/Groups/") {
			_, err := w.Write([]byte(GetGroupResponse))
			assert.NoError(t, err)

			return
		}

		// POST /Users → return users matching member IDs
		if strings.HasPrefix(r.URL.Path, "/Users") {
			_, err := w.Write([]byte(ListUsersResponse))
			assert.NoError(t, err)

			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	tests := []struct {
		name              string
		serverUrl         string
		groupFilterValue  string
		testNumUsers      int
		testUserEmail     string
		testUserName      string
		testUserID        string
		testExpectedError *error
	}{
		{
			name:              "Bad Server",
			serverUrl:         "badurl",
			groupFilterValue:  "None",
			testNumUsers:      0,
			testUserEmail:     "",
			testUserName:      "",
			testUserID:        "",
			testExpectedError: &scim.ErrGetGroup,
		},
		{
			name:              "Good request",
			serverUrl:         server.URL,
			groupFilterValue:  "16e720aa-a009-4949-9bf9-aaaaaaaaaaaa",
			testNumUsers:      1,
			testUserEmail:     "cloud.analyst@example.com",
			testUserName:      "cloudanalyst",
			testUserID:        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			testExpectedError: nil,
		},
		{
			name:              "Empty group ID",
			serverUrl:         server.URL,
			groupFilterValue:  "",
			testNumUsers:      0,
			testUserEmail:     "",
			testUserName:      "",
			testUserID:        "",
			testExpectedError: &plugin.ErrNoID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := setupTest(t, tt.serverUrl, "", "")

			request := idmangv1.GetUsersForGroupRequest{}
			if tt.groupFilterValue != "" {
				request.GroupId = tt.groupFilterValue
			}

			responseMsg, err := p.GetUsersForGroup(t.Context(), &request)
			if tt.testExpectedError == nil {
				assert.NoError(t, err)
				assert.Len(t, responseMsg.GetUsers(), tt.testNumUsers)

				if tt.testNumUsers > 0 {
					assert.Equal(
						t,
						&idmangv1.GetUsersForGroupResponse{
							Users: []*idmangv1.User{
								{
									Id:    tt.testUserID,
									Name:  tt.testUserName,
									Email: tt.testUserEmail,
								},
							},
						},
						responseMsg,
					)
				}
			} else {
				assert.ErrorIs(t, err, *tt.testExpectedError)
			}
		})
	}
}

func TestGetUser(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee") {
			_, err := w.Write([]byte(GetUserResponse))
			assert.NoError(t, err)
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	tests := []struct {
		name          string
		serverUrl     string
		userId        string
		expectedID    string
		expectedName  string
		expectedEmail string
		expectedError error
	}{
		{
			name:          "User found",
			serverUrl:     server.URL,
			userId:        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			expectedID:    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			expectedName:  "cloudanalyst",
			expectedEmail: "cloud.analyst@example.com",
			expectedError: nil,
		},
		{
			name:          "User not found",
			serverUrl:     server.URL,
			userId:        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeef",
			expectedID:    "",
			expectedName:  "",
			expectedEmail: "",
			expectedError: status.New(codes.NotFound, "user not found").Err(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := setupTest(t, tt.serverUrl, "", "")

			resp, err := p.GetUser(
				t.Context(),
				&idmangv1.GetUserRequest{
					UserId: tt.userId,
				},
			)

			if tt.expectedError == nil {
				assert.NoError(t, err)
				assert.NotNil(t, resp)
				assert.Equal(t, tt.expectedID, resp.GetUser().GetId())
				assert.Equal(t, tt.expectedName, resp.GetUser().GetName())
				assert.Equal(t, tt.expectedEmail, resp.GetUser().GetEmail())
			} else {
				assert.Error(t, err)
				assert.ErrorIs(t, err, tt.expectedError)
				assert.Nil(t, resp)
			}
		})
	}
}

func TestGetGroupsForUser(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, err := io.ReadAll(r.Body)
		assert.NoError(t, err)

		// Quick and dirty mock server filtering. Fine since we aren't testing server here
		reqStr := string(bodyBytes)
		if strings.Contains(reqStr, NonExistentField) {
			_, err = w.Write([]byte(EmptyResponse))
		} else {
			_, err = w.Write([]byte(ListGroupsResponse))
		}

		assert.NoError(t, err)

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	tests := []struct {
		name                string
		serverUrl           string
		userFilterAttribute string
		userFilterValue     string
		testNumGroups       int
		testGroupId         string
		testGroupName       string
		testExpectedError   *error
	}{
		{
			name:                "Bad Server",
			serverUrl:           "badurl",
			userFilterAttribute: "displayName",
			userFilterValue:     "None",
			testNumGroups:       0,
			testGroupId:         "",
			testGroupName:       "",
			testExpectedError:   &scim.ErrListGroups,
		},
		{
			name:                "Good request",
			serverUrl:           server.URL,
			userFilterAttribute: "displayName",
			userFilterValue:     "None",
			testNumGroups:       1,
			testGroupId:         "16e720aa-a009-4949-9bf9-aaaaaaaaaaaa",
			testGroupName:       "KeyAdmin",
			testExpectedError:   nil,
		},
		{
			name:                "Non-existent filter value",
			serverUrl:           server.URL,
			userFilterAttribute: "displayName",
			userFilterValue:     NonExistentField,
			testNumGroups:       0,
			testGroupId:         "",
			testGroupName:       "",
			testExpectedError:   nil,
		},
		{
			name:                "Non-existent filter attribute",
			serverUrl:           server.URL,
			userFilterAttribute: NonExistentField,
			userFilterValue:     "None",
			testNumGroups:       0,
			testGroupId:         "",
			testGroupName:       "",
			testExpectedError:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := setupTest(t, tt.serverUrl, "", tt.userFilterAttribute)

			userFilterValue := idmangv1.GetGroupsForUserRequest{}
			if tt.userFilterValue != "" {
				userFilterValue.UserId = tt.userFilterValue
			}

			responseMsg, err := p.GetGroupsForUser(t.Context(),
				&userFilterValue)

			if tt.testExpectedError == nil {
				assert.NoError(t, err)
				assert.Len(t, responseMsg.GetGroups(), tt.testNumGroups)

				if tt.testNumGroups > 0 {
					assert.Equal(
						t,
						&idmangv1.GetGroupsForUserResponse{
							Groups: []*idmangv1.Group{{
								Id:   tt.testGroupId,
								Name: tt.testGroupName,
							}},
						},
						responseMsg,
					)
				}
			} else {
				assert.ErrorIs(t, err, *tt.testExpectedError)
			}
		})
	}
}

func TestNewPlugin(t *testing.T) {
	p := setupTest(t, "", "", "")
	assert.NotNil(t, p)
}

func TestValidateSCIMHost(t *testing.T) {
	suffixes := []string{"idp.example.com", "idp2.example.com"}

	tests := []struct {
		name    string
		host    string
		wantErr bool
	}{
		{"valid primary suffix", "https://tenant.idp.example.com", false},
		{"valid secondary suffix", "https://other-tenant.idp2.example.com", false},
		{"http scheme rejected", "http://tenant.idp.example.com", true},
		{"no scheme rejected", "tenant.idp.example.com", true},
		{"unknown domain rejected", "https://attacker.example.com", true},
		{"internal IP rejected", "https://10.0.0.1", true},
		{"localhost rejected", "https://localhost", true},
		{"empty suffixes list", "https://tenant.idp.example.com", false},
		{"suffix squatting rejected", "https://idp.example.com.evil.com", true},
		{"suffix prefix bypass rejected", "https://evilidp.example.com", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := suffixes
			if tt.name == "empty suffixes list" {
				s = nil
			}

			err := plugin.ValidateSCIMHost(tt.host, s)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestExtractAuthContext(t *testing.T) {
	const baseHost = "https://base.idp.example.com"

	const hostField = "scim_host"

	const basePath = "/scim/v2"

	suffixes := []string{"idp.example.com"}

	tests := []struct {
		name        string
		authContext map[string]string
		wantHost    string
	}{
		{
			name:        "valid host from auth context",
			authContext: map[string]string{hostField: "https://tenant.idp.example.com"},
			wantHost:    "https://tenant.idp.example.com/scim/v2",
		},
		{
			name:        "invalid host falls back to base host",
			authContext: map[string]string{hostField: "https://attacker.example.com"},
			wantHost:    baseHost,
		},
		{
			name:        "http scheme rejected falls back to base host",
			authContext: map[string]string{hostField: "http://tenant.idp.example.com"},
			wantHost:    baseHost,
		},
		{
			name:        "empty host field uses base host",
			authContext: map[string]string{},
			wantHost:    baseHost,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := plugin.NewPlugin(buildInfo)
			p.SetAuthContextParams(baseHost, hostField, basePath, suffixes)

			host, _ := p.ExtractAuthContext(tt.authContext)

			assert.Equal(t, tt.wantHost, host)
		})
	}
}
