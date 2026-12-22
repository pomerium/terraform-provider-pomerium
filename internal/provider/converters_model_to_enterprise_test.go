package provider_test

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/hashicorp/terraform-plugin-framework-timetypes/timetypes"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/enterprise-client-go/pb"
	"github.com/pomerium/enterprise-terraform-provider/internal/provider"
)

func TestModelToEnterpriseConverter(t *testing.T) {
	t.Parallel()

	t.Run("CircuitBreakerThresholds", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			src    types.Object
			expect *pb.CircuitBreakerThresholds
		}{
			{types.ObjectNull(provider.CircuitBreakerThresholdsObjectType().AttrTypes), nil},
			{types.ObjectValueMust(provider.CircuitBreakerThresholdsObjectType().AttrTypes, map[string]attr.Value{
				"max_connections":      types.Int64Value(1),
				"max_pending_requests": types.Int64Null(),
				"max_requests":         types.Int64Null(),
				"max_retries":          types.Int64Null(),
				"max_connection_pools": types.Int64Null(),
			}), &pb.CircuitBreakerThresholds{
				MaxConnections: proto.Uint32(1),
			}},
			{types.ObjectValueMust(provider.CircuitBreakerThresholdsObjectType().AttrTypes, map[string]attr.Value{
				"max_connections":      types.Int64Null(),
				"max_pending_requests": types.Int64Value(2),
				"max_requests":         types.Int64Value(3),
				"max_retries":          types.Int64Value(4),
				"max_connection_pools": types.Int64Value(5),
			}), &pb.CircuitBreakerThresholds{
				MaxPendingRequests: proto.Uint32(2),
				MaxRequests:        proto.Uint32(3),
				MaxRetries:         proto.Uint32(4),
				MaxConnectionPools: proto.Uint32(5),
			}},
		} {
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).CircuitBreakerThresholds(tc.src)
			assert.Equal(t, tc.expect, actual)
		}
	})

	t.Run("KeyPair", func(t *testing.T) {
		t.Parallel()
		t.Run("empty", func(t *testing.T) {
			t.Parallel()
			expected := &pb.CreateKeyPairRequest{
				Format:       pb.Format_PEM,
				OriginatorId: "terraform",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).CreateKeyPairRequest(provider.KeyPairModel{})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
		t.Run("create", func(t *testing.T) {
			t.Parallel()

			expected := &pb.CreateKeyPairRequest{
				Certificate:  []byte("CERTIFICATE"),
				Format:       pb.Format_PEM,
				Key:          []byte("KEY"),
				Name:         "NAME",
				NamespaceId:  "NAMESPACE_ID",
				OriginatorId: "terraform",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).CreateKeyPairRequest(provider.KeyPairModel{
				ID:          types.StringValue("ID"),
				Name:        types.StringValue("NAME"),
				NamespaceID: types.StringValue("NAMESPACE_ID"),
				Certificate: types.StringValue("CERTIFICATE"),
				Key:         types.StringValue("KEY"),
			})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})

		t.Run("update", func(t *testing.T) {
			t.Parallel()

			fmt := pb.Format_PEM
			expected := &pb.UpdateKeyPairRequest{
				Certificate:  []byte("CERTIFICATE"),
				Format:       &fmt,
				Id:           "ID",
				Key:          []byte("KEY"),
				Name:         new("NAME"),
				OriginatorId: "terraform",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).UpdateKeyPairRequest(provider.KeyPairModel{
				ID:          types.StringValue("ID"),
				Name:        types.StringValue("NAME"),
				NamespaceID: types.StringValue("NAMESPACE_ID"),
				Certificate: types.StringValue("CERTIFICATE"),
				Key:         types.StringValue("KEY"),
			})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
	})

	t.Run("NamespacePermission", func(t *testing.T) {
		t.Parallel()
		t.Run("empty", func(t *testing.T) {
			t.Parallel()
			expected := &pb.NamespacePermission{
				OriginatorId: "terraform",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).NamespacePermission(provider.NamespacePermissionModel{})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})

		expected := &pb.NamespacePermission{
			Id:           "NAMESPACE_PERMISSION_ID",
			NamespaceId:  "NAMESPACE_ID",
			SubjectType:  "SUBJECT_TYPE",
			SubjectId:    "SUBJECT_ID",
			Role:         "ROLE",
			OriginatorId: "terraform",
		}
		var diagnostics diag.Diagnostics
		actual := provider.NewModelToEnterpriseConverter(&diagnostics).NamespacePermission(provider.NamespacePermissionModel{
			ID:          types.StringValue("NAMESPACE_PERMISSION_ID"),
			NamespaceID: types.StringValue("NAMESPACE_ID"),
			Role:        types.StringValue("ROLE"),
			SubjectID:   types.StringValue("SUBJECT_ID"),
			SubjectType: types.StringValue("SUBJECT_TYPE"),
		})
		if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
			t.Log(diagnostics.Errors())
		}
		if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
			t.Errorf("unexpected difference: %s", diff)
		}
	})

	t.Run("Policy", func(t *testing.T) {
		t.Parallel()
		t.Run("empty", func(t *testing.T) {
			t.Parallel()
			expected := &pb.Policy{
				OriginatorId: "terraform",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).Policy(provider.PolicyModel{})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
		t.Run("properties", func(t *testing.T) {
			t.Parallel()
			expected := &pb.Policy{
				Description:  "DESCRIPTION",
				Enforced:     true,
				Explanation:  "EXPLANATION",
				Id:           "ID",
				Name:         "NAME",
				NamespaceId:  "NAMESPACE_ID",
				OriginatorId: "terraform",
				Rego:         []string{"REGO"},
				Remediation:  "REMEDIATION",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).Policy(provider.PolicyModel{
				Description: types.StringValue("DESCRIPTION"),
				Enforced:    types.BoolValue(true),
				Explanation: types.StringValue("EXPLANATION"),
				ID:          types.StringValue("ID"),
				Name:        types.StringValue("NAME"),
				NamespaceID: types.StringValue("NAMESPACE_ID"),
				PPL:         provider.PolicyLanguage{},
				Rego:        types.ListValueMust(types.StringType, []attr.Value{types.StringValue("REGO")}),
				Remediation: types.StringValue("REMEDIATION"),
			})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
	})

	t.Run("Route", func(t *testing.T) {
		t.Parallel()
		t.Run("empty", func(t *testing.T) {
			t.Parallel()
			expected := &pb.Route{
				OriginatorId: "terraform",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).Route(provider.RouteModel{})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
		t.Run("IdentityProviders", func(t *testing.T) {
			t.Parallel()
			expected := &pb.Route{
				IdentityProviders: []string{"IDP1", "IDP2"},
				OriginatorId:      provider.OriginatorID,
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).Route(provider.RouteModel{
				IdentityProviders: types.SetValueMust(types.StringType, []attr.Value{
					types.StringValue("IDP1"), types.StringValue("IDP2"),
				}),
			})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
		t.Run("SessionRecording", func(t *testing.T) {
			t.Parallel()
			expected := &pb.Route{
				OriginatorId:     provider.OriginatorID,
				SessionRecording: &pb.SessionRecording{Enabled: new(true)},
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).Route(provider.RouteModel{
				SessionRecording: &provider.RouteSessionRecordingModel{
					Enabled: types.BoolValue(true),
				},
			})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
		t.Run("OIDCBridge", func(t *testing.T) {
			t.Parallel()
			expected := &pb.Route{
				OidcBridge: &pb.OIDCBridge{
					ClientSecret: new("OIDC_CLIENT_SECRET"),
					Enabled:      new(true),
					RedirectUris: []string{"https://app.example.com/callback"},
				},
				OriginatorId: provider.OriginatorID,
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).Route(provider.RouteModel{
				OIDCBridge: types.ObjectValueMust(provider.OIDCBridgeObjectType().AttrTypes, map[string]attr.Value{
					"client_secret": types.StringValue("OIDC_CLIENT_SECRET"),
					"enabled":       types.BoolValue(true),
					"redirect_uris": types.SetValueMust(types.StringType, []attr.Value{types.StringValue("https://app.example.com/callback")}),
				}),
			})
			if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
				t.Log(diagnostics.Errors())
			}
			assert.Empty(t, cmp.Diff(expected, actual, protocmp.Transform()))
		})
		t.Run("MCP", func(t *testing.T) {
			t.Parallel()
			t.Run("Client", func(t *testing.T) {
				t.Parallel()
				expected := &pb.Route{
					OriginatorId: provider.OriginatorID,
					Mcp: &pb.MCP{
						Mode: &pb.MCP_Client{
							Client: &pb.MCPClient{},
						},
					},
				}
				var diagnostics diag.Diagnostics
				actual := provider.NewModelToEnterpriseConverter(&diagnostics).Route(provider.RouteModel{
					MCP: types.ObjectValueMust(provider.RouteMCPObjectType().AttrTypes, map[string]attr.Value{
						"client": types.ObjectValueMust(provider.RouteMCPClientObjectType().AttrTypes, map[string]attr.Value{}),
						"server": types.ObjectNull(provider.RouteMCPServerObjectType().AttrTypes),
					}),
				})
				if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
					t.Log(diagnostics.Errors())
				}
				if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
					t.Errorf("unexpected difference: %s", diff)
				}
			})
			t.Run("Server", func(t *testing.T) {
				t.Parallel()
				expected := &pb.Route{
					OriginatorId: provider.OriginatorID,
					Mcp: &pb.MCP{
						Mode: &pb.MCP_Server{
							Server: &pb.MCPServer{
								AuthorizationServerUrl: new("AUTHORIZATION_SERVER_URL"),
								UpstreamOauth2: &pb.UpstreamOAuth2{
									AuthorizationUrlParams: map[string]string{"x": "y"},
									ClientId:               "CLIENT_ID",
									ClientSecret:           "CLIENT_SECRET",
									Oauth2Endpoint: &pb.OAuth2Endpoint{
										AuthStyle: pb.OAuth2AuthStyle_OAUTH2_AUTH_STYLE_IN_HEADER.Enum(),
										AuthUrl:   "AUTH_URL",
										TokenUrl:  "TOKEN_URL",
									},
									Scopes: []string{"SCOPE1", "SCOPE2"},
								},
								MaxRequestBytes: new(uint32(1234)),
								Path:            new("PATH"),
							},
						},
					},
				}
				var diagnostics diag.Diagnostics
				actual := provider.NewModelToEnterpriseConverter(&diagnostics).Route(provider.RouteModel{
					MCP: types.ObjectValueMust(provider.RouteMCPObjectType().AttrTypes, map[string]attr.Value{
						"client": types.ObjectNull(provider.RouteMCPClientObjectType().AttrTypes),
						"server": types.ObjectValueMust(provider.RouteMCPServerObjectType().AttrTypes, map[string]attr.Value{
							"authorization_server_url": types.StringValue("AUTHORIZATION_SERVER_URL"),
							"max_request_bytes":        types.Int64Value(1234),
							"path":                     types.StringValue("PATH"),
							"upstream_oauth2": types.ObjectValueMust(provider.RouteMCPServerUpstreamOAuth2ObjectType().AttrTypes, map[string]attr.Value{
								"authorization_url_params": types.MapValueMust(types.StringType, map[string]attr.Value{
									"x": types.StringValue("y"),
								}),
								"client_id":     types.StringValue("CLIENT_ID"),
								"client_secret": types.StringValue("CLIENT_SECRET"),
								"oauth2_endpoint": types.ObjectValueMust(provider.RouteMCPServerUpstreamOAuth2OAuth2EndpointObjectType().AttrTypes, map[string]attr.Value{
									"auth_style": types.StringValue("in_header"),
									"auth_url":   types.StringValue("AUTH_URL"),
									"token_url":  types.StringValue("TOKEN_URL"),
								}),
								"scopes": types.SetValueMust(types.StringType, []attr.Value{
									types.StringValue("SCOPE1"), types.StringValue("SCOPE2"),
								}),
							}),
						}),
					}),
				})
				if !assert.Equal(t, 0, diagnostics.ErrorsCount()) {
					t.Log(diagnostics.Errors())
				}
				if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
					t.Errorf("unexpected difference: %s", diff)
				}
			})
		})
	})

	t.Run("RouteStringList", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name       string
			in         types.Set
			expect     *pb.Route_StringList
			errorCount int
		}{
			{
				"null",
				types.SetNull(types.StringType),
				nil,
				0,
			},
			{
				"unknown",
				types.SetUnknown(types.StringType),
				nil,
				0,
			},
			{
				"empty",
				types.SetValueMust(types.StringType, []attr.Value{}),
				&pb.Route_StringList{Values: []string{}},
				0,
			},
			{
				"entries",
				types.SetValueMust(types.StringType, []attr.Value{
					types.StringValue("a"), types.StringValue("b"), types.StringValue("c"),
				}),
				&pb.Route_StringList{Values: []string{
					"a", "b", "c",
				}},
				0,
			},
		} {
			var diagnostics diag.Diagnostics
			dst := provider.NewModelToEnterpriseConverter(&diagnostics).RouteStringList(path.Empty(), tc.in)
			assert.Empty(t, diagnostics)
			assert.Empty(t, cmp.Diff(tc.expect, dst, protocmp.Transform()))
		}
	})

	t.Run("ServiceAccount", func(t *testing.T) {
		t.Parallel()
		t.Run("empty", func(t *testing.T) {
			t.Parallel()
			expected := &pb.PomeriumServiceAccount{
				OriginatorId: new("terraform"),
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).ServiceAccount(provider.ServiceAccountModel{})
			assert.Empty(t, diagnostics)
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
		t.Run("properties", func(t *testing.T) {
			t.Parallel()
			expected := &pb.PomeriumServiceAccount{
				Description:  new("DESCRIPTION"),
				ExpiresAt:    timestamppb.New(time.Date(2026, 1, 1, 16, 0, 0, 0, time.UTC)),
				Id:           "ID",
				NamespaceId:  new("NAMESPACE_ID"),
				OriginatorId: new("terraform"),
				UserId:       "NAME",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).ServiceAccount(provider.ServiceAccountModel{
				Description: types.StringValue("DESCRIPTION"),
				ExpiresAt:   types.StringValue("2026-01-01T16:00:00Z"),
				ID:          types.StringValue("ID"),
				Name:        types.StringValue("NAME"),
				NamespaceID: types.StringValue("NAMESPACE_ID"),
				UserID:      types.StringValue("USER_ID"),
			})
			assert.Empty(t, diagnostics)
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
	})

	t.Run("Settings", func(t *testing.T) {
		t.Parallel()
		t.Run("empty", func(t *testing.T) {
			t.Parallel()
			expected := &pb.Settings{
				OriginatorId: "terraform",
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).Settings(provider.SettingsModel{})
			assert.Empty(t, diagnostics)
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
		t.Run("properties", func(t *testing.T) {
			expected := &pb.Settings{
				AccessLogFields:               &pb.Settings_StringList{Values: []string{"authority", "duration", "path"}},
				Address:                       new("127.0.0.1:8443"),
				AuthenticateServiceUrl:        new("https://authenticate.example.com"),
				AuthorizeLogFields:            &pb.Settings_StringList{Values: []string{"request-id", "path", "ip"}},
				AuthorizeServiceUrl:           new("https://authorize.example.com"),
				Autocert:                      new(true),
				AutocertDir:                   new("/tmp/autocert"),
				AutocertMustStaple:            new(true),
				AutocertUseStaging:            new(false),
				BearerTokenFormat:             pb.BearerTokenFormat_BEARER_TOKEN_FORMAT_IDP_ACCESS_TOKEN.Enum(),
				CacheServiceUrl:               new("https://cache.example.com"),
				CertificateAuthority:          new("CERTIFICATE_AUTHORITY"),
				CertificateAuthorityFile:      new("/tmp/certificate-authority"),
				CertificateAuthorityKeyPairId: new("CERTIFICATE_AUTHORITY_KEY_PAIR_ID"),
				ClientCa:                      new("CLIENT_CA"),
				ClientCaFile:                  new("/tmp/client-ca"),
				ClientCaKeyPairId:             new("CLIENT_CA_KEY_PAIR_ID"),
				CodecType:                     pb.CodecType_CODEC_TYPE_HTTP2.Enum(),
				CookieDomain:                  new("example.com"),
				CookieExpire:                  durationpb.New(15 * time.Minute),
				CookieHttpOnly:                new(true),
				CookieName:                    new("COOKIE"),
				CookieSameSite:                new("Strict"),
				CookieSecret:                  new("COOKIE_SECRET"),
				CookieSecure:                  new(true),
				DarkmodePrimaryColor:          new("DARKMODE_PRIMARY_COLOR"),
				DarkmodeSecondaryColor:        new("DARKMODE_SECONDARY_COLOR"),
				DatabrokerServiceUrl:          new("https://databroker.example.com"),
				DefaultUpstreamTimeout:        durationpb.New(13 * time.Second),
				DnsFailureRefreshRate:         durationpb.New(14 * time.Second),
				DnsLookupFamily:               new("V6_ONLY"),
				DnsQueryTimeout:               durationpb.New(5 * time.Second),
				DnsQueryTries:                 proto.Uint32(33),
				DnsRefreshRate:                durationpb.New(15 * time.Second),
				DnsUdpMaxQueries:              proto.Uint32(34),
				DnsUseTcp:                     new(true),
				EnvoyDynamicExtensions:        &pb.Settings_StringList{Values: []string{"/etc/envoy/ext1.so", "/etc/envoy/ext2.so"}},
				ErrorMessageFirstParagraph:    new("ERROR_MESSAGE"),
				FaviconUrl:                    new("https://favicon.example.com"),
				GoogleCloudServerlessAuthenticationServiceAccount: new("GOOGLE_CLOUD_SERVERLESS_AUTHENTICATION_SERVICE_ACCOUNT"),
				GrpcAddress:                     new("127.0.0.1:5443"),
				GrpcInsecure:                    new(true),
				HttpRedirectAddr:                new("127.0.0.1:8000"),
				IdentityProviderRefreshInterval: durationpb.New(5 * time.Second),
				IdentityProviderRefreshTimeout:  durationpb.New(6 * time.Second),
				IdentityProviders: map[string]*pb.IdentityProvider{
					"idp1": {
						Issuer:        "https://issuer1.example.com",
						JwksUrl:       "https://issuer1.example.com/.well-known/jwks.json",
						SupportedAlgs: []string{"RS256", "ES256"},
						Audiences:     []string{"AUDIENCE1"},
					},
					"idp2": {
						Issuer:    "https://issuer2.example.com",
						Audiences: []string{"AUDIENCE2"},
					},
				},
				IdpAccessTokenAllowedAudiences: &pb.Settings_StringList{Values: []string{"a", "b"}},
				IdpClientId:                    new("IDP_CLIENT_ID"),
				IdpClientSecret:                new("IDP_CLIENT_SECRET"),
				IdpProvider:                    new("IDP_PROVIDER"),
				IdpProviderUrl:                 new("https://idp.example.com"),
				IdpRefreshDirectoryInterval:    durationpb.New(7 * time.Second),
				IdpRefreshDirectoryTimeout:     durationpb.New(8 * time.Second),
				IdpServiceAccount:              new("IDP_SERVICE_ACCOUNT"),
				InsecureServer:                 new(true),
				InstallationId:                 new("INSTALLATION_ID"),
				JwtClaimsHeaders:               map[string]string{"X": "Y"},
				JwtGroupsFilter:                &pb.JwtGroupsFilter{InferFromPpl: new(true), Groups: []string{"z"}},
				JwtIssuerFormat:                pb.IssuerFormat_IssuerURI.Enum(),
				LogLevel:                       new("debug"),
				LogoUrl:                        new("https://logo.example.com"),
				McpAllowedAsMetadataDomains:    &pb.Settings_StringList{Values: []string{"domain1", "domain2"}},
				McpAllowedClientIdDomains:      &pb.Settings_StringList{Values: []string{"domain3", "domain4"}},
				MetricsAddress:                 new("127.0.0.1:9999"),
				OidcBridge: &pb.OIDCBridge{
					Enabled:      new(true),
					RedirectUris: []string{"https://app.example.com/callback"},
				},
				OriginatorId:                       "terraform",
				PassIdentityHeaders:                new(true),
				PrimaryColor:                       new("PRIMARY_COLOR"),
				ProxyLogLevel:                      new("error"),
				RejectPathSemicolons:               new(false),
				RequestParams:                      map[string]string{"C": "D"},
				Scopes:                             []string{"SCOPE1", "SCOPE2", "SCOPE3"},
				SecondaryColor:                     new("SECONDARY_COLOR"),
				SessionRecordingConcurrency:        proto.Uint32(4),
				SetResponseHeaders:                 map[string]string{"E": "F"},
				SkipXffAppend:                      new(true),
				SshAddress:                         new("SSH_ADDRESS"),
				SshHostKeyFiles:                    &pb.Settings_StringList{Values: []string{"HOST1", "HOST2"}},
				SshHostKeys:                        &pb.Settings_StringList{Values: []string{"HOST3", "HOST4"}},
				SshUserCaKey:                       new("SSH_USER_CA_KEY"),
				SshUserCaKeyFile:                   new("SSH_USER_CA_KEY_FILE"),
				SshTwoPersonApprovalRequestTimeout: durationpb.New(100 * time.Minute),
				TimeoutIdle:                        durationpb.New(3 * time.Minute),
				TimeoutRead:                        durationpb.New(4 * time.Minute),
				TimeoutWrite:                       durationpb.New(5 * time.Minute),
			}
			var diagnostics diag.Diagnostics
			actual := provider.NewModelToEnterpriseConverter(&diagnostics).Settings(provider.SettingsModel{
				AccessLogFields:               types.SetValueMust(types.StringType, []attr.Value{types.StringValue("authority"), types.StringValue("duration"), types.StringValue("path")}),
				Address:                       types.StringValue("127.0.0.1:8443"),
				AuthenticateServiceURL:        types.StringValue("https://authenticate.example.com"),
				AuthorizeLogFields:            types.SetValueMust(types.StringType, []attr.Value{types.StringValue("request-id"), types.StringValue("path"), types.StringValue("ip")}),
				AuthorizeServiceURL:           types.StringValue("https://authorize.example.com"),
				Autocert:                      types.BoolValue(true),
				AutocertDir:                   types.StringValue("/tmp/autocert"),
				AutocertMustStaple:            types.BoolValue(true),
				AutocertUseStaging:            types.BoolValue(false),
				BearerTokenFormat:             types.StringValue("idp_access_token"),
				CacheServiceURL:               types.StringValue("https://cache.example.com"),
				CertificateAuthority:          types.StringValue("CERTIFICATE_AUTHORITY"),
				CertificateAuthorityFile:      types.StringValue("/tmp/certificate-authority"),
				CertificateAuthorityKeyPairID: types.StringValue("CERTIFICATE_AUTHORITY_KEY_PAIR_ID"),
				ClientCA:                      types.StringValue("CLIENT_CA"),
				ClientCAFile:                  types.StringValue("/tmp/client-ca"),
				ClientCAKeyPairID:             types.StringValue("CLIENT_CA_KEY_PAIR_ID"),
				CodecType:                     types.StringValue("http2"),
				CookieDomain:                  types.StringValue("example.com"),
				CookieExpire:                  timetypes.NewGoDurationValue(15 * time.Minute),
				CookieHTTPOnly:                types.BoolValue(true),
				CookieName:                    types.StringValue("COOKIE"),
				CookieSameSite:                types.StringValue("Strict"),
				CookieSecret:                  types.StringValue("COOKIE_SECRET"),
				CookieSecure:                  types.BoolValue(true),
				DarkmodePrimaryColor:          types.StringValue("DARKMODE_PRIMARY_COLOR"),
				DarkmodeSecondaryColor:        types.StringValue("DARKMODE_SECONDARY_COLOR"),
				DatabrokerServiceURL:          types.StringValue("https://databroker.example.com"),
				DefaultUpstreamTimeout:        timetypes.NewGoDurationValue(13 * time.Second),
				DNSFailureRefreshRate:         timetypes.NewGoDurationValue(14 * time.Second),
				DNSLookupFamily:               types.StringValue("V6_ONLY"),
				DNSQueryTimeout:               timetypes.NewGoDurationValue(5 * time.Second),
				DNSQueryTries:                 types.Int64Value(33),
				DNSRefreshRate:                timetypes.NewGoDurationValue(15 * time.Second),
				DNSUDPMaxQueries:              types.Int64Value(34),
				DNSUseTCP:                     types.BoolValue(true),
				EnvoyDynamicExtensions:        types.SetValueMust(types.StringType, []attr.Value{types.StringValue("/etc/envoy/ext1.so"), types.StringValue("/etc/envoy/ext2.so")}),
				ErrorMessageFirstParagraph:    types.StringValue("ERROR_MESSAGE"),
				FaviconURL:                    types.StringValue("https://favicon.example.com"),
				GoogleCloudServerlessAuthenticationServiceAccount: types.StringValue("GOOGLE_CLOUD_SERVERLESS_AUTHENTICATION_SERVICE_ACCOUNT"),
				GRPCAddress:                     types.StringValue("127.0.0.1:5443"),
				GRPCInsecure:                    types.BoolValue(true),
				HTTPRedirectAddr:                types.StringValue("127.0.0.1:8000"),
				IdentityProviderRefreshInterval: timetypes.NewGoDurationValue(5 * time.Second),
				IdentityProviderRefreshTimeout:  timetypes.NewGoDurationValue(6 * time.Second),
				IdentityProviders: types.MapValueMust(provider.IdentityProviderObjectType(), map[string]attr.Value{
					"idp1": types.ObjectValueMust(provider.IdentityProviderObjectType().AttrTypes, map[string]attr.Value{
						"issuer":         types.StringValue("https://issuer1.example.com"),
						"jwks_url":       types.StringValue("https://issuer1.example.com/.well-known/jwks.json"),
						"supported_algs": types.SetValueMust(types.StringType, []attr.Value{types.StringValue("RS256"), types.StringValue("ES256")}),
						"audiences":      types.SetValueMust(types.StringType, []attr.Value{types.StringValue("AUDIENCE1")}),
					}),
					"idp2": types.ObjectValueMust(provider.IdentityProviderObjectType().AttrTypes, map[string]attr.Value{
						"issuer":         types.StringValue("https://issuer2.example.com"),
						"jwks_url":       types.StringValue(""),
						"supported_algs": types.SetNull(types.StringType),
						"audiences":      types.SetValueMust(types.StringType, []attr.Value{types.StringValue("AUDIENCE2")}),
					}),
				}),
				IDPAccessTokenAllowedAudiences: types.SetValueMust(types.StringType, []attr.Value{types.StringValue("a"), types.StringValue("b")}),
				IdpClientID:                    types.StringValue("IDP_CLIENT_ID"),
				IdpClientSecret:                types.StringValue("IDP_CLIENT_SECRET"),
				IdpProvider:                    types.StringValue("IDP_PROVIDER"),
				IdpProviderURL:                 types.StringValue("https://idp.example.com"),
				IdpRefreshDirectoryInterval:    timetypes.NewGoDurationValue(7 * time.Second),
				IdpRefreshDirectoryTimeout:     timetypes.NewGoDurationValue(8 * time.Second),
				IdpServiceAccount:              types.StringValue("IDP_SERVICE_ACCOUNT"),
				InsecureServer:                 types.BoolValue(true),
				InstallationID:                 types.StringValue("INSTALLATION_ID"),
				JWTClaimsHeaders:               types.MapValueMust(types.StringType, map[string]attr.Value{"X": types.StringValue("Y")}),
				JWTGroupsFilter:                types.ObjectValueMust(map[string]attr.Type{"infer_from_ppl": types.BoolType, "groups": types.ListType{ElemType: types.StringType}}, map[string]attr.Value{"infer_from_ppl": types.BoolValue(true), "groups": types.ListValueMust(types.StringType, []attr.Value{types.StringValue("z")})}),
				JWTIssuerFormat:                types.StringValue("IssuerURI"),
				LogLevel:                       types.StringValue("debug"),
				LogoURL:                        types.StringValue("https://logo.example.com"),
				MCPAllowedAsMetadataDomains:    types.SetValueMust(types.StringType, []attr.Value{types.StringValue("domain1"), types.StringValue("domain2")}),
				MCPAllowedClientIDDomains:      types.SetValueMust(types.StringType, []attr.Value{types.StringValue("domain3"), types.StringValue("domain4")}),
				MetricsAddress:                 types.StringValue("127.0.0.1:9999"),
				OIDCBridge: types.ObjectValueMust(provider.OIDCBridgeObjectType().AttrTypes, map[string]attr.Value{
					"client_secret": types.StringNull(),
					"enabled":       types.BoolValue(true),
					"redirect_uris": types.SetValueMust(types.StringType, []attr.Value{types.StringValue("https://app.example.com/callback")}),
				}),
				PassIdentityHeaders:                types.BoolValue(true),
				PrimaryColor:                       types.StringValue("PRIMARY_COLOR"),
				ProxyLogLevel:                      types.StringValue("error"),
				RejectPathSemicolons:               types.BoolValue(false),
				RequestParams:                      types.MapValueMust(types.StringType, map[string]attr.Value{"C": types.StringValue("D")}),
				Scopes:                             types.SetValueMust(types.StringType, []attr.Value{types.StringValue("SCOPE1"), types.StringValue("SCOPE2"), types.StringValue("SCOPE3")}),
				SecondaryColor:                     types.StringValue("SECONDARY_COLOR"),
				SessionRecordingConcurrency:        types.Int64Value(4),
				SetResponseHeaders:                 types.MapValueMust(types.StringType, map[string]attr.Value{"E": types.StringValue("F")}),
				SkipXFFAppend:                      types.BoolValue(true),
				SSHAddress:                         types.StringValue("SSH_ADDRESS"),
				SSHHostKeyFiles:                    types.SetValueMust(types.StringType, []attr.Value{types.StringValue("HOST1"), types.StringValue("HOST2")}),
				SSHHostKeys:                        types.SetValueMust(types.StringType, []attr.Value{types.StringValue("HOST3"), types.StringValue("HOST4")}),
				SSHUserCAKey:                       types.StringValue("SSH_USER_CA_KEY"),
				SSHUserCAKeyFile:                   types.StringValue("SSH_USER_CA_KEY_FILE"),
				SSHTwoPersonApprovalRequestTimeout: timetypes.NewGoDurationValue(100 * time.Minute),
				TimeoutIdle:                        timetypes.NewGoDurationValue(3 * time.Minute),
				TimeoutRead:                        timetypes.NewGoDurationValue(4 * time.Minute),
				TimeoutWrite:                       timetypes.NewGoDurationValue(5 * time.Minute),
			})
			assert.Empty(t, diagnostics)
			if diff := cmp.Diff(expected, actual, protocmp.Transform()); diff != "" {
				t.Errorf("unexpected difference: %s", diff)
			}
		})
	})

	t.Run("SettingsStringList", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name       string
			in         types.Set
			expect     *pb.Settings_StringList
			errorCount int
		}{
			{
				"null",
				types.SetNull(types.StringType),
				nil,
				0,
			},
			{
				"unknown",
				types.SetUnknown(types.StringType),
				nil,
				0,
			},
			{
				"empty",
				types.SetValueMust(types.StringType, []attr.Value{}),
				&pb.Settings_StringList{Values: []string{}},
				0,
			},
			{
				"entries",
				types.SetValueMust(types.StringType, []attr.Value{
					types.StringValue("a"), types.StringValue("b"), types.StringValue("c"),
				}),
				&pb.Settings_StringList{Values: []string{
					"a", "b", "c",
				}},
				0,
			},
		} {
			var diagnostics diag.Diagnostics
			dst := provider.NewModelToEnterpriseConverter(&diagnostics).SettingsStringList(path.Empty(), tc.in)
			assert.Empty(t, diagnostics)
			assert.Empty(t, cmp.Diff(tc.expect, dst, protocmp.Transform()))
		}
	})
	t.Run("RecordingDataSource", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name string
			src  provider.RecordingDataSourceModel
			want *pb.Datasource
		}{
			{
				name: "all set",
				src: provider.RecordingDataSourceModel{
					Name:      types.StringValue("ds-a"),
					Namespace: types.StringValue("default"),
					BucketURI: types.StringValue("s3://bucket"),
				},
				want: &pb.Datasource{
					Namespace: "default",
					Entry: &pb.DatasourceEntry{
						Name:      "ds-a",
						BucketURI: "s3://bucket",
					},
				},
			},
			{
				name: "null values",
				src: provider.RecordingDataSourceModel{
					Name:      types.StringNull(),
					Namespace: types.StringNull(),
					BucketURI: types.StringNull(),
				},
				want: &pb.Datasource{
					Namespace: "",
					Entry: &pb.DatasourceEntry{
						Name:      "",
						BucketURI: "",
					},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var diagnostics diag.Diagnostics
				ds := provider.NewModelToEnterpriseConverter(&diagnostics).RecordingDataSource(tc.src)
				assert.Empty(t, diagnostics)
				assert.Empty(t, cmp.Diff(tc.want, ds, protocmp.Transform()))
			})
		}
	})
}
