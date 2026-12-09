package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	keysquid "github.com/keysquid/keysquid-go"
)

var _ provider.Provider = (*keysquidProvider)(nil)

type keysquidProvider struct{ version string }

// New returns the provider factory.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &keysquidProvider{version: version} }
}

type providerModel struct {
	AgentURL     types.String `tfsdk:"agent_url"`
	ClientID     types.String `tfsdk:"client_id"`
	ClientSecret types.String `tfsdk:"client_secret"`
	Token        types.String `tfsdk:"token"`
}

func (p *keysquidProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "keysquid"
	resp.Version = p.version
}

func (p *keysquidProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Read and set Keysquid secrets through your Keysquid agent. Values are decrypted by the agent inside your network; " +
			"Terraform never talks to Keysquid's cloud.",
		Attributes: map[string]schema.Attribute{
			"agent_url": schema.StringAttribute{
				MarkdownDescription: "URL of the agent's secrets API, e.g. `https://keysquid-agent.internal:8787`. Defaults to `KEYSQUID_AGENT_URL`.",
				Optional:            true,
			},
			"client_id": schema.StringAttribute{
				MarkdownDescription: "Universal-auth client ID of a machine identity. Defaults to `KEYSQUID_CLIENT_ID`.",
				Optional:            true,
			},
			"client_secret": schema.StringAttribute{
				MarkdownDescription: "Universal-auth client secret. Defaults to `KEYSQUID_CLIENT_SECRET`.",
				Optional:            true,
				Sensitive:           true,
			},
			"token": schema.StringAttribute{
				MarkdownDescription: "Alternatively, an identity token `kwi_<uuid>.<secret>`. Defaults to `KEYSQUID_TOKEN`.",
				Optional:            true,
				Sensitive:           true,
			},
		},
	}
}

func pick(v types.String, env string) string {
	if !v.IsNull() && !v.IsUnknown() && v.ValueString() != "" {
		return v.ValueString()
	}
	return os.Getenv(env)
}

func (p *keysquidProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for attr, v := range map[string]types.String{"agent_url": m.AgentURL, "client_id": m.ClientID, "client_secret": m.ClientSecret, "token": m.Token} {
		if v.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root(attr), "Unknown value", "The provider can't be configured with a value that is only known after apply.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	url := pick(m.AgentURL, "KEYSQUID_AGENT_URL")
	id, secret, token := pick(m.ClientID, "KEYSQUID_CLIENT_ID"), pick(m.ClientSecret, "KEYSQUID_CLIENT_SECRET"), pick(m.Token, "KEYSQUID_TOKEN")

	var auth keysquid.Auth
	switch {
	case id != "" && secret != "":
		auth = keysquid.UniversalAuth{ClientID: id, ClientSecret: secret}
	case token != "":
		auth = keysquid.TokenAuth{Token: token}
	default:
		resp.Diagnostics.AddError("Missing credentials", "Set client_id and client_secret (or KEYSQUID_CLIENT_ID / KEYSQUID_CLIENT_SECRET), or token (KEYSQUID_TOKEN).")
		return
	}
	c, err := keysquid.NewClient(keysquid.Config{
		AgentURL:     url,
		Auth:         auth,
		DisableCache: true, // Terraform needs the agent's current state on every read
		UserAgent:    "terraform-provider-keysquid/" + p.version,
	})
	if err != nil {
		resp.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}
	resp.DataSourceData = c
	resp.ResourceData = c
}

func (p *keysquidProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewSecretResource}
}

func (p *keysquidProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{NewSecretsDataSource}
}
