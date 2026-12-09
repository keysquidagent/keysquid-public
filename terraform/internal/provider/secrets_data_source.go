package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	keysquid "github.com/keysquid/keysquid-go"
)

var (
	_ datasource.DataSource              = (*secretsDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*secretsDataSource)(nil)
)

type secretsDataSource struct{ client *keysquid.Client }

// NewSecretsDataSource is the keysquid_secrets data source.
func NewSecretsDataSource() datasource.DataSource { return &secretsDataSource{} }

type secretsModel struct {
	ID             types.String `tfsdk:"id"`
	Project        types.String `tfsdk:"project"`
	Env            types.String `tfsdk:"env"`
	Path           types.String `tfsdk:"path"`
	Recursive      types.Bool   `tfsdk:"recursive"`
	Expand         types.Bool   `tfsdk:"expand"`
	IncludeImports types.Bool   `tfsdk:"include_imports"`
	Secrets        types.Map    `tfsdk:"secrets"`
}

func (d *secretsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_secrets"
}

func (d *secretsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads every secret in a Keysquid folder as a sensitive map of `KEY => value`. " +
			"Values end up in Terraform state: protect your state backend accordingly.",
		Attributes: map[string]schema.Attribute{
			"id":              schema.StringAttribute{Computed: true, MarkdownDescription: "`<project>/<env><path>`."},
			"project":         schema.StringAttribute{Required: true, MarkdownDescription: "Project slug."},
			"env":             schema.StringAttribute{Required: true, MarkdownDescription: "Environment slug."},
			"path":            schema.StringAttribute{Optional: true, MarkdownDescription: "Folder path, default `/`."},
			"recursive":       schema.BoolAttribute{Optional: true, MarkdownDescription: "Include subfolders. If a key exists in several folders, the one closest to `path` wins."},
			"expand":          schema.BoolAttribute{Optional: true, MarkdownDescription: "Expand secret references (default `true`)."},
			"include_imports": schema.BoolAttribute{Optional: true, MarkdownDescription: "Include imported secrets (default `true`)."},
			"secrets": schema.MapAttribute{
				Computed:            true,
				Sensitive:           true,
				ElementType:         types.StringType,
				MarkdownDescription: "Secret values by key.",
			},
		},
	}
}

func (d *secretsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*keysquid.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("expected *keysquid.Client, got %T", req.ProviderData))
		return
	}
	d.client = c
}

func (d *secretsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m secretsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p := m.Path.ValueString()
	if p == "" {
		p = "/"
	}
	res, err := d.client.ListSecrets(ctx, keysquid.ListOptions{
		Scope:       keysquid.Scope{Project: m.Project.ValueString(), Env: m.Env.ValueString(), Path: p},
		Recursive:   m.Recursive.ValueBool(),
		SkipExpand:  !m.Expand.IsNull() && !m.Expand.ValueBool(),
		SkipImports: !m.IncludeImports.IsNull() && !m.IncludeImports.ValueBool(),
	})
	if err != nil {
		resp.Diagnostics.AddError("Reading secrets failed", err.Error())
		return
	}
	for _, w := range res.Warnings {
		resp.Diagnostics.AddWarning("Keysquid agent warning", w)
	}
	values := map[string]string{}
	for _, s := range res.Secrets { // the agent returns the requested folder first
		if _, dup := values[s.Key]; !dup {
			values[s.Key] = s.Value
		}
	}
	mv, diags := types.MapValueFrom(ctx, types.StringType, values)
	resp.Diagnostics.Append(diags...)
	m.Secrets = mv
	m.ID = types.StringValue(m.Project.ValueString() + "/" + m.Env.ValueString() + p)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
