package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	keysquid "github.com/keysquid/keysquid-go"
)

var (
	_ resource.Resource                   = (*secretResource)(nil)
	_ resource.ResourceWithConfigure      = (*secretResource)(nil)
	_ resource.ResourceWithImportState    = (*secretResource)(nil)
	_ resource.ResourceWithValidateConfig = (*secretResource)(nil)
)

// keyRE mirrors the agent's KEY_RE.
var keyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)

type secretResource struct{ client *keysquid.Client }

// NewSecretResource is the keysquid_secret resource.
func NewSecretResource() resource.Resource { return &secretResource{} }

type secretModel struct {
	ID             types.String `tfsdk:"id"`
	Project        types.String `tfsdk:"project"`
	Env            types.String `tfsdk:"env"`
	Path           types.String `tfsdk:"path"`
	Key            types.String `tfsdk:"key"`
	Value          types.String `tfsdk:"value"`
	ValueWO        types.String `tfsdk:"value_wo"`
	ValueWOVersion types.Int64  `tfsdk:"value_wo_version"`
	Comment        types.String `tfsdk:"comment"`
	Version        types.Int64  `tfsdk:"version"`
}

func (r *secretResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_secret"
}

func (r *secretResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Sets one secret through the Keysquid agent (an upsert: create and update are the same `PUT`).\n\n" +
			"**Destroy does not delete the secret.** The agent's API has no delete, so destroying (or replacing) this resource " +
			"only removes it from Terraform state and leaves the value in Keysquid; delete it in the Keysquid dashboard if needed.\n\n" +
			"Use `value_wo` (Terraform 1.11+) to keep the value out of plans and state entirely, bumping `value_wo_version` " +
			"to push a new value. With `value`, the value is stored (sensitive) in state and drift made outside Terraform is corrected.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "`<project>/<env><path>/<key>` (also the import ID).",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"project": schema.StringAttribute{Required: true, PlanModifiers: replace, MarkdownDescription: "Project slug."},
			"env":     schema.StringAttribute{Required: true, PlanModifiers: replace, MarkdownDescription: "Environment slug."},
			"path": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString("/"), PlanModifiers: replace,
				MarkdownDescription: "Folder path (default `/`).",
			},
			"key": schema.StringAttribute{Required: true, PlanModifiers: replace, MarkdownDescription: "Secret name, e.g. `DATABASE_URL`."},
			"value": schema.StringAttribute{
				Optional: true, Sensitive: true,
				MarkdownDescription: "The value (stored in state, marked sensitive). Exactly one of `value` or `value_wo`.",
			},
			"value_wo": schema.StringAttribute{
				Optional: true, Sensitive: true, WriteOnly: true,
				MarkdownDescription: "Write-only value: sent to the agent, never stored in plan or state (Terraform 1.11+). " +
					"Change `value_wo_version` to apply a new value.",
			},
			"value_wo_version": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Bump to re-send `value_wo` (Terraform can't diff write-only values).",
			},
			"comment": schema.StringAttribute{Optional: true, MarkdownDescription: "Change comment recorded with the new version."},
			"version": schema.Int64Attribute{Computed: true, MarkdownDescription: "Version number the agent assigned to the last write."},
		},
	}
}

func (r *secretResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m secretModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	hasValue, hasWO := !m.Value.IsNull(), !m.ValueWO.IsNull()
	if hasValue && hasWO {
		resp.Diagnostics.AddAttributeError(path.Root("value_wo"), "Conflicting values", "Set either value or value_wo, not both.")
	}
	if !hasValue && !hasWO && !m.Value.IsUnknown() && !m.ValueWO.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("value"), "Missing value", "Set value or value_wo.")
	}
	if !m.Key.IsUnknown() && !m.Key.IsNull() && !keyRE.MatchString(m.Key.ValueString()) {
		resp.Diagnostics.AddAttributeError(path.Root("key"), "Invalid key", "Keys start with a letter or _ and contain letters, digits, _ . - (max 128).")
	}
	if !m.Path.IsUnknown() && !m.Path.IsNull() && !strings.HasPrefix(m.Path.ValueString(), "/") {
		resp.Diagnostics.AddAttributeError(path.Root("path"), "Invalid path", "path must start with /.")
	}
}

func (r *secretResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*keysquid.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("expected *keysquid.Client, got %T", req.ProviderData))
		return
	}
	r.client = c
}

func (m *secretModel) scope() keysquid.Scope {
	p := m.Path.ValueString()
	if p == "" {
		p = "/"
	}
	return keysquid.Scope{Project: m.Project.ValueString(), Env: m.Env.ValueString(), Path: p}
}

// FormatID builds `<project>/<env><path>/<key>`.
func FormatID(project, env, p, key string) string {
	p = strings.TrimSuffix(p, "/")
	return project + "/" + env + p + "/" + key
}

// ParseID is the inverse of FormatID: first segment project, second env, last key, the rest is the path.
func ParseID(id string) (project, env, p, key string, err error) {
	parts := strings.Split(id, "/")
	if len(parts) < 3 {
		return "", "", "", "", fmt.Errorf("expected <project>/<env>[/<path>]/<KEY>, got %q", id)
	}
	for _, s := range parts {
		if s == "" {
			return "", "", "", "", fmt.Errorf("empty segment in %q", id)
		}
	}
	project, env, key = parts[0], parts[1], parts[len(parts)-1]
	p = "/" + strings.Join(parts[2:len(parts)-1], "/")
	return project, env, p, key, nil
}

// write PUTs the value: from `value`, or from the write-only `value_wo` in the configuration.
func (r *secretResource) write(ctx context.Context, plan *secretModel, config *secretModel) error {
	v := plan.Value.ValueString()
	if plan.Value.IsNull() {
		v = config.ValueWO.ValueString()
	}
	res, err := r.client.SetSecret(ctx, plan.Key.ValueString(), v, plan.Comment.ValueString(), plan.scope())
	if err != nil {
		return err
	}
	plan.Version = types.Int64Value(int64(res.Version))
	plan.Path = types.StringValue(res.Path)
	plan.ID = types.StringValue(FormatID(plan.Project.ValueString(), plan.Env.ValueString(), res.Path, plan.Key.ValueString()))
	plan.ValueWO = types.StringNull() // never persisted
	return nil
}

func (r *secretResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config secretModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.write(ctx, &plan, &config); err != nil {
		resp.Diagnostics.AddError("Setting secret failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *secretResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, config secretModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.write(ctx, &plan, &config); err != nil {
		resp.Diagnostics.AddError("Setting secret failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read reads the folder's own (unexpanded, non-imported) value, so references like ${OTHER} don't show as drift.
func (r *secretResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st secretModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	res, err := r.client.ListSecrets(ctx, keysquid.ListOptions{Scope: st.scope(), SkipExpand: true, SkipImports: true})
	if err != nil {
		resp.Diagnostics.AddError("Reading secret failed", err.Error())
		return
	}
	var found *keysquid.Secret
	for i := range res.Secrets {
		if res.Secrets[i].Key == st.Key.ValueString() && res.Secrets[i].Path == st.scope().Path {
			found = &res.Secrets[i]
			break
		}
	}
	if found == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	// Write-only mode keeps value null; otherwise track the live value so out-of-band changes show up as drift.
	if !st.Value.IsNull() {
		st.Value = types.StringValue(found.Value)
	}
	st.ValueWO = types.StringNull()
	resp.Diagnostics.Append(resp.State.Set(ctx, &st)...)
}

func (r *secretResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Secret not deleted in Keysquid",
		"The Keysquid agent API doesn't support deleting secrets. The secret was removed from Terraform state but still exists in Keysquid; delete it in the Keysquid dashboard if it's no longer needed.",
	)
}

func (r *secretResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	project, env, p, key, err := ParseID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), FormatID(project, env, p, key))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("project"), project)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("env"), env)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("path"), p)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("key"), key)...)
	// Imported resources track the live value; switch to value_wo in config if you don't want it in state.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("value"), "")...)
}
