package compute

import (
	"context"
	"fmt"

	computev1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/compute/v1beta"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"google.golang.org/grpc/status"

	"github.com/bsuv/terraform-provider-namespace/internal/client"
	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

var (
	_ datasource.DataSource              = &persistentVolumeSnapshotDataSource{}
	_ datasource.DataSourceWithConfigure = &persistentVolumeSnapshotDataSource{}
)

// NewPersistentVolumeSnapshotDataSource creates a new persistent volume snapshot data source.
func NewPersistentVolumeSnapshotDataSource() datasource.DataSource {
	return &persistentVolumeSnapshotDataSource{}
}

type persistentVolumeSnapshotDataSource struct {
	client ServiceClient
}

// PersistentVolumeSnapshotDataSourceModel defines the data source state model.
type PersistentVolumeSnapshotDataSourceModel struct {
	ID                 types.String                        `tfsdk:"id"`
	Tag                types.String                        `tfsdk:"tag"`
	Site               types.String                        `tfsdk:"site"`
	CreatedAt          types.String                        `tfsdk:"created_at"`
	UsedBytes          types.Int64                         `tfsdk:"used_bytes"`
	SnapshotFrom       types.String                        `tfsdk:"snapshot_from"`
	CompletedSnapshot  types.String                        `tfsdk:"completed_snapshot"`
	NetNewUsedBytes    types.Int64                         `tfsdk:"net_new_used_bytes"`
	AttachedInstanceID types.String                        `tfsdk:"attached_instance_id"`
	ReleasedAt         types.String                        `tfsdk:"released_at"`
	ReleasedReason     types.String                        `tfsdk:"released_reason"`
	AbandonedAt        types.String                        `tfsdk:"abandoned_at"`
	MetadataVersion    types.String                        `tfsdk:"metadata_version"`
	Usage              *PersistentVolumeSnapshotUsageModel `tfsdk:"usage"`
}

// PersistentVolumeSnapshotUsageModel defines disk-page usage metrics for a completed snapshot.
type PersistentVolumeSnapshotUsageModel struct {
	SnapshotBlobID      types.String `tfsdk:"snapshot_blob_id"`
	PageCount           types.Int64  `tfsdk:"page_count"`
	PageBytes           types.Int64  `tfsdk:"page_bytes"`
	AllocatedBlockCount types.Int64  `tfsdk:"allocated_block_count"`
	BlockSizeBytes      types.Int64  `tfsdk:"block_size_bytes"`
	AllocatedBytes      types.Int64  `tfsdk:"allocated_bytes"`
}

func (d *persistentVolumeSnapshotDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_persistent_volume_snapshot"
}

func (d *persistentVolumeSnapshotDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	attrs := persistentVolumeSnapshotCommonAttributes()
	attrs["id"] = schema.StringAttribute{
		Description: "Required snapshot ID returned by `namespace_persistent_volume_snapshots` (not a metadata blob ID).",
		Required:    true,
		Validators: []validator.String{
			tfutil.NonEmptyString(),
		},
	}
	attrs["tag"] = schema.StringAttribute{
		Description: "Required persistent volume tag that the snapshot belongs to.",
		Required:    true,
		Validators: []validator.String{
			tfutil.NonEmptyString(),
		},
	}
	attrs["site"] = schema.StringAttribute{
		Description: "Optional site/region filter (e.g. `zrh`, `ord`, `iad`) to restrict the lookup.",
		Optional:    true,
		Validators: []validator.String{
			tfutil.NonEmptyString(),
		},
	}
	attrs["usage"] = schema.SingleNestedAttribute{
		Description: "Computed disk-page usage of the completed snapshot, or null if not reported.",
		Computed:    true,
		Attributes: map[string]schema.Attribute{
			"snapshot_blob_id": schema.StringAttribute{
				Description: "Identifier of the snapshot metadata blob, or null if empty.",
				Computed:    true,
			},
			"page_count": schema.Int64Attribute{
				Description: "Distinct page blobs retained by the snapshot.",
				Computed:    true,
			},
			"page_bytes": schema.Int64Attribute{
				Description: "Sum of retained page blob lengths in bytes.",
				Computed:    true,
			},
			"allocated_block_count": schema.Int64Attribute{
				Description: "Logical blocks mapped to pages (excluding holes and base image blocks).",
				Computed:    true,
			},
			"block_size_bytes": schema.Int64Attribute{
				Description: "Block size in bytes.",
				Computed:    true,
			},
			"allocated_bytes": schema.Int64Attribute{
				Description: "Effective allocated disk bytes (`allocated_block_count * block_size_bytes`).",
				Computed:    true,
			},
		},
	}

	resp.Schema = schema.Schema{
		Description: "Reads details and computed disk-page usage of a specific completed Namespace persistent volume snapshot.",
		Attributes:  attrs,
	}
}

func (d *persistentVolumeSnapshotDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	cli, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected *client.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}
	d.client = NewDomainClient(cli)
}

func (d *persistentVolumeSnapshotDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config PersistentVolumeSnapshotDataSourceModel
	diags := req.Config.Get(ctx, &config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	var unknownAttributes []string
	if config.ID.IsUnknown() {
		unknownAttributes = append(unknownAttributes, "id")
	}
	if config.Tag.IsUnknown() {
		unknownAttributes = append(unknownAttributes, "tag")
	}
	if config.Site.IsUnknown() {
		unknownAttributes = append(unknownAttributes, "site")
	}
	if tfutil.DeferDataSourceReadIfUnknown(req, resp, unknownAttributes...) {
		return
	}

	if d.client == nil {
		resp.Diagnostics.AddError("Unconfigured Client", "The provider client was not configured before reading the data source.")
		return
	}

	id := config.ID.ValueString()
	tag := config.Tag.ValueString()
	site := config.Site.ValueString()

	if id == "" {
		resp.Diagnostics.AddError("Missing Required Attribute", "Snapshot `id` must not be empty for namespace_persistent_volume_snapshot.")
		return
	}
	if tag == "" {
		resp.Diagnostics.AddError("Missing Required Attribute", "Volume `tag` must not be empty for namespace_persistent_volume_snapshot.")
		return
	}

	rpcResp, err := d.client.DescribePersistentVolumeSnapshot(ctx, &computev1beta.DescribePersistentVolumeSnapshotRequest{
		Id:   id,
		Tag:  tag,
		Site: site,
	})
	if err != nil {
		if client.IsNotFound(err) {
			st, _ := status.FromError(err)
			tfutil.AddErrorf(
				&resp.Diagnostics,
				"Persistent Volume Snapshot Not Found",
				"No persistent volume snapshot found matching id=%q tag=%q: %s", id, tag, st.Message(),
			)
			return
		}
		if client.IsFailedPrecondition(err) {
			st, _ := status.FromError(err)
			tfutil.AddErrorf(
				&resp.Diagnostics,
				"Persistent Volume Snapshot Not Completed",
				"Persistent volume snapshot id=%q tag=%q has not completed yet: %s", id, tag, st.Message(),
			)
			return
		}
		client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_persistent_volume_snapshot")
		return
	}

	snap := rpcResp.GetSnapshot()
	if snap == nil {
		tfutil.AddErrorf(
			&resp.Diagnostics,
			"Persistent Volume Snapshot Not Found",
			"No persistent volume snapshot returned matching id=%q tag=%q", id, tag,
		)
		return
	}

	mapped, mapErr := mapPersistentVolumeSnapshotItem(snap)
	if mapErr != nil {
		tfutil.AddErrorf(&resp.Diagnostics, "Snapshot Size Overflow", "%s", mapErr.Error())
		return
	}

	snapID := mapped.ID.ValueString()
	if snapID == "" {
		snapID = id
	}

	var usageModel *PersistentVolumeSnapshotUsageModel
	if u := rpcResp.GetUsage(); u != nil {
		blobID := types.StringNull()
		if u.GetSnapshotBlobId() != "" {
			blobID = types.StringValue(u.GetSnapshotBlobId())
		}
		usageModel = &PersistentVolumeSnapshotUsageModel{
			SnapshotBlobID:      blobID,
			PageCount:           types.Int64Value(u.GetPageCount()),
			PageBytes:           types.Int64Value(u.GetPageBytes()),
			AllocatedBlockCount: types.Int64Value(u.GetAllocatedBlockCount()),
			BlockSizeBytes:      types.Int64Value(u.GetBlockSizeBytes()),
			AllocatedBytes:      types.Int64Value(u.GetAllocatedBytes()),
		}
	}

	state := PersistentVolumeSnapshotDataSourceModel{
		ID:                 types.StringValue(snapID),
		Tag:                config.Tag,
		Site:               config.Site,
		CreatedAt:          mapped.CreatedAt,
		UsedBytes:          mapped.UsedBytes,
		SnapshotFrom:       mapped.SnapshotFrom,
		CompletedSnapshot:  mapped.CompletedSnapshot,
		NetNewUsedBytes:    mapped.NetNewUsedBytes,
		AttachedInstanceID: mapped.AttachedInstanceID,
		ReleasedAt:         mapped.ReleasedAt,
		ReleasedReason:     mapped.ReleasedReason,
		AbandonedAt:        mapped.AbandonedAt,
		MetadataVersion:    mapped.MetadataVersion,
		Usage:              usageModel,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
