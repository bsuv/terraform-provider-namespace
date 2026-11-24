package compute

import (
	"context"
	"fmt"
	"math"
	"sort"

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
	_ datasource.DataSource              = &persistentVolumeSnapshotsDataSource{}
	_ datasource.DataSourceWithConfigure = &persistentVolumeSnapshotsDataSource{}
)

// NewPersistentVolumeSnapshotsDataSource creates a new persistent volume snapshots list data source.
func NewPersistentVolumeSnapshotsDataSource() datasource.DataSource {
	return &persistentVolumeSnapshotsDataSource{}
}

type persistentVolumeSnapshotsDataSource struct {
	client ServiceClient
}

// PersistentVolumeSnapshotsDataSourceModel defines the data source state model.
type PersistentVolumeSnapshotsDataSourceModel struct {
	ID        types.String                        `tfsdk:"id"`
	Tag       types.String                        `tfsdk:"tag"`
	Site      types.String                        `tfsdk:"site"`
	Snapshots []PersistentVolumeSnapshotItemModel `tfsdk:"snapshots"`
}

// PersistentVolumeSnapshotItemModel defines an individual persistent volume snapshot entry.
type PersistentVolumeSnapshotItemModel struct {
	ID                 types.String `tfsdk:"id"`
	CreatedAt          types.String `tfsdk:"created_at"`
	UsedBytes          types.Int64  `tfsdk:"used_bytes"`
	SnapshotFrom       types.String `tfsdk:"snapshot_from"`
	CompletedSnapshot  types.String `tfsdk:"completed_snapshot"`
	NetNewUsedBytes    types.Int64  `tfsdk:"net_new_used_bytes"`
	AttachedInstanceID types.String `tfsdk:"attached_instance_id"`
	ReleasedAt         types.String `tfsdk:"released_at"`
	ReleasedReason     types.String `tfsdk:"released_reason"`
	AbandonedAt        types.String `tfsdk:"abandoned_at"`
	MetadataVersion    types.String `tfsdk:"metadata_version"`
}

func persistentVolumeSnapshotCommonAttributes() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"created_at": schema.StringAttribute{
			Description: "RFC3339 creation timestamp of the snapshot.",
			Computed:    true,
		},
		"used_bytes": schema.Int64Attribute{
			Description: "Total size of the snapshot in bytes (sum of all pages).",
			Computed:    true,
		},
		"snapshot_from": schema.StringAttribute{
			Description: "ID of the parent snapshot this snapshot was created from, or null if this is the first snapshot.",
			Computed:    true,
		},
		"completed_snapshot": schema.StringAttribute{
			Description: "Completed snapshot ID, or null if the snapshot is still in progress.",
			Computed:    true,
		},
		"net_new_used_bytes": schema.Int64Attribute{
			Description: "Net new bytes added by this snapshot compared to its parent.",
			Computed:    true,
		},
		"attached_instance_id": schema.StringAttribute{
			Description: "Compute instance ID this snapshot is attached to, or null if not attached.",
			Computed:    true,
		},
		"released_at": schema.StringAttribute{
			Description: "RFC3339 timestamp when the snapshot was released from the instance.",
			Computed:    true,
		},
		"released_reason": schema.StringAttribute{
			Description: "Reason why the snapshot was released, or null if not reported.",
			Computed:    true,
		},
		"abandoned_at": schema.StringAttribute{
			Description: "RFC3339 timestamp when the snapshot was abandoned.",
			Computed:    true,
		},
		"metadata_version": schema.StringAttribute{
			Description: "Metadata version of the snapshot (e.g. `v1`, `v2`), or null if unset.",
			Computed:    true,
		},
	}
}

func persistentVolumeSnapshotNestedAttributes() map[string]schema.Attribute {
	attrs := persistentVolumeSnapshotCommonAttributes()
	attrs["id"] = schema.StringAttribute{
		Description: "Unique identifier of the persistent volume snapshot.",
		Computed:    true,
	}
	return attrs
}

func mapPersistentVolumeSnapshotItem(s *computev1beta.PersistentVolumeSnapshot) (PersistentVolumeSnapshotItemModel, error) {
	if s.GetUsedBytes() > math.MaxInt64 {
		return PersistentVolumeSnapshotItemModel{}, fmt.Errorf(
			"persistent volume snapshot %q has used_bytes=%d, which exceeds maximum signed int64 (%d)",
			s.GetId(), s.GetUsedBytes(), int64(math.MaxInt64),
		)
	}

	snapshotFrom := types.StringNull()
	if s.GetSnapshotFrom() != "" {
		snapshotFrom = types.StringValue(s.GetSnapshotFrom())
	}

	completedSnapshot := types.StringNull()
	if s.GetCompletedSnapshot() != "" {
		completedSnapshot = types.StringValue(s.GetCompletedSnapshot())
	}

	attachedInstanceID := types.StringNull()
	if s.GetAttachedInstanceId() != "" {
		attachedInstanceID = types.StringValue(s.GetAttachedInstanceId())
	}

	releasedReason := types.StringNull()
	if s.GetReleasedReason() != "" {
		releasedReason = types.StringValue(s.GetReleasedReason())
	}

	metadataVersion := types.StringNull()
	if s.GetMetadataVersion() != "" {
		metadataVersion = types.StringValue(s.GetMetadataVersion())
	}

	return PersistentVolumeSnapshotItemModel{
		ID:                 types.StringValue(s.GetId()),
		CreatedAt:          tfutil.TimestampToTFString(s.GetCreatedAt()),
		UsedBytes:          types.Int64Value(int64(s.GetUsedBytes())),
		SnapshotFrom:       snapshotFrom,
		CompletedSnapshot:  completedSnapshot,
		NetNewUsedBytes:    types.Int64Value(s.GetNetNewUsedBytes()),
		AttachedInstanceID: attachedInstanceID,
		ReleasedAt:         tfutil.TimestampToTFString(s.GetReleasedAt()),
		ReleasedReason:     releasedReason,
		AbandonedAt:        tfutil.TimestampToTFString(s.GetAbandonedAt()),
		MetadataVersion:    metadataVersion,
	}, nil
}

func (d *persistentVolumeSnapshotsDataSource) Metadata(ctx context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = "namespace_persistent_volume_snapshots"
}

func (d *persistentVolumeSnapshotsDataSource) Schema(ctx context.Context, req datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Lists snapshots of Namespace persistent volumes, optionally filtered by persistent volume ID, tag, and/or site.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "Optional persistent volume ID filter. When omitted, a deterministic query key is assigned in Terraform state.",
				Optional:    true,
				Computed:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"tag": schema.StringAttribute{
				Description: "Optional persistent volume tag filter.",
				Optional:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"site": schema.StringAttribute{
				Description: "Optional site/region filter (e.g. `zrh`, `ord`, `iad`).",
				Optional:    true,
				Validators: []validator.String{
					tfutil.NonEmptyString(),
				},
			},
			"snapshots": schema.ListNestedAttribute{
				Description: "List of persistent volume snapshots matching the filters, sorted deterministically by creation timestamp and ID.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: persistentVolumeSnapshotNestedAttributes(),
				},
			},
		},
	}
}

func (d *persistentVolumeSnapshotsDataSource) Configure(ctx context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *persistentVolumeSnapshotsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config PersistentVolumeSnapshotsDataSourceModel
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

	rpcResp, err := d.client.ListPersistentVolumeSnapshots(ctx, &computev1beta.ListPersistentVolumeSnapshotsRequest{
		Id:   id,
		Tag:  tag,
		Site: site,
	})
	if err != nil {
		if client.IsNotFound(err) {
			st, _ := status.FromError(err)
			tfutil.AddErrorf(
				&resp.Diagnostics,
				"Persistent Volume Snapshots Not Found",
				"No persistent volume snapshots found matching id=%q tag=%q site=%q: %s",
				id, tag, site, st.Message(),
			)
			return
		}
		if client.HandleGRPCError(ctx, err, &resp.Diagnostics, "read", "namespace_persistent_volume_snapshots") {
			tfutil.AddErrorf(
				&resp.Diagnostics,
				"Persistent Volume Snapshots Not Found",
				"No persistent volume snapshots found matching id=%q tag=%q site=%q: %s",
				id, tag, site, err.Error(),
			)
		}
		return
	}

	rawSnapshots := rpcResp.GetSnapshots()
	nonNilSnapshots := make([]*computev1beta.PersistentVolumeSnapshot, 0, len(rawSnapshots))
	for _, s := range rawSnapshots {
		if s != nil {
			nonNilSnapshots = append(nonNilSnapshots, s)
		}
	}

	sort.Slice(nonNilSnapshots, func(i, j int) bool {
		ci := nonNilSnapshots[i].GetCreatedAt()
		cj := nonNilSnapshots[j].GetCreatedAt()
		if ci.GetSeconds() != cj.GetSeconds() {
			return ci.GetSeconds() < cj.GetSeconds()
		}
		if ci.GetNanos() != cj.GetNanos() {
			return ci.GetNanos() < cj.GetNanos()
		}
		return nonNilSnapshots[i].GetId() < nonNilSnapshots[j].GetId()
	})

	snapshots := make([]PersistentVolumeSnapshotItemModel, 0, len(nonNilSnapshots))
	for _, s := range nonNilSnapshots {
		item, mapErr := mapPersistentVolumeSnapshotItem(s)
		if mapErr != nil {
			tfutil.AddErrorf(&resp.Diagnostics, "Snapshot Size Overflow", "%s", mapErr.Error())
			return
		}
		snapshots = append(snapshots, item)
	}

	stateID := config.ID
	if config.ID.IsNull() || config.ID.IsUnknown() || id == "" {
		queryKey := "persistent_volume_snapshots"
		if tag != "" || site != "" {
			queryKey = fmt.Sprintf("persistent_volume_snapshots:tag=%s:site=%s", tag, site)
		}
		stateID = types.StringValue(queryKey)
	}

	state := PersistentVolumeSnapshotsDataSourceModel{
		ID:        stateID,
		Tag:       config.Tag,
		Site:      config.Site,
		Snapshots: snapshots,
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
