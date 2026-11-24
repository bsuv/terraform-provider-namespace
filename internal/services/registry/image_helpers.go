package registry

import (
	"context"
	"sort"

	registryv1beta "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/cloud/registry/v1beta"
	stdlib "buf.build/gen/go/namespace/cloud/protocolbuffers/go/proto/namespace/stdlib"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/bsuv/terraform-provider-namespace/internal/tfutil"
)

func flattenImageLabels(ctx context.Context, labels []*stdlib.Label) (types.Map, diag.Diagnostics) {
	labelsMap := make(map[string]string, len(labels))
	for _, lbl := range labels {
		if lbl == nil || lbl.GetName() == "" {
			continue
		}
		labelsMap[lbl.GetName()] = lbl.GetValue()
	}
	return types.MapValueFrom(ctx, types.StringType, labelsMap)
}

func imageEntrySchemaAttributes() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"repository": schema.StringAttribute{
			Description: "Repository name.",
			Computed:    true,
		},
		"digest": schema.StringAttribute{
			Description: "Image sha256 digest.",
			Computed:    true,
		},
		"created_at": schema.StringAttribute{
			Description: "RFC3339 creation timestamp.",
			Computed:    true,
		},
		"expires_at": schema.StringAttribute{
			Description: "RFC3339 expiration timestamp, if set.",
			Computed:    true,
		},
		"deleted_at": schema.StringAttribute{
			Description: "RFC3339 deletion timestamp, if the image has been soft-deleted.",
			Computed:    true,
		},
		"size_bytes": schema.Int64Attribute{
			Description: "Total image size in bytes.",
			Computed:    true,
		},
		"labels": schema.MapAttribute{
			Description: "Key-value labels attached to the image.",
			ElementType: types.StringType,
			Computed:    true,
		},
		"tags": schema.ListAttribute{
			Description: "Tags associated with this image digest, sorted alphabetically.",
			ElementType: types.StringType,
			Computed:    true,
		},
	}
}

func flattenImageEntry(ctx context.Context, img *registryv1beta.Image) (RegistryImageEntryModel, diag.Diagnostics) {
	rawTags := make([]string, len(img.GetTags()))
	copy(rawTags, img.GetTags())
	sort.Strings(rawTags)

	tagsList := make([]types.String, 0, len(rawTags))
	for _, t := range rawTags {
		tagsList = append(tagsList, types.StringValue(t))
	}

	sizeBytes := int64(0)
	if sizes := img.GetSizes(); sizes != nil {
		sizeBytes = sizes.GetTotal()
	}

	labelsVal, labelDiags := flattenImageLabels(ctx, img.GetLabels())
	if labelDiags.HasError() {
		return RegistryImageEntryModel{}, labelDiags
	}

	return RegistryImageEntryModel{
		Repository: types.StringValue(img.GetRepository()),
		Digest:     types.StringValue(img.GetDigest()),
		CreatedAt:  tfutil.TimestampToTFString(img.GetCreatedAt()),
		ExpiresAt:  tfutil.TimestampToTFString(img.GetExpiresAt()),
		DeletedAt:  tfutil.TimestampToTFString(img.GetDeletedAt()),
		SizeBytes:  types.Int64Value(sizeBytes),
		Labels:     labelsVal,
		Tags:       tagsList,
	}, labelDiags
}
