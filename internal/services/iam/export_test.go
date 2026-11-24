package iam

import "github.com/hashicorp/terraform-plugin-framework/datasource"

// NewTenantMembersDataSourceWithClient creates a tenant members data source with a test ServiceClient.
func NewTenantMembersDataSourceWithClient(cli ServiceClient) datasource.DataSource {
	return &tenantMembersDataSource{client: cli}
}
