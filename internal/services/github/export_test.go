package github

import "github.com/hashicorp/terraform-plugin-framework/datasource"

// NewRunnerProfilesDataSourceWithClient creates a runner profiles data source with a test ServiceClient.
func NewRunnerProfilesDataSourceWithClient(cli ServiceClient) datasource.DataSource {
	return &runnerProfilesDataSource{client: cli}
}

// NewBaseImagesDataSourceWithClient creates a base images data source with a test ServiceClient.
func NewBaseImagesDataSourceWithClient(cli ServiceClient) datasource.DataSource {
	return &baseImagesDataSource{client: cli}
}
