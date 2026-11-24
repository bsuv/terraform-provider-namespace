package registry

import (
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// NewRegistryImagesDataSourceWithClient creates a registry images data source with a test ServiceClient.
func NewRegistryImagesDataSourceWithClient(cli ServiceClient) datasource.DataSource {
	return &registryImagesDataSource{client: cli}
}

// NewDefaultPolicyResourceWithClient creates a default policy resource with a test ServiceClient.
func NewDefaultPolicyResourceWithClient(cli ServiceClient) resource.Resource {
	return &defaultPolicyResource{client: cli}
}

// NewRepositoryPolicyResourceWithClient creates a repository policy resource with a test ServiceClient.
func NewRepositoryPolicyResourceWithClient(cli ServiceClient) resource.Resource {
	return &repositoryPolicyResource{client: cli}
}
