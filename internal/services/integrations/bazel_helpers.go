package integrations

import (
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var dnsSubdomainSegmentRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func stringOrNull(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

func bazelKeyValidators() []validator.String {
	return []validator.String{
		stringvalidator.RegexMatches(
			dnsSubdomainSegmentRegex,
			"must be a valid RFC 1123 DNS subdomain segment (1-63 lowercase alphanumeric characters or '-', starting and ending with an alphanumeric character)",
		),
	}
}

func bazelExecutionAuthModeValidator() validator.String {
	return stringvalidator.OneOf(
		"BAZEL_EXECUTION_AUTH_MODE_UNSPECIFIED",
		"BAZEL_EXECUTION_AUTH_MODE_MTLS",
		"BAZEL_EXECUTION_AUTH_MODE_STATIC",
	)
}
