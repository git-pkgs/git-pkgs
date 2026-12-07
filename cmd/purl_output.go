package cmd

import (
	"fmt"

	"github.com/git-pkgs/purl"
	"github.com/spf13/cobra"
)

func addPURLFormatFlag(cmd *cobra.Command) {
	cmd.Flags().String("purl", "full", "Package URL format: full, minimal")
}

func useMinimalPURLs(cmd *cobra.Command) (bool, error) {
	format, _ := cmd.Flags().GetString("purl")
	switch format {
	case "full":
		return false, nil
	case "minimal":
		return true, nil
	default:
		return false, fmt.Errorf("unsupported --purl format %q, expected full or minimal", format)
	}
}

func minimalPURL(value string) string {
	parsed, err := purl.Parse(value)
	if err != nil {
		return value
	}
	parsed.Version = ""
	parsed.Qualifiers = nil
	parsed.Subpath = ""
	return parsed.String()
}
