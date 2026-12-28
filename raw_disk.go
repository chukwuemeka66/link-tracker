package main

import (
	"fmt"
	"regexp"
)

var rawDiskAllowlistPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^/dev/sd[a-z][0-9]*$`),
	regexp.MustCompile(`^/dev/nvme[0-9]+n[0-9]+$`),
	regexp.MustCompile(`^/dev/loop[0-9]+$`),
	regexp.MustCompile(`(?i)^\\\\\.\\PhysicalDrive[0-9]+$`),
}

// ValidateRawDiskAllowlist rejects paths that are not explicit raw-device
// names accepted by the recovery and partition modules.
func ValidateRawDiskAllowlist(path string) error {
	if path == "" {
		return fmt.Errorf("raw disk path is required")
	}
	for _, pattern := range rawDiskAllowlistPatterns {
		if pattern.MatchString(path) {
			return nil
		}
	}
	return fmt.Errorf("raw disk path %q is not allowlisted", path)
}
