package main

import "testing"

func TestValidateRawDiskAllowlist(t *testing.T) {
	valid := []string{
		"/dev/sda",
		"/dev/sda1",
		"/dev/sdz99",
		"/dev/nvme0n1",
		"/dev/nvme12n34",
		"/dev/loop0",
		`\\.\PhysicalDrive0`,
		`\\.\physicaldrive12`,
	}
	for _, path := range valid {
		if err := ValidateRawDiskAllowlist(path); err != nil {
			t.Errorf("ValidateRawDiskAllowlist(%q) error = %v", path, err)
		}
	}

	invalid := []string{
		"",
		"./fixtures/evidence.dd",
		"/dev/nvme0n1p2",
		"/dev/loop",
		"/dev/mapper/data",
		`\\.\PhysicalDrive`,
		`C:\PhysicalDrive0`,
	}
	for _, path := range invalid {
		if err := ValidateRawDiskAllowlist(path); err == nil {
			t.Errorf("ValidateRawDiskAllowlist(%q) returned nil", path)
		}
	}
}
