package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestQuarantineAndMitigate(t *testing.T) {
	tempDir := t.TempDir()
	quarantineDir := filepath.Join(tempDir, "quarantine")
	sourcePath := filepath.Join(tempDir, "malware.exe")

	payload := "DUMMY_VIRUS_PAYLOAD_1234567890"
	err := os.WriteFile(sourcePath, []byte(payload), 0644)
	if err != nil {
		t.Fatalf("failed to create source file: %v", err)
	}

	f, err := os.OpenFile(sourcePath, os.O_RDWR, 0644)
	if err != nil {
		t.Fatalf("failed to open source file: %v", err)
	}
	defer f.Close()

	// Run mitigation
	err = QuarantineAndMitigate(int(f.Fd()), sourcePath, "EICAR-Test-Signature", quarantineDir)
	if err != nil {
		t.Fatalf("QuarantineAndMitigate failed: %v", err)
	}

	// 1. Verify original file is unlinked
	if _, err := os.Stat(sourcePath); !os.IsNotExist(err) {
		t.Fatalf("expected original file %s to be unlinked, but stat returned: %v", sourcePath, err)
	}

	// 2. Verify quarantine file exists
	expectedQuarantinePath := filepath.Join(quarantineDir, "malware.exe.quarantine")
	stat, err := os.Stat(expectedQuarantinePath)
	if err != nil {
		t.Fatalf("expected quarantine file at %s: %v", expectedQuarantinePath, err)
	}

	// 3. Verify stripped permissions (000)
	if stat.Mode().Perm() != 0000 {
		t.Fatalf("expected quarantine file permissions 0000, got: %o", stat.Mode().Perm())
	}

	// 4. Verify content by temporarily restoring read permissions
	_ = os.Chmod(expectedQuarantinePath, 0400)
	content, err := os.ReadFile(expectedQuarantinePath)
	if err != nil {
		t.Fatalf("failed to read quarantined file: %v", err)
	}

	if string(content) != payload {
		t.Fatalf("quarantined content mismatch: got %q, expected %q", string(content), payload)
	}
}

func TestQuarantineAndMitigateAlreadyUnlinked(t *testing.T) {
	tempDir := t.TempDir()
	quarantineDir := filepath.Join(tempDir, "quarantine")
	sourcePath := filepath.Join(tempDir, "ephemeral.tmp")

	payload := "DUMMY_VIRUS_PAYLOAD_ALREADY_UNLINKED"
	if err := os.WriteFile(sourcePath, []byte(payload), 0644); err != nil {
		t.Fatalf("failed to create source file: %v", err)
	}

	f, err := os.OpenFile(sourcePath, os.O_RDWR, 0644)
	if err != nil {
		t.Fatalf("failed to open source file: %v", err)
	}
	defer f.Close()

	// Simulate the creating process unlinking the temp file before mitigation runs
	if err := os.Remove(sourcePath); err != nil {
		t.Fatalf("failed to pre-remove source file: %v", err)
	}

	if err := QuarantineAndMitigate(int(f.Fd()), sourcePath, "EICAR-Test-Signature", quarantineDir); err != nil {
		t.Fatalf("QuarantineAndMitigate should succeed when original file is already unlinked: %v", err)
	}

	expectedQuarantinePath := filepath.Join(quarantineDir, "ephemeral.tmp.quarantine")
	_ = os.Chmod(expectedQuarantinePath, 0400)
	content, err := os.ReadFile(expectedQuarantinePath)
	if err != nil {
		t.Fatalf("failed to read quarantined file: %v", err)
	}
	if string(content) != payload {
		t.Fatalf("quarantined content mismatch: got %q, expected %q", string(content), payload)
	}
}

func TestQuarantineNotificationPersistence(t *testing.T) {
	if notificationExpireNever != 0 {
		t.Fatalf("expected notificationExpireNever == 0, got %d", notificationExpireNever)
	}

	hints := quarantineNotificationHints()

	urgency, ok := hints["urgency"]
	if !ok {
		t.Fatalf("expected 'urgency' hint to be set")
	}
	if urgency.Value() != byte(2) {
		t.Fatalf("expected critical urgency byte(2), got %T(%v)", urgency.Value(), urgency.Value())
	}

	resident, ok := hints["resident"]
	if !ok || resident.Value() != true {
		t.Fatalf("expected 'resident' hint to be true, got %v", resident)
	}

	transient, ok := hints["transient"]
	if !ok || transient.Value() != false {
		t.Fatalf("expected 'transient' hint to be false, got %v", transient)
	}
}
