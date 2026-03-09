package main

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// --- Test helpers to build synthetic corrupted data ---

func makeUTF16LE(s string) []byte {
	runes := []rune(s)
	buf := make([]byte, len(runes)*2)
	for i, r := range runes {
		binary.LittleEndian.PutUint16(buf[i*2:], uint16(r))
	}
	return buf
}

func makeUTF16LEBOM(s string) []byte {
	bom := []byte{0xFF, 0xFE}
	return append(bom, makeUTF16LE(s)...)
}

func makeUTF16BE(s string) []byte {
	runes := []rune(s)
	buf := make([]byte, len(runes)*2)
	for i, r := range runes {
		binary.BigEndian.PutUint16(buf[i*2:], uint16(r))
	}
	return buf
}

func makeUTF16BEBOM(s string) []byte {
	bom := []byte{0xFE, 0xFF}
	return append(bom, makeUTF16BE(s)...)
}

func makeNullLaced(s string) []byte {
	buf := make([]byte, len(s)*2)
	for i, b := range []byte(s) {
		buf[i*2] = b
		buf[i*2+1] = 0x00
	}
	return buf
}

func makeUTF8BOM(s string) []byte {
	bom := []byte{0xEF, 0xBB, 0xBF}
	return append(bom, []byte(s)...)
}

func makeUnpairedSurrogate() []byte {
	// High surrogate 0xD800 without a following low surrogate, then 'A', 'B'
	buf := make([]byte, 6)
	binary.LittleEndian.PutUint16(buf[0:], 0xD800) // unpaired high surrogate
	binary.LittleEndian.PutUint16(buf[2:], 0x0041)  // 'A'
	binary.LittleEndian.PutUint16(buf[4:], 0x0042)  // 'B'
	return buf
}

func TestDetectEncoding(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		expected Encoding
	}{
		{
			name:     "empty file",
			data:     []byte{},
			expected: EncodingUTF8,
		},
		{
			name:     "plain UTF-8",
			data:     []byte("Hello, world!"),
			expected: EncodingUTF8,
		},
		{
			name:     "UTF-8 with BOM",
			data:     makeUTF8BOM("Hello"),
			expected: EncodingUTF8BOM,
		},
		{
			name:     "UTF-16 LE with BOM",
			data:     makeUTF16LEBOM("Hello, world!"),
			expected: EncodingUTF16LEBOM,
		},
		{
			name:     "UTF-16 BE with BOM",
			data:     makeUTF16BEBOM("Hello, world!"),
			expected: EncodingUTF16BEBOM,
		},
		{
			name:     "null-laced ASCII",
			data:     makeNullLaced("Hello, this is a test of null-laced text that should be detected correctly."),
			expected: EncodingNullLaced,
		},
		{
			name:     "UTF-16 LE without BOM",
			data:     makeUTF16LE("This is a longer text to ensure detection works with enough data for analysis."),
			expected: EncodingNullLaced, // ASCII-only UTF-16 LE looks like null-laced
		},
		{
			name:     "UTF-16 BE without BOM",
			data:     makeUTF16BE("This is a longer text to ensure detection works with enough data for analysis."),
			expected: EncodingUTF16BE,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			det := detectEncoding(tt.data)
			if det.Encoding != tt.expected {
				t.Errorf("detectEncoding() = %q, want %q", det.Encoding, tt.expected)
			}
		})
	}
}

func TestConvertToUTF8(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		encoding Encoding
		expected string
	}{
		{
			name:     "UTF-8 passthrough",
			data:     []byte("Hello"),
			encoding: EncodingUTF8,
			expected: "Hello",
		},
		{
			name:     "strip UTF-8 BOM",
			data:     makeUTF8BOM("Hello"),
			encoding: EncodingUTF8BOM,
			expected: "Hello",
		},
		{
			name:     "UTF-16 LE with BOM",
			data:     makeUTF16LEBOM("Hello"),
			encoding: EncodingUTF16LEBOM,
			expected: "Hello",
		},
		{
			name:     "UTF-16 BE with BOM",
			data:     makeUTF16BEBOM("Hello"),
			encoding: EncodingUTF16BEBOM,
			expected: "Hello",
		},
		{
			name:     "UTF-16 LE without BOM",
			data:     makeUTF16LE("Hello"),
			encoding: EncodingUTF16LE,
			expected: "Hello",
		},
		{
			name:     "UTF-16 BE without BOM",
			data:     makeUTF16BE("Hello"),
			encoding: EncodingUTF16BE,
			expected: "Hello",
		},
		{
			name:     "null-laced",
			data:     makeNullLaced("Hello"),
			encoding: EncodingNullLaced,
			expected: "Hello",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			det := Detection{Encoding: tt.encoding, Issues: []Issue{}}
			result, _ := convertToUTF8(tt.data, det)
			if string(result) != tt.expected {
				t.Errorf("convertToUTF8() = %q, want %q", string(result), tt.expected)
			}
		})
	}
}

func TestFixFile(t *testing.T) {
	tests := []struct {
		name           string
		content        []byte
		expectedOutput string
		expectedStatus string
		expectedEnc    Encoding
	}{
		{
			name:           "fix null-laced file",
			content:        makeNullLaced("Hello, world!"),
			expectedOutput: "Hello, world!",
			expectedStatus: "converted",
			expectedEnc:    EncodingNullLaced,
		},
		{
			name:           "fix UTF-16 LE BOM file",
			content:        makeUTF16LEBOM("Test content"),
			expectedOutput: "Test content",
			expectedStatus: "converted",
			expectedEnc:    EncodingUTF16LEBOM,
		},
		{
			name:           "fix UTF-16 BE BOM file",
			content:        makeUTF16BEBOM("Test content"),
			expectedOutput: "Test content",
			expectedStatus: "converted",
			expectedEnc:    EncodingUTF16BEBOM,
		},
		{
			name:           "fix UTF-8 BOM file",
			content:        makeUTF8BOM("Clean text"),
			expectedOutput: "Clean text",
			expectedStatus: "converted",
			expectedEnc:    EncodingUTF8BOM,
		},
		{
			name:           "already UTF-8",
			content:        []byte("Already clean"),
			expectedOutput: "Already clean",
			expectedStatus: "already_utf8",
			expectedEnc:    EncodingUTF8,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "testfile.txt")

			if err := os.WriteFile(path, tt.content, 0644); err != nil {
				t.Fatalf("failed to write test file: %v", err)
			}

			result, _, err := fixFile(path, false, true)
			if err != nil {
				t.Fatalf("fixFile() error: %v", err)
			}

			if result.Status != tt.expectedStatus {
				t.Errorf("status = %q, want %q", result.Status, tt.expectedStatus)
			}

			if result.Detected != tt.expectedEnc {
				t.Errorf("detected = %q, want %q", result.Detected, tt.expectedEnc)
			}

			output, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("failed to read output file: %v", err)
			}

			if string(output) != tt.expectedOutput {
				t.Errorf("file content = %q, want %q", string(output), tt.expectedOutput)
			}

			// Check backup was created (except for already_utf8)
			if tt.expectedStatus == "converted" {
				backupPath := path + ".bak"
				bakData, err := os.ReadFile(backupPath)
				if err != nil {
					t.Fatalf("backup file not created: %v", err)
				}
				if len(bakData) != len(tt.content) {
					t.Errorf("backup size = %d, want %d", len(bakData), len(tt.content))
				}
			}
		})
	}
}

func TestSurrogateHandling(t *testing.T) {
	data := makeUnpairedSurrogate()
	det := Detection{Encoding: EncodingUTF16LE, Issues: []Issue{}}
	result, issues := convertToUTF8(data, det)

	// Should report unpaired surrogate issue
	foundIssue := false
	for _, issue := range issues {
		if issue == IssueUnpairedSurrogate {
			foundIssue = true
			break
		}
	}
	if !foundIssue {
		t.Error("expected IssueUnpairedSurrogate in issues")
	}

	// Result should contain U+FFFD (replacement character) for the unpaired surrogate
	runes := []rune(string(result))
	if len(runes) == 0 {
		t.Fatal("expected non-empty runes")
	}
	if runes[0] != '\uFFFD' {
		t.Errorf("expected U+FFFD at start, got %U", runes[0])
	}
	if len(runes) < 3 {
		t.Fatalf("expected at least 3 runes, got %d", len(runes))
	}
	if runes[1] != 'A' || runes[2] != 'B' {
		t.Errorf("expected 'AB' after replacement, got %q", string(runes[1:]))
	}
}

func TestNullLacing(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "simple ASCII",
			input:    "Hello",
			expected: "Hello",
		},
		{
			name:     "with newlines",
			input:    "line1\nline2\n",
			expected: "line1\nline2\n",
		},
		{
			name:     "single char",
			input:    "A",
			expected: "A",
		},
		{
			name:     "empty",
			input:    "",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nullLaced := makeNullLaced(tt.input)
			result := stripNullLacing(nullLaced)
			if string(result) != tt.expected {
				t.Errorf("stripNullLacing() = %q, want %q", string(result), tt.expected)
			}
		})
	}
}

func TestAlreadyUTF8(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clean.txt")

	content := []byte("This is already valid UTF-8 text.\nWith multiple lines.\n")
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, _, err := fixFile(path, false, true)
	if err != nil {
		t.Fatalf("fixFile() error: %v", err)
	}

	if result.Status != "already_utf8" {
		t.Errorf("status = %q, want %q", result.Status, "already_utf8")
	}

	if result.Detected != EncodingUTF8 {
		t.Errorf("detected = %q, want %q", result.Detected, EncodingUTF8)
	}

	if result.BytesIn != result.BytesOut {
		t.Errorf("bytes_in (%d) != bytes_out (%d)", result.BytesIn, result.BytesOut)
	}

	// No backup should exist
	backupPath := path + ".bak"
	if _, err := os.Stat(backupPath); err == nil {
		t.Error("backup file should not exist for already_utf8")
	}
}

func TestResultJSON(t *testing.T) {
	result := Result{
		File:     "/tmp/test.txt",
		Detected: EncodingUTF16LE,
		Issues:   []Issue{IssueNullLacing, IssueBOM},
		BytesIn:  1024,
		BytesOut: 512,
		Backup:   "/tmp/test.txt.bak",
		Status:   "converted",
	}

	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}

	var decoded Result
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}

	if decoded.File != result.File {
		t.Errorf("file = %q, want %q", decoded.File, result.File)
	}
	if decoded.Detected != result.Detected {
		t.Errorf("detected = %q, want %q", decoded.Detected, result.Detected)
	}
	if decoded.Status != result.Status {
		t.Errorf("status = %q, want %q", decoded.Status, result.Status)
	}
	if len(decoded.Issues) != 2 {
		t.Errorf("issues count = %d, want 2", len(decoded.Issues))
	}
}

func TestFixFileStdoutMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")

	content := makeNullLaced("stdout test")
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, converted, err := fixFile(path, true, false)
	if err != nil {
		t.Fatalf("fixFile() error: %v", err)
	}

	if result.Status != "converted" {
		t.Errorf("status = %q, want %q", result.Status, "converted")
	}

	if string(converted) != "stdout test" {
		t.Errorf("converted = %q, want %q", string(converted), "stdout test")
	}

	// Original file should be unchanged in stdout mode
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read file: %v", err)
	}
	if len(original) != len(content) {
		t.Error("original file should not be modified in stdout mode")
	}
}

func TestFixFileNoBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")

	content := makeUTF8BOM("no backup test")
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	result, _, err := fixFile(path, false, false)
	if err != nil {
		t.Fatalf("fixFile() error: %v", err)
	}

	if result.Status != "converted" {
		t.Errorf("status = %q, want %q", result.Status, "converted")
	}

	if result.Backup != "" {
		t.Errorf("backup = %q, want empty", result.Backup)
	}

	backupPath := path + ".bak"
	if _, err := os.Stat(backupPath); err == nil {
		t.Error("backup file should not exist when backup=false")
	}
}

func TestAnalyzeNullPattern(t *testing.T) {
	tests := []struct {
		name        string
		data        []byte
		isNullLaced bool
		isUTF16LE   bool
		isUTF16BE   bool
	}{
		{
			name:        "null-laced ASCII",
			data:        makeNullLaced("Hello, this is enough text for proper ratio analysis to work correctly."),
			isNullLaced: true,
		},
		{
			name:        "UTF-16 BE text",
			data:        makeUTF16BE("Hello, this is enough text for proper ratio analysis to work correctly."),
			isUTF16BE:   true,
		},
		{
			name:        "plain ASCII",
			data:        []byte("Hello, world!"),
			isNullLaced: false,
			isUTF16LE:   false,
			isUTF16BE:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			analysis := analyzeNullPattern(tt.data)
			if analysis.IsNullLaced != tt.isNullLaced {
				t.Errorf("IsNullLaced = %v, want %v (oddRatio=%.2f, evenRatio=%.2f)",
					analysis.IsNullLaced, tt.isNullLaced, analysis.OddRatio, analysis.EvenRatio)
			}
			if analysis.IsUTF16LE != tt.isUTF16LE {
				t.Errorf("IsUTF16LE = %v, want %v", analysis.IsUTF16LE, tt.isUTF16LE)
			}
			if analysis.IsUTF16BE != tt.isUTF16BE {
				t.Errorf("IsUTF16BE = %v, want %v", analysis.IsUTF16BE, tt.isUTF16BE)
			}
		})
	}
}
