package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
)

// Exit codes for CLI mode
const (
	ExitSuccess   = 0
	ExitError     = 1
	ExitNoChanges = 2
)

// Sample size for null byte analysis
const sampleSize = 4096

// Encoding represents the detected file encoding
type Encoding string

const (
	EncodingUTF8      Encoding = "utf8"
	EncodingUTF8BOM   Encoding = "utf8_bom"
	EncodingUTF16LE   Encoding = "utf16le"
	EncodingUTF16BE   Encoding = "utf16be"
	EncodingUTF16LEBOM Encoding = "utf16le_bom"
	EncodingUTF16BEBOM Encoding = "utf16be_bom"
	EncodingNullLaced Encoding = "null_laced"
	EncodingMixed     Encoding = "mixed"
)

// Issue represents a detected encoding problem
type Issue string

const (
	IssueBOM               Issue = "bom"
	IssueNullLacing        Issue = "null_lacing"
	IssueUnpairedSurrogate Issue = "unpaired_surrogate"
	IssueMixedEncoding     Issue = "mixed_encoding"
)

// Detection holds the result of encoding detection
type Detection struct {
	Encoding     Encoding
	Issues       []Issue
	ByteOrderMark bool
	NullLaced    bool
	Mixed        bool
}

// nullAnalysis holds null byte pattern statistics
type nullAnalysis struct {
	IsNullLaced bool
	IsUTF16LE   bool
	IsUTF16BE   bool
	OddRatio    float64
	EvenRatio    float64
}

// segment represents a region of a file with a specific encoding
type segment struct {
	Start    int
	End      int
	Encoding Encoding
}

// Result holds the outcome of a file fix operation
type Result struct {
	File     string   `json:"file"`
	Detected Encoding `json:"detected"`
	Issues   []Issue  `json:"issues"`
	BytesIn  int      `json:"bytes_in"`
	BytesOut int      `json:"bytes_out"`
	Backup   string   `json:"backup,omitempty"`
	Status   string   `json:"status"`
}

// MCP JSON-RPC types
type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type JSONRPCResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Result  any    `json:"result,omitempty"`
	Error   *Error `json:"error,omitempty"`
}

type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type InitializeResult struct {
	ProtocolVersion string       `json:"protocolVersion"`
	ServerInfo      ServerInfo   `json:"serverInfo"`
	Capabilities    Capabilities `json:"capabilities"`
}

type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Capabilities struct {
	Tools map[string]bool `json:"tools"`
}

type ToolsListResult struct {
	Tools []Tool `json:"tools"`
}

type Tool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema InputSchema `json:"inputSchema"`
}

type InputSchema struct {
	Type       string              `json:"type"`
	Properties map[string]Property `json:"properties"`
	Required   []string            `json:"required"`
}

type Property struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	Default     any    `json:"default,omitempty"`
}

type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type ToolCallResult struct {
	Content []ContentItem `json:"content"`
}

type ContentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func main() {
	cliMode := flag.Bool("cli", false, "Run in CLI mode (default is MCP server mode)")
	filePath := flag.String("file", "", "Absolute path to the file to fix")
	stdout := flag.Bool("stdout", false, "Write converted content to stdout, JSON result to stderr")
	noBackup := flag.Bool("no-backup", false, "Skip creating .bak backup file")

	flag.Parse()

	if *cliMode {
		runCLI(*filePath, *stdout, !*noBackup)
		return
	}

	runMCPServer()
}

func runCLI(filePath string, toStdout bool, backup bool) {
	if filePath == "" {
		fmt.Fprintln(os.Stderr, "Error: --file is required in CLI mode")
		os.Exit(ExitError)
	}

	result, convertedData, err := fixFile(filePath, toStdout, backup)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(ExitError)
	}

	output, err := json.Marshal(result)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling result: %v\n", err)
		os.Exit(ExitError)
	}

	if toStdout && convertedData != nil {
		fmt.Fprintln(os.Stderr, string(output))
		os.Stdout.Write(convertedData)
		return
	}

	fmt.Println(string(output))

	if result.Status == "already_utf8" {
		os.Exit(ExitNoChanges)
	}
}

// fixFile reads a file, detects encoding, converts to UTF-8, and writes back.
// Returns the result, optionally the converted bytes (for stdout mode), and any error.
func fixFile(path string, toStdout bool, backup bool) (*Result, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("reading file: %w", err)
	}

	det := detectEncoding(data)

	if det.Encoding == EncodingUTF8 {
		return &Result{
			File:     path,
			Detected: EncodingUTF8,
			Issues:   []Issue{},
			BytesIn:  len(data),
			BytesOut: len(data),
			Status:   "already_utf8",
		}, nil, nil
	}

	converted, issues := convertToUTF8(data, det)
	allIssues := append(det.Issues, issues...)

	result := &Result{
		File:     path,
		Detected: det.Encoding,
		Issues:   allIssues,
		BytesIn:  len(data),
		BytesOut: len(converted),
		Status:   "converted",
	}

	if toStdout {
		return result, converted, nil
	}

	if backup {
		backupPath := path + ".bak"
		if err := os.WriteFile(backupPath, data, 0644); err != nil {
			return nil, nil, fmt.Errorf("writing backup: %w", err)
		}
		result.Backup = backupPath
	}

	if err := writeFilePreservingPerms(path, converted); err != nil {
		return nil, nil, err
	}

	return result, nil, nil
}

// detectEncoding examines raw bytes and returns the detected encoding.
func detectEncoding(data []byte) Detection {
	det := Detection{
		Issues: []Issue{},
	}

	if len(data) == 0 {
		det.Encoding = EncodingUTF8
		return det
	}

	// BOM detection
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		det.Encoding = EncodingUTF8BOM
		det.ByteOrderMark = true
		det.Issues = append(det.Issues, IssueBOM)
		return det
	}
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		det.Encoding = EncodingUTF16LEBOM
		det.ByteOrderMark = true
		det.Issues = append(det.Issues, IssueBOM)
		return det
	}
	if len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF {
		det.Encoding = EncodingUTF16BEBOM
		det.ByteOrderMark = true
		det.Issues = append(det.Issues, IssueBOM)
		return det
	}

	// Null byte pattern analysis
	analysis := analyzeNullPattern(data)

	if analysis.IsNullLaced {
		det.Encoding = EncodingNullLaced
		det.NullLaced = true
		det.Issues = append(det.Issues, IssueNullLacing)
		return det
	}

	if analysis.IsUTF16LE {
		det.Encoding = EncodingUTF16LE
		return det
	}

	if analysis.IsUTF16BE {
		det.Encoding = EncodingUTF16BE
		return det
	}

	// UTF-8 validation
	if utf8.Valid(data) {
		det.Encoding = EncodingUTF8
		return det
	}

	// Check for mixed encoding
	segments := findSegments(data)
	if len(segments) > 1 {
		det.Encoding = EncodingMixed
		det.Mixed = true
		det.Issues = append(det.Issues, IssueMixedEncoding)
		return det
	}

	// Fallback: assume UTF-16 LE (most common source of corruption)
	det.Encoding = EncodingUTF16LE
	return det
}

// analyzeNullPattern examines null byte positions to determine encoding.
func analyzeNullPattern(data []byte) nullAnalysis {
	sample := data
	if len(sample) > sampleSize {
		sample = sample[:sampleSize]
	}

	// Need at least 2 bytes to analyze pairs
	if len(sample) < 2 {
		return nullAnalysis{}
	}

	// Make sure we analyze an even number of bytes
	sampleLen := len(sample)
	if sampleLen%2 != 0 {
		sampleLen--
	}

	pairs := sampleLen / 2
	if pairs == 0 {
		return nullAnalysis{}
	}

	oddNulls := 0  // null at position 1 in each pair (index 1, 3, 5...)
	evenNulls := 0 // null at position 0 in each pair (index 0, 2, 4...)
	evenAllASCII := true

	for i := 0; i < sampleLen; i += 2 {
		lo := sample[i]   // even position (0-indexed)
		hi := sample[i+1] // odd position

		if hi == 0 {
			oddNulls++
		}
		if lo == 0 {
			evenNulls++
		}
		if lo > 127 {
			evenAllASCII = false
		}
	}

	oddRatio := float64(oddNulls) / float64(pairs)
	evenRatio := float64(evenNulls) / float64(pairs)

	result := nullAnalysis{
		OddRatio:  oddRatio,
		EvenRatio: evenRatio,
	}

	// Null-laced: odd-position nulls > 80% and even bytes all ASCII
	if oddRatio > 0.80 && evenAllASCII {
		result.IsNullLaced = true
		return result
	}

	// UTF-16 LE: high bytes (odd positions) often null for ASCII range
	if oddRatio > 0.30 {
		result.IsUTF16LE = true
		return result
	}

	// UTF-16 BE: low bytes (even positions) often null for ASCII range
	if evenRatio > 0.30 {
		result.IsUTF16BE = true
		return result
	}

	return result
}

// convertToUTF8 dispatches to the correct decoder based on detection.
func convertToUTF8(data []byte, det Detection) ([]byte, []Issue) {
	switch det.Encoding {
	case EncodingUTF8:
		return data, nil

	case EncodingUTF8BOM:
		return data[3:], nil

	case EncodingUTF16LEBOM:
		return decodeUTF16Bytes(data[2:], binary.LittleEndian)

	case EncodingUTF16BEBOM:
		return decodeUTF16Bytes(data[2:], binary.BigEndian)

	case EncodingUTF16LE:
		return decodeUTF16Bytes(data, binary.LittleEndian)

	case EncodingUTF16BE:
		return decodeUTF16Bytes(data, binary.BigEndian)

	case EncodingNullLaced:
		return stripNullLacing(data), nil

	case EncodingMixed:
		return convertMixed(data)

	default:
		return data, nil
	}
}

// decodeUTF16Bytes converts UTF-16 encoded bytes to UTF-8 with surrogate tracking.
func decodeUTF16Bytes(data []byte, order binary.ByteOrder) ([]byte, []Issue) {
	if len(data) < 2 {
		return data, nil
	}

	// Ensure even length
	dataLen := len(data)
	if dataLen%2 != 0 {
		dataLen--
	}

	units := make([]uint16, dataLen/2)
	for i := range units {
		units[i] = order.Uint16(data[i*2 : i*2+2])
	}

	runes, issues := decodeUTF16(units)
	return encodeUTF8(runes), issues
}

// decodeUTF16 converts uint16 code units to runes, tracking unpaired surrogates.
func decodeUTF16(units []uint16) ([]rune, []Issue) {
	var issues []Issue

	// Scan for unpaired surrogates before decoding
	for i := 0; i < len(units); i++ {
		u := units[i]
		if u >= 0xD800 && u <= 0xDBFF {
			// High surrogate — must be followed by low surrogate
			if i+1 >= len(units) || units[i+1] < 0xDC00 || units[i+1] > 0xDFFF {
				issues = append(issues, IssueUnpairedSurrogate)
				break // report once
			}
			i++ // skip the low surrogate
		} else if u >= 0xDC00 && u <= 0xDFFF {
			// Low surrogate without preceding high surrogate
			issues = append(issues, IssueUnpairedSurrogate)
			break // report once
		}
	}

	// stdlib utf16.Decode handles surrogates, replacing unpaired with U+FFFD
	runes := utf16.Decode(units)
	return runes, issues
}

// encodeUTF8 converts runes to a UTF-8 byte slice.
func encodeUTF8(runes []rune) []byte {
	var buf bytes.Buffer
	buf.Grow(len(runes) * 2) // reasonable estimate
	for _, r := range runes {
		buf.WriteRune(r)
	}
	return buf.Bytes()
}

// stripNullLacing removes null bytes at odd positions (interleaved nulls).
func stripNullLacing(data []byte) []byte {
	result := make([]byte, 0, len(data)/2+1)
	for i := 0; i < len(data); i += 2 {
		result = append(result, data[i])
		// Skip the null at i+1 (odd position)
	}
	return result
}

// findSegments splits data into regions by null-byte density.
func findSegments(data []byte) []segment {
	if len(data) == 0 {
		return nil
	}

	chunkSize := 256
	if len(data) < chunkSize {
		return []segment{{Start: 0, End: len(data), Encoding: classifyChunk(data)}}
	}

	var segments []segment
	var currentSeg segment
	currentSeg.Start = 0
	currentSeg.Encoding = classifyChunk(data[0:min(chunkSize, len(data))])

	for offset := chunkSize; offset < len(data); offset += chunkSize {
		end := min(offset+chunkSize, len(data))
		chunkEnc := classifyChunk(data[offset:end])

		if chunkEnc != currentSeg.Encoding {
			currentSeg.End = offset
			segments = append(segments, currentSeg)
			currentSeg = segment{Start: offset, Encoding: chunkEnc}
		}
	}

	currentSeg.End = len(data)
	segments = append(segments, currentSeg)

	return segments
}

// classifyChunk determines the encoding of a small chunk of bytes.
func classifyChunk(chunk []byte) Encoding {
	if len(chunk) < 2 {
		return EncodingUTF8
	}

	nullCount := 0
	for _, b := range chunk {
		if b == 0 {
			nullCount++
		}
	}

	nullRatio := float64(nullCount) / float64(len(chunk))
	if nullRatio > 0.20 {
		// Has significant nulls — likely UTF-16 region
		analysis := analyzeNullPattern(chunk)
		if analysis.IsNullLaced {
			return EncodingNullLaced
		}
		if analysis.IsUTF16LE {
			return EncodingUTF16LE
		}
		if analysis.IsUTF16BE {
			return EncodingUTF16BE
		}
	}

	if utf8.Valid(chunk) {
		return EncodingUTF8
	}

	return EncodingUTF16LE // fallback
}

// convertMixed decodes each segment independently and concatenates.
func convertMixed(data []byte) ([]byte, []Issue) {
	segments := findSegments(data)
	var result bytes.Buffer
	var allIssues []Issue
	allIssues = append(allIssues, IssueMixedEncoding)

	for _, seg := range segments {
		chunk := data[seg.Start:seg.End]
		det := Detection{Encoding: seg.Encoding, Issues: []Issue{}}
		converted, issues := convertToUTF8(chunk, det)
		result.Write(converted)
		allIssues = append(allIssues, issues...)
	}

	return result.Bytes(), allIssues
}

// writeFilePreservingPerms writes content while preserving the original file permissions.
func writeFilePreservingPerms(filePath string, content []byte) error {
	info, statErr := os.Stat(filePath)
	perm := os.FileMode(0644)
	if statErr == nil {
		perm = info.Mode().Perm()
	}

	if err := os.WriteFile(filePath, content, perm); err != nil {
		return fmt.Errorf("writing file: %w", err)
	}
	return nil
}

// --- MCP Server ---

func runMCPServer() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		fmt.Fprintln(os.Stderr, "Received shutdown signal, exiting gracefully...")
		cancel()
	}()

	scanner := bufio.NewScanner(os.Stdin)

	lineChan := make(chan string)
	errChan := make(chan error, 1)

	go func() {
		for scanner.Scan() {
			lineChan <- scanner.Text()
		}
		if err := scanner.Err(); err != nil {
			errChan <- err
		}
		close(lineChan)
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case err := <-errChan:
			fmt.Fprintf(os.Stderr, "Scanner error: %v\n", err)
			return
		case line, ok := <-lineChan:
			if !ok {
				return
			}
			if line == "" {
				continue
			}

			var req JSONRPCRequest
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				sendError(nil, -32700, "Parse error")
				continue
			}

			handleRequest(req)
		}
	}
}

func handleRequest(req JSONRPCRequest) {
	// JSON-RPC 2.0: notifications (no id) must not receive a response
	isNotification := req.ID == nil

	switch req.Method {
	case "initialize":
		handleInitialize(req)
	case "notifications/initialized":
		// MCP lifecycle notification, no response required
		return
	case "tools/list":
		handleToolsList(req)
	case "tools/call":
		handleToolsCall(req)
	default:
		if isNotification {
			return
		}
		sendError(req.ID, -32601, "Method not found")
	}
}

func handleInitialize(req JSONRPCRequest) {
	result := InitializeResult{
		ProtocolVersion: "2024-11-05",
		ServerInfo: ServerInfo{
			Name:    "utf8",
			Version: "1.0.0",
		},
		Capabilities: Capabilities{
			Tools: map[string]bool{
				"list": true,
				"call": true,
			},
		},
	}
	sendResponse(req.ID, result)
}

func handleToolsList(req JSONRPCRequest) {
	result := ToolsListResult{
		Tools: []Tool{
			{
				Name:        "utf8_fix",
				Description: "Detect and fix corrupted UTF-16 files (null-laced ASCII, missing BOMs, mixed encoding, unpaired surrogates) by converting to clean UTF-8 in-place.",
				InputSchema: InputSchema{
					Type: "object",
					Properties: map[string]Property{
						"file": {
							Type:        "string",
							Description: "Absolute path to the file to fix",
						},
						"backup": {
							Type:        "boolean",
							Description: "Create a .bak backup before modifying (default: true)",
							Default:     true,
						},
					},
					Required: []string{"file"},
				},
			},
		},
	}
	sendResponse(req.ID, result)
}

func handleToolsCall(req JSONRPCRequest) {
	var params ToolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		sendError(req.ID, -32602, "Invalid params")
		return
	}

	if params.Name != "utf8_fix" {
		sendError(req.ID, -32602, fmt.Sprintf("Unknown tool: %s", params.Name))
		return
	}

	filePath, ok := params.Arguments["file"].(string)
	if !ok || filePath == "" {
		sendError(req.ID, -32602, "Missing or invalid 'file' parameter")
		return
	}

	backup := true
	if backupVal, ok := params.Arguments["backup"].(bool); ok {
		backup = backupVal
	}

	result, _, err := fixFile(filePath, false, backup)
	if err != nil {
		sendError(req.ID, -32603, fmt.Sprintf("Fix failed: %v", err))
		return
	}

	jsonResult, err := json.Marshal(result)
	if err != nil {
		sendError(req.ID, -32603, "Failed to marshal result")
		return
	}

	response := ToolCallResult{
		Content: []ContentItem{
			{
				Type: "text",
				Text: string(jsonResult),
			},
		},
	}

	sendResponse(req.ID, response)
}

func sendResponse(id any, result any) {
	resp := JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
	data, err := json.Marshal(resp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to marshal response: %v\n", err)
		return
	}
	fmt.Println(string(data))
}

func sendError(id any, code int, message string) {
	resp := JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &Error{
			Code:    code,
			Message: message,
		},
	}
	data, err := json.Marshal(resp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to marshal error response: %v\n", err)
		return
	}
	fmt.Println(string(data))
}
