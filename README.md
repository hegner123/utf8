# utf8

Detect and fix corrupted UTF-16/BOM files by converting them to clean UTF-8 in-place. Runs as an MCP server (stdio) or standalone CLI tool.

## Features

- Detects UTF-8, UTF-8 BOM, UTF-16 LE/BE (with and without BOM), null-laced ASCII, and mixed encoding
- Converts all detected encodings to clean UTF-8
- Reports unpaired surrogates (replaced with U+FFFD)
- Optional `.bak` backup before in-place modification
- Preserves original file permissions
- Structured JSON output for automation

## Installation

Requires Go 1.25+.

```bash
go build -o utf8 .
cp utf8 /usr/local/bin/utf8
```

Or with [just](https://github.com/casey/just):

```bash
just install
```

## Usage

### CLI Mode

```bash
# Fix a file in-place (creates .bak backup)
utf8 --cli --file /path/to/file.txt

# Fix without backup
utf8 --cli --file /path/to/file.txt --no-backup

# Output converted content to stdout, JSON result to stderr
utf8 --cli --file /path/to/file.txt --stdout
```

### MCP Server Mode

```bash
# Start as MCP stdio server (default)
utf8
```

Add to your MCP config:

```json
{
  "mcpServers": {
    "utf8": {
      "command": "/usr/local/bin/utf8",
      "args": []
    }
  }
}
```

The server exposes a single tool `utf8_fix` with parameters:

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `file` | string | yes | Absolute path to the file to fix |
| `backup` | boolean | no | Create a `.bak` backup (default: true) |

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success (file was converted) |
| 1 | Error |
| 2 | No changes needed (already valid UTF-8) |

## Platform Support

- macOS
- Linux

Windows is not supported.

## Testing

```bash
go test -v ./...
```

Or with just:

```bash
just test
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/your-feature`)
3. Commit your changes
4. Push to the branch (`git push origin feature/your-feature`)
5. Open a Pull Request

## License

MIT
