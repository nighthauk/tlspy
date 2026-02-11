# TLSPY - TLS Version Scanner

A Perl-based script to test which TLS versions are supported by remote hosts. TLSPY connects to a specified hostname on port 443 and checks for support of TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3. Useful for identifying outdated TLS support in customer infrastructure as well as identifying hosts able of supporting TLS 1.3 Ghost to Origin.

## Features

- Tests support for all major TLS versions: 1.0, 1.1, 1.2, and 1.3
- Single host or batch scanning via input file
- Two output formats: formatted table (default) and CSV
- Connection timeout handling (5 seconds for connectivity check, 10 seconds for TLS tests)
- Visual indicators (✅/❌) for quick assessment
- Error notes for failed connections or timeouts

## Requirements

- Perl 5.10+

## Usage

### Single Host

Test a single hostname:
```bash
./tlspy.pl example.com
```

### Batch Mode (Multiple Hosts)

Test multiple hosts from a file (one hostname per line):
```bash
./tlspy.pl --file hosts.txt
```

### CSV Output

Export results to CSV format:
```bash
./tlspy.pl --file hosts.txt --csv > results.csv
```

### Command-Line Options

| Option | Description |
|--------|-------------|
| `--file <path>` | Path to a file containing hostnames (one per line) |
| `--csv` | Output results in CSV format instead of formatted table |

## Input File Format

The input file should be a basic text format and contain one hostname per line, nothing fancy.

Example `hosts.txt`:
```
storage.example.com
www.example.com
api.example.com
unreachable.example.com
shop.example.com
checkout.example.com
login.example.net
```


## Output Examples

### Formatted Table Output

```
Hostname                                | TLSv1.0    | TLSv1.1    | TLSv1.2    | TLSv1.3    | Notes
----------------------------------------+------------+------------+------------+------------+--------------------
storage.example.com                     | ✅         | ✅         | ✅         | ✅         |
www.example.com                         | ❌         | ❌         | ✅         | ✅         |
api.example.com                         | ❌         | ❌         | ✅         | ✅         |
unreachable.example.com                 | ❌         | ❌         | ❌         | ❌         | Cannot connect...
shop.example.com                        | ❌         | ❌         | ✅         | ✅         |
checkout.example.com                    | ❌         | ✅         | ✅         | ✅         |
login.example.net                       | ❌         | ✅         | ✅         | ✅         |
```

### CSV Output

```csv
Hostname,TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3,Notes
storage.example.com,✅,✅,✅,✅,
www.example.com,❌,❌,✅,✅,
api.example.com,❌,❌,✅,✅,
unreachable.example.com,❌,❌,❌,❌,Cannot connect...
shop.example.com,❌,❌,✅,✅,
checkout.example.com,❌,✅,✅,✅,
login.example.net,❌,✅,✅,✅,
```

## Output Legend

| Symbol | Meaning |
|--------|---------|
| ✅ | TLS version is supported |
| ❌ | TLS version is not supported or connection failed |

## Security Considerations

- The script uses `SSL_cipher_list => 'DEFAULT@SECLEVEL=0'` to ensure compatibility with older TLS implementations
- `SIGPIPE` is ignored to prevent the script from dying on broken connections
- Timeouts are set to prevent hanging on unresponsive hosts

## Note

This repository also includes `parse_tls.py`, a Python script that uses the `cert` CLI tool I am a contributor of to perform similar TLS checks with concurrent processing. It has no relationship to this perl script.
