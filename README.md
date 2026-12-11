# TLSPY - TLS Version Scanner

A Perl-based script to test which TLS versions are supported by remote hosts. TLSPY connects to a specified hostname on port 443 and checks for support of TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3. Useful for identifying outdated TLS support in customer infrastructure as well as identifying hosts able of supporting TLS 1.3 Ghost to Origin.

## Features

- Tests support for all major TLS versions: 1.0, 1.1, 1.2, and 1.3
- Single host or batch scanning via input file
- Two output formats: formatted table (default) and CSV
- Connection timeout handling (5 seconds for connectivity check, 10 seconds for TLS tests)
- Visual indicators (✅/❌) for quick assessment
- Error notes for failed connections or timeouts
- **Post-quantum (PQC) readiness scoring** (`--pqc` / `--json`): detects hybrid ML-KEM key exchange (e.g. `X25519MLKEM768`), inspects the certificate chain, and produces a 0-100 score, letter grade, verdict and recommendations

## Requirements

- Perl 5.10+ with `IO::Socket::SSL` (the other modules used — `JSON::PP`, `Digest::SHA`, `Time::Local`, `Test::More` — ship with Perl)
- No OpenSSL version requirement: TLS probing is done with raw ClientHello records (see below)

## Usage

### Quick Reference: Every Way to Run It

| I want to... | Command |
|--------------|---------|
| Check TLS versions on one host | `./tlspy.pl example.com` |
| Check TLS versions on many hosts | `./tlspy.pl --file hosts.txt` |
| Scan an origin but present a different server name (SNI) | `./tlspy.pl --sni www.example.com example.com` |
| Scan a list where some hosts need their own SNI (`host,sni` lines) | `./tlspy.pl --file hosts_sni.txt` |
| Export TLS versions to CSV | `./tlspy.pl --file hosts.txt --csv > results.csv` |
| Check PQC readiness of one host (score + detailed report) | `./tlspy.pl --pqc example.com` |
| Check PQC readiness of many hosts (one scored row each) | `./tlspy.pl --pqc --file hosts.txt` |
| Check PQC readiness of many hosts with a full report for each | `./tlspy.pl --detail --file hosts.txt` |
| Export PQC scores to CSV | `./tlspy.pl --pqc --csv --file hosts.txt > pqc.csv` |
| Get the full PQC report as JSON (one host) | `./tlspy.pl --json example.com` |
| Get PQC JSON for many hosts (array) | `./tlspy.pl --json --file hosts.txt > pqc.json` |
| Run the test suite | `prove -v t/` |

Notes: `--json` implies `--pqc`, and `--csv` and `--json` cannot be combined. Output is printed to stdout and
progress is silent, so redirect to a file for large lists. `--pqc` makes about 9 connections per host, so expect a
batch to take noticeably longer than a plain version scan. Pipe the JSON through `jq` for filtering, for example
`./tlspy.pl --json --file hosts.txt | jq -r '.[] | [.domain, .grade, .raw.keyExchangeGroup] | @tsv'`.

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

### SNI Override (`--sni`)

By default tlspy sends the hostname you give it as the TLS server name (SNI). To scan an origin or load balancer by
address or name while presenting a different site name, override it:

```bash
./tlspy.pl --sni www.example.com example.com          # connect to example.com, ask for www.example.com
./tlspy.pl --pqc --sni www.example.com example.com    # same, with the PQC scan
```

The override is used for every probe (TLS 1.0-1.3, the PQ key-exchange probe, the static-RSA probe and the certificate
fetch). Because the name is now one you chose rather than the one you connected to, tlspy also checks that the leaf
certificate is valid for it. A certificate that does not cover the name fails the **Hostname match** check, loses the
certificate points and gets a recommendation. (Without `--sni`, names are not checked, as before.)

In a `--file` list, add an SNI per line as `host,sni`. A per-line value beats `--sni`; lines without one use `--sni`
if given, or the host itself:

```
example.com,www.example.com
example.net
example.org,www.example.org
```

```
Hostname                       | SNI                  | TLSv1.0    | TLSv1.1    | TLSv1.2    | TLSv1.3    | Notes
-------------------------------+----------------------+------------+------------+------------+------------+---------------------
example.com                    | www.example.com      | ✅         | ✅         | ✅         | ✅         |
example.net                    |                      | ✅         | ✅         | ✅         | ✅         |
example.org                    | www.example.org      | ✅         | ✅         | ✅         | ✅         |
```

The table and CSV get an `SNI` column right after `Hostname`, and the detailed report shows `(SNI: name)` in its
heading. The column only appears when at least one host used an SNI different from its hostname, so output is
unchanged when you don't use the feature (a CSV parser should expect the extra column in those runs). JSON output adds
an `"sni"` field to the hosts where it differs.

```csv
Hostname,SNI,TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3,Notes
example.com,www.example.com,✅,✅,✅,✅,
example.net,,✅,✅,✅,✅,
example.org,www.example.org,✅,✅,✅,✅,
```

Notes:
- A server that does not know the SNI name may refuse the handshake (for example a TLS `handshake_failure` alert, or serve a default certificate). tlspy reports what it sees, so every version can show ❌ for a name the server rejects.
- The SNI is only sent when it is a hostname; IP literals are never sent as SNI.

### Command-Line Options

| Option | Description |
|--------|-------------|
| `--file <path>` | Path to a file containing hostnames (one per line) |
| `--csv` | Output results in CSV format instead of formatted table |
| `--sni <name>` | Connect to the given host but send `<name>` as the SNI in every probe, and check the certificate is valid for `<name>`. In a `--file` list a per-line SNI overrides it |
| `--pqc` | Add the post-quantum readiness scan (key exchange, certificate chain, score/grade). A single host also prints a detailed report |
| `--detail` | Print the full text report for every host after the table (implies `--pqc`). A single host always gets it. Cannot be combined with `--csv` or `--json` |
| `--json` | Emit the full PQC report as JSON (implies `--pqc`; an array when `--file` is used). Cannot be combined with `--csv` |

## Input File Format

The input file should be a basic text format and contain one hostname per line, nothing fancy. To override the SNI for a host, add it after a comma (`host,sni`); see [SNI Override](#sni-override---sni).

Example `hosts.txt`:
```
example.com
www.example.com
example.net
www.example.net
example.org
www.example.org
nosuchhost.invalid
```


## Output Examples

### Formatted Table Output

<img width="2518" height="538" alt="tlspy version scan" src="https://github.com/user-attachments/assets/d138d8e5-818d-4b42-b1c3-fec6b055441f" />

```
Hostname                       | TLSv1.0    | TLSv1.1    | TLSv1.2    | TLSv1.3    | Notes
-------------------------------+------------+------------+------------+------------+-------------------------------------------------------------
example.com                    | ✅         | ✅         | ✅         | ✅         |
www.example.com                | ✅         | ✅         | ✅         | ✅         |
example.net                    | ✅         | ✅         | ✅         | ✅         |
www.example.net                | ✅         | ✅         | ✅         | ✅         |
example.org                    | ✅         | ✅         | ✅         | ✅         |
www.example.org                | ✅         | ✅         | ✅         | ✅         |
nosuchhost.invalid             | ❌         | ❌         | ❌         | ❌         | Cannot connect to nosuchhost.invalid:443 - connection failed
```

### CSV Output

```csv
Hostname,TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3,Notes
example.com,✅,✅,✅,✅,
www.example.com,✅,✅,✅,✅,
example.net,✅,✅,✅,✅,
www.example.net,✅,✅,✅,✅,
example.org,✅,✅,✅,✅,
www.example.org,✅,✅,✅,✅,
nosuchhost.invalid,❌,❌,❌,❌,Cannot connect to nosuchhost.invalid:443 - connection failed
```

### PQC Table Output (`--pqc --file hosts.txt`)

<img width="3984" height="538" alt="tlspy PQC scan" src="https://github.com/user-attachments/assets/a1939482-0c15-4c27-9613-60a41501c4ac" />

```
Hostname                       | TLSv1.0    | TLSv1.1    | TLSv1.2    | TLSv1.3    | KeyExchange          | Score | Grade | Verdict                                       | Notes
-------------------------------+------------+------------+------------+------------+----------------------+-------+-------+-----------------------------------------------+-------------------------------------------------------------
example.com                    | ✅         | ✅         | ✅         | ✅         | X25519MLKEM768       | 50    | C     | Post-quantum traffic, classical certificates  |
www.example.com                | ✅         | ✅         | ✅         | ✅         | X25519MLKEM768       | 50    | C     | Post-quantum traffic, classical certificates  |
example.net                    | ✅         | ✅         | ✅         | ✅         | X25519MLKEM768       | 50    | C     | Post-quantum traffic, classical certificates  |
www.example.net                | ✅         | ✅         | ✅         | ✅         | X25519MLKEM768       | 50    | C     | Post-quantum traffic, classical certificates  |
example.org                    | ✅         | ✅         | ✅         | ✅         | X25519MLKEM768       | 50    | C     | Post-quantum traffic, classical certificates  |
www.example.org                | ✅         | ✅         | ✅         | ✅         | X25519MLKEM768       | 50    | C     | Post-quantum traffic, classical certificates  |
nosuchhost.invalid             | ❌         | ❌         | ❌         | ❌         |                      | n/a   | N/A   | Unreachable                                   | Cannot connect to nosuchhost.invalid:443 - connection failed
```

Hosts that cannot be reached (or never answer TLS) show `N/A` for score and grade with the reason in Notes.

### PQC Detailed Report (`--pqc example.com`)

<img width="2804" height="1558" alt="tlspy PQC detailed report" src="https://github.com/user-attachments/assets/c9be4895-ba3a-4966-99b5-3f1b8a124ff4" />

A single host also prints this after the table row (from a real run; scores and days remaining will differ over time):

```
=== example.com - PQC readiness: 50/100 (C) ===
Post-quantum traffic, classical certificates

Traffic encryption  50/60  - X25519MLKEM768 hybrid key exchange
  ✅ Key exchange                 X25519MLKEM768 (0x11ec)
  ✅ Protocol                     TLSv1.3
  ❌ Min TLS version              TLSv1.0
  ✅ Symmetric cipher             AES-256-GCM (256-bit)
  ✅ Forward secrecy              Enabled
  ❌ TLS 1.2 RSA key exchange     Accepted

Certificates  0/40  - ECDSA P-256 leaf certificate
  ⚠️  Leaf public key              ECDSA P-256
  ℹ️  Leaf signature               ECDSA with SHA-256
  ✅ Validity (rotation proxy)    91 days (74d remaining)
  ❌ Chain trust                  Untrusted: unable to get local issuer certificate
  ❌ ECDSA P-256 CA in chain      Chrome distrusts P-256 CAs on 2027-03-15

Certificate chain
  leaf         example.com                              ECDSA P-256    ECDSA with SHA-256, 91d (74d left)
  intermediate Cloudflare TLS Issuing ECC CA 3 (SSL Cor ECDSA P-256    ECDSA with SHA-384, 3650d (3090d left)
  intermediate SSL.com TLS Transit ECC CA R2 (SSL Corpo ECDSA P-384    ECDSA with SHA-384, 5475d (3964d left)
  intermediate SSL.com TLS ECC Root CA 2022 (SSL Corpor ECDSA P-384    RSA with SHA-256, 1249d (752d left)

Recommendations
  [now] Disable TLS 1.0 and 1.1
        Deprecated protocol versions are still accepted and cost points.
  [now] Disable static RSA key exchange
        TLS_RSA_WITH_* suites have no forward secrecy; recorded traffic is decryptable if the server key is ever broken.
  [now] Reissue the certificate from a chain without ECDSA P-256 CA keys
        Chrome stops trusting P-256 CA keys on March 15, 2027; affected chains are capped at grade F after that date. Use a CA chain rooted in P-384 or RSA-3072+.
  [now] Fix certificate chain problems
        The chain is expired, untrusted, or uses weak cryptography (RSA < 2048, SHA-1/MD5).
  [good] Traffic encryption is post-quantum ready
        Current browsers send X25519MLKEM768 by default, so their connections here are post-quantum.
```

### PQC CSV Output (`--pqc --csv`)

<img width="1952" height="498" alt="tlspy PQC CSV output" src="https://github.com/user-attachments/assets/a7245687-7846-4e33-8021-026f9397c517" />

```csv
Hostname,TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3,KeyExchange,Score,Grade,Verdict,Notes
example.com,✅,✅,✅,✅,X25519MLKEM768,50,C,"Post-quantum traffic, classical certificates",
www.example.com,✅,✅,✅,✅,X25519MLKEM768,50,C,"Post-quantum traffic, classical certificates",
example.net,✅,✅,✅,✅,X25519MLKEM768,50,C,"Post-quantum traffic, classical certificates",
www.example.net,✅,✅,✅,✅,X25519MLKEM768,50,C,"Post-quantum traffic, classical certificates",
example.org,✅,✅,✅,✅,X25519MLKEM768,50,C,"Post-quantum traffic, classical certificates",
www.example.org,✅,✅,✅,✅,X25519MLKEM768,50,C,"Post-quantum traffic, classical certificates",
nosuchhost.invalid,❌,❌,❌,❌,,n/a,N/A,Unreachable,Cannot connect to nosuchhost.invalid:443 - connection failed
```

`results_pqc.csv` in this repository is an **illustrative sample** of this format (not a live scan): the hosts are real `example.*` names, but the rows were made up to show a range of outcomes (grades A through F, TLS 1.0/1.1 still enabled, no TLS 1.3, classical key exchange, an unreachable host). Every score, grade and verdict in it was produced by tlspy's scoring code from the scenario described. Real scans of the `example.*` hosts all score alike.

### PQC JSON Output (`--json example.com`, abbreviated)

The full report also includes every check, the certificate chain (with fingerprints and per-cert key/signature
details), all recommendations and more raw probe data.

```json
{
   "certificates" : {
      "checks" : [
         {
            "label" : "Leaf public key",
            "mono" : 1,
            "status" : "warn",
            "value" : "ECDSA P-256"
         }
      ],
      "maxScore" : 40,
      "score" : 0
   },
   "domain" : "example.com",
   "grade" : "C",
   "overallScore" : 50,
   "raw" : {
      "cipherSuite" : "TLS_AES_256_GCM_SHA384",
      "keyExchangeGroup" : "X25519MLKEM768",
      "keyExchangeHex" : "0x11ec",
      "tlsVersion" : "TLSv1.3"
   },
   "recommendations" : [
      "Disable TLS 1.0 and 1.1"
   ],
   "traffic" : {
      "checks" : [
         {
            "label" : "Key exchange",
            "mono" : 1,
            "status" : "pass",
            "value" : "X25519MLKEM768 (0x11ec)"
         },
         {
            "label" : "Protocol",
            "mono" : 1,
            "status" : "pass",
            "value" : "TLSv1.3"
         }
      ],
      "maxScore" : 60,
      "score" : 50
   },
   "verdict" : "Post-quantum traffic, classical certificates"
}
```

## Post-Quantum Readiness (`--pqc`)

```bash
./tlspy.pl --pqc example.com            # table row + detailed report
./tlspy.pl --pqc --file hosts.txt       # one scored row per host
./tlspy.pl --detail --file hosts.txt    # scored rows, then a full report per host
./tlspy.pl --pqc --csv --file hosts.txt > pqc.csv
./tlspy.pl --json example.com           # full structured report
```

Scores are 0-100. Total = Traffic (60) + Certificates (40).

| Area | Points | How it is measured |
|------|--------|--------------------|
| Key exchange | 45 | NIST ML-KEM hybrid/pure (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM*`) 45; legacy `X25519Kyber768Draft00` 30; P-384/P-521 18; X25519/P-256 0 |
| Protocol / min version / FS | 15 | TLS 1.3 with TLS 1.0/1.1 disabled 15; TLS 1.3 with 1.0/1.1 still on 5; TLS 1.2 ECDHE with 1.0/1.1 off 8 |
| Certificate algorithm | 28 | Weakest non-root link: ML-DSA/SLH-DSA 28; P-384/P-521/RSA-3072+ 24; RSA-2048 18; P-256 leaf/Ed25519/Ed448 2. **Any ECDSA P-256 CA key in the chain = 0 for the whole certificate pillar** (Chrome distrusts P-256 CAs 2027-03-15; grade is capped at F from that date) |
| Certificate lifetime | 12 | Leaf validity <=100d 12; <=200d 8; <=400d 4; otherwise 0 |

Grades: A+ 97-100, A 88-96, A- 82-87, B+ 75-81, B 65-74, C 50-64, D 35-49, F 0-34. Because public CAs do not issue
post-quantum certificates yet, A is the practical maximum on the public web today.

How it works: tlspy sends a hand-built TLS 1.3 ClientHello carrying a genuine-format `X25519MLKEM768` key share and reads
the group the server selects from the ServerHello / HelloRetryRequest (no handshake is completed). Separate raw probes test
TLS 1.0-1.3 and static-RSA key exchange. The certificate chain is read with IO::Socket::SSL and parsed from DER.
If a middlebox rejects the large PQ ClientHello, tlspy retries classically and notes it. If a host speaks TLS 1.3 but the PQ probe gets no answer at all, the result is `N/A` rather than a guessed score. A host that never answers TLS (both 1.3 and 1.2 probes time out) is reported as `No TLS response` and its remaining probes are skipped.

Example (`./tlspy.pl --pqc example.com`): 50/100, grade C, "Post-quantum traffic, classical certificates".

**Chain trust depends on your local CA bundle.** tlspy verifies the chain with the CA store Perl finds (on macOS, `/etc/ssl/cert.pem`). If that bundle is old and lacks a recent root, a perfectly valid chain is reported as "Untrusted: unable to get local issuer certificate" and loses its certificate points. If you see that for a host that browsers trust, update your CA bundle (for example install `Mozilla::CA`) and re-run. A certificate whose name does not match the host you scanned is still trust-checked normally; names are only checked when you use `--sni`.

## Tests

```bash
prove -v t/
```

Offline unit tests cover the DER parser, ClientHello builder, ServerHello/HRR parser and scoring, and exercise the probe code against a scripted fake TLS server on 127.0.0.1 (no internet needed).

## Output Legend

| Symbol | Meaning |
|--------|---------|
| ✅ | TLS version is supported |
| ❌ | TLS version is not supported or connection failed |

## Security Considerations

- TLS version support is probed with raw ClientHello records offering a broad cipher list, so legacy servers are detected regardless of the local TLS library. (Earlier versions used IO::Socket::SSL with `DEFAULT@SECLEVEL=0`, which fails on macOS system Perl: it is linked to LibreSSL, which rejects that cipher string and cannot do TLS 1.3 selection or ML-KEM)
- `SIGPIPE` is ignored to prevent the script from dying on broken connections
- Timeouts are set to prevent hanging on unresponsive hosts
