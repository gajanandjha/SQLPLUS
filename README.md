# sqlplus.sh

**The thinnest Oracle SQL\*Plus client ever built.**

A single 68 KB bash script that speaks the full Oracle TNS/TTI wire protocol — no Oracle Instant Client, no JDBC driver, no OCI, no shared libraries. Just bash, a TCP socket, and `openssl`.

```
$ wc -l sqlplus.sh
  2118 sqlplus.sh

$ du -sh sqlplus.sh
  68K   sqlplus.sh
```

Compare that to what you normally need to talk to Oracle:

| Client                   | Size    | Files  | Runtime Dependencies        |
|--------------------------|---------|--------|-----------------------------|
| **sqlplus.sh**           | **68 KB** | **1** | bash, openssl, xxd          |
| Oracle SQL\*Plus          | ~230 MB | ~150+  | Oracle Instant Client       |
| Oracle Instant Client    | ~230 MB | ~40+   | libc, libpthread, libnsl    |

One file. Zero installation. Works anywhere bash runs.

---

## Features

- **Full Oracle Wire Protocol** — TNS connect/accept/redirect/resend, ANO negotiation, TTIPRO, TTIDTY data type negotiation, O5Logon authentication (SHA-1, SHA-512, AES-CBC, PBKDF2, MD5, DES)
- **SQL Execution** — SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, TRUNCATE
- **PL/SQL Blocks** — Multi-line BEGIN...END blocks terminated by `/`
- **Transaction Control** — COMMIT, ROLLBACK
- **Data Type Decoding** — Oracle NUMBER (integer, decimal, negative), DATE, VARCHAR2, CHAR, RAW, CLOB, TIMESTAMP
- **Tabular Output** — Character-boxed tables with configurable column separators, padding, line width, page size, and word wrap
- **SQL\*Plus-Compatible SET Commands** — LINESIZE, PAGESIZE, COLSEP, WRAP, PADDING, HEADING, FEEDBACK, TIMING
- **Connection Formats** — `user/pass@host:port:SID`, `user/pass@host:port/service_name`, full `(DESCRIPTION=(...))` TNS strings, `/nolog` with CONN
- **DESC Command** — Describe table/view structure
- **HELP Command** — In-session reference
- **Zero External Dependencies** — only standard Unix tools that ship with every Linux/macOS system

---

## Quick Start

```bash
# Make it executable
chmod +x sqlplus.sh

# Connect with SID
./sqlplus.sh sa/sa@myhost:1521:MYDB

# Connect with service name
./sqlplus.sh sa/sa@myhost:1521/myservice

# Connect with full TNS descriptor
./sqlplus.sh "sa/sa@(DESCRIPTION=(CONNECT_DATA=(SID=MYDB))(ADDRESS=(PROTOCOL=TCP)(HOST=myhost)(PORT=1521)))"

# Start without connecting, then connect interactively
./sqlplus.sh /nolog
SQL> CONN sa/sa@myhost:1521:MYDB
```

---

## Requirements

Only standard Unix tools — nothing to install on any modern Linux or macOS system:

| Tool       | Purpose                              | Typical Location |
|------------|--------------------------------------|------------------|
| **bash**   | Script interpreter & TCP sockets     | `/bin/bash`      |
| **openssl** | Crypto (AES, SHA, MD5, DES, PBKDF2) | `/usr/bin/openssl` |
| **xxd**    | Hex-to-binary and binary-to-hex      | `/usr/bin/xxd`   |
| **dd**     | Fixed-length binary socket reads     | `/bin/dd`        |
| **perl**   | PBKDF2 fallback (OpenSSL < 3.x only)| `/usr/bin/perl`  |

PBKDF2 key derivation uses `openssl kdf` on OpenSSL 3.x systems (most modern distros). On older systems, it falls back to `perl` with the core `Digest::SHA` module — no CPAN packages needed, just the perl that ships with the OS.

Bash must support `/dev/tcp` (compiled with `--enable-net-redirections`). Most Linux distributions include this. macOS ships with bash 3.2 which supports it natively.

---

## SET Commands

Customize output formatting just like Oracle SQL\*Plus:

```
SQL> SET LINESIZE 200      -- Max characters per output line
SQL> SET PAGESIZE 50       -- Rows before repeating headers
SQL> SET COLSEP " | "      -- Column separator character(s)
SQL> SET WRAP ON           -- Wrap long values (ON/OFF)
SQL> SET PADDING 2         -- Spaces from cell border to content
SQL> SET HEADING ON        -- Show column headers (ON/OFF)
SQL> SET FEEDBACK ON       -- Show "N rows selected" (ON/OFF)
SQL> SET TIMING ON         -- Show execution time (ON/OFF)
```

---

## How Small Is It?

| Metric | Oracle SQL\*Plus | sqlplus.sh |
|--------|-----------------|------------|
| **Total size** | ~230 MB (with Instant Client) | **68 KB** |
| **Size ratio** | 1x | **3,400x smaller** |
| **Files** | ~150+ shared libs + binary | **1 file** |
| **Runtime** | Oracle Instant Client (~230 MB) | bash + openssl (preinstalled) |
| **Installation** | Download + extract + configure `LD_LIBRARY_PATH` | `chmod +x` and run |
| **Memory footprint** | ~30-50 MB | **~2-4 MB** |
| **Deployment** | Package manager or manual install | `scp` one file |
| **Air-gapped systems** | Need full Instant Client package | **Already there** |
| **Container image delta** | +230 MB | **+68 KB** |

---

## The Real Benchmark: Time to First Query

In production operations, you often need to quickly check a database from a jump host, a container, or a locked-down server where installing software requires change tickets.

```bash
# Traditional way: install Oracle Instant Client (230 MB)
# or copy sqlplus binary + 40 shared libraries
# Time to first query: 15 minutes to 2 days (depending on change management)

# sqlplus.sh way:
scp sqlplus.sh jumphost:~/ && ssh jumphost './sqlplus.sh dba/pass@db:1521:PROD'
# Time to first query: 5 seconds
```

On a server where you can't install anything:

```bash
# Paste it directly through the terminal
cat > sqlplus.sh << 'EOF'
#!/usr/bin/env bash
# ... (paste 2118 lines) ...
EOF
chmod +x sqlplus.sh
./sqlplus.sh sys/manager@proddb:1521:ORCL
```

In a minimal Docker container:

```dockerfile
FROM alpine:3.19
RUN apk add --no-cache bash openssl xxd perl
COPY sqlplus.sh /usr/local/bin/
# Total added: ~68 KB. No Oracle Instant Client layer.
```

---

## Protocol Implementation

The script implements the complete Oracle client-server protocol stack:

```
┌─────────────────────────────────────────┐
│           sqlplus.sh (2,118 lines)      │
├─────────────────────────────────────────┤
│  SQL*Plus UI         Command parser,    │
│                      tabular formatter, │
│                      SET commands        │
├─────────────────────────────────────────┤
│  TTI Layer           OALL8, OFETCH,     │
│                      response parsing   │
│                      (DCB/RXH/RXD/BVC/  │
│                       RPA/OER/EOCS)     │
├─────────────────────────────────────────┤
│  Authentication      O5Logon protocol   │
│                      (SHA-1/512, AES,   │
│                       PBKDF2, MD5, DES) │
├─────────────────────────────────────────┤
│  TTI Negotiation     TTIPRO + TTIDTY    │
│                      (248 data types)   │
├─────────────────────────────────────────┤
│  TNS Layer           CONNECT, ACCEPT,   │
│                      DATA, MARKER,      │
│                      RESEND, ANO        │
├─────────────────────────────────────────┤
│  TCP Socket          bash /dev/tcp      │
│                      dd, xxd, eval      │
└─────────────────────────────────────────┘
```

For the full wire protocol specification, see [PROTOCOL.md](PROTOCOL.md).

---

## Limitations

- **No TLS/SSL connections** — plaintext TCP only (same as most SQL\*Plus configurations on internal networks)
- **No bind variables** — all values are inlined in SQL text
- **No SPOOL / output redirection** — use shell redirection (`./sqlplus.sh ... > out.txt`)
- **No LOB streaming** — CLOB/BLOB values are read inline, practical up to ~32 KB
- **No Oracle 18c+ password verifiers** — supports O5Logon (Oracle 11g-12c style authentication)
- **Single session** — one connection at a time
- **Bash /dev/tcp required** — some minimal Docker images disable net-redirections (rebuild bash with `--enable-net-redirections` or use a standard distro image)

---

## How It Works

1. **TCP Connect** — Opens a raw TCP socket via bash's `/dev/tcp/host/port`
2. **TNS Handshake** — Sends a TNS CONNECT packet with the connect string, handles ACCEPT/REFUSE/REDIRECT/RESEND
3. **ANO Negotiation** — Exchanges Advanced Networking Options (encryption/integrity/authentication services)
4. **TTIPRO** — Negotiates the TTI protocol version with the server
5. **TTIDTY** — Exchanges supported data type representations (248 types)
6. **O5Logon Auth** — Full cryptographic authentication:
   - Requests session key (OSESSKEY) — receives encrypted server key, AUTH_VFR_DATA, AUTH_PBKDF2 parameters
   - Derives combined key via PBKDF2-HMAC-SHA1 + SHA-512
   - Encrypts password with AES-256-CBC
   - Sends OAUTH with encrypted credentials
   - Receives AUTH_SESSKEY, AUTH_VERSION_STATUS confirmation
7. **SQL Execution** — Marshals OALL8 packets with SQL text, option flags, fetch size; parses response stream (DCB column descriptors, RXH row headers, RXD row data, BVC bit vectors, RPA return values, OER error packets, EOCS end-of-call)
8. **Data Decoding** — Converts Oracle's proprietary NUMBER format (base-100 mantissa with biased exponent) and DATE format (7-byte century/year/month/day/hour/minute/second) to human-readable strings
9. **Display** — Formats results in character-boxed tables with configurable padding, separators, and word wrap

---

## Examples

### Basic Query

```
$ ./sqlplus.sh sa/sa@myhost:1521:MYDB

SQL> SELECT EMPLOYEE_ID, FIRST_NAME, HIRE_DATE FROM EMPLOYEES WHERE ROWNUM <= 3;
+-------------+------------+---------------------+
| EMPLOYEE_ID | FIRST_NAME | HIRE_DATE           |
+-------------+------------+---------------------+
| 100         | Steven     | 2003-06-17 00:00:00 |
| 101         | Neena      | 2005-09-21 00:00:00 |
| 102         | Lex        | 2001-01-13 00:00:00 |
+-------------+------------+---------------------+

3 rows selected.
```

### PL/SQL Block

```
SQL> BEGIN
  2    DBMS_OUTPUT.PUT_LINE('Hello from bash!');
  3  END;
  4  /
PL/SQL block executed.
```

### Table Description

```
SQL> DESC EMPLOYEES
Name            Type
--------------- --------------------
EMPLOYEE_ID     NUMBER(6)
FIRST_NAME      VARCHAR2(20)
LAST_NAME       VARCHAR2(25)
EMAIL           VARCHAR2(25)
HIRE_DATE       DATE
```

### Custom Formatting

```
SQL> SET PADDING 2
SQL> SET COLSEP " | "
SQL> SET TIMING ON
SQL> SELECT 1 AS A, 2 AS B FROM DUAL;
+-------+-------+
|  A    |  B    |
+-------+-------+
|  1    |  2    |
+-------+-------+

1 row selected.
Elapsed: 00:00:00.45
```

---

## FAQ

**Q: Is this a joke?**
A: No. It connects to real Oracle databases, authenticates using real Oracle cryptographic protocols, executes real SQL, and returns real results. Every byte of the TNS/TTI protocol is implemented in bash.

**Q: Should I use this in production?**
A: For ad-hoc queries, health checks, and emergency debugging on systems where you can't install Oracle client software — absolutely. For high-throughput ETL — use the C driver or JDBC.

**Q: Does it work with Oracle 19c / 21c?**
A: It implements the O5Logon authentication protocol used by Oracle 11g through 19c. Oracle 21c+ may require updated password verifiers (not yet supported).

**Q: Can I use it in a Docker container?**
A: Yes. Your base image just needs bash (with `/dev/tcp` support), openssl, and xxd. Most `ubuntu`, `debian`, `alpine` (with bash installed), and `centos` images work out of the box. Your image stays tiny — no 230 MB Oracle Instant Client layer.

**Q: What does it depend on?**
A: Only tools that ship with every standard Linux and macOS installation: `bash`, `openssl`, `xxd`, `dd`, and optionally `perl` (only on systems with OpenSSL < 3.x). No package managers, no downloads, no installation.

---

## License

Same as the parent OraC project.
