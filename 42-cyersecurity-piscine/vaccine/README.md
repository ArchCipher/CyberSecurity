# vaccine

`vaccine` is a Python SQL injection scanner. Given a URL, it discovers injectable
query parameters and HTML form fields, runs boolean-based and UNION-based tests,
fingerprints the database engine, and writes the results to a JSON report.

> You must not test this program on a site where you are not authorized to do so.
> Use labs such as PortSwigger Web Security Academy, OWASP Juice Shop, DVWA, or other systems that explicitly allow security testing.

## Features

- Detects SQL injection in URL query parameters and HTML form fields.
- Supports `GET` and `POST` requests.
- Boolean-based detection with true/false response comparison.
- UNION-based detection with column-count and string-compatible column discovery.
- Fingerprints the database engine, version, and current database.
- Enumerates table names, column names, and table contents.
- Supports four database engines:
  - MySQL
  - Microsoft SQL Server
  - PostgreSQL
  - Oracle
- Writes vulnerable parameter, payload, severity, and extracted data to a report file.

## Requirements

- Python 3.10 or newer
- `requests`
- `beautifulsoup4`

Install the dependencies with:

```sh
python3 -m pip install requests beautifulsoup4
```

## Instructions and usage

```sh
./vaccine [-o FILE] [-X GET|POST] URL
```

- `-o FILE`: report file, or a directory. Default: `./data/vulnerability_report.json`
- `-X GET|POST`: HTTP method for URL query parameters. Default: `GET`
- `URL`: target URL

> When `-o` is a directory or ends with `/`, the report is written as: `<directory>/vulnerability_report.json`

The report is JSON and contains a list of findings. Each finding can include:

```json
{
  "method": "GET",
  "url": "https://target.example/product",
  "severity": "HIGH",
  "field": "category",
  "technique": "UNION SELECT",
  "payload": "' UNION SELECT NULL,NULL,NULL-- ",
  "extracted": {
    "dbms": "postgresql",
    "version": "PostgreSQL 14.5",
    "database": "labs",
    "tables": "products,users",
    "table": "users",
    "columns": "id,username,password",
    "dump": "1:administrator:secret|2:alice:password"
  }
}
```

## How the tool works

1. Discovers URL query parameters and HTML form fields.
2. Sends true/false boolean payloads and compares responses.
3. Uses `ORDER BY` to find the UNION column count.
4. Finds string-compatible columns and fingerprints the DBMS.
5. Enumerates tables, columns, rows and writes a JSON report.

## Configuration

The main configuration lives in `vaccine`:

- `DEFAULT_ARCHIVE`: default output directory
- `DEFAULT_REPORT`: report filename
- `TIMEOUT`: request timeout
- `MAX_COLUMNS`: maximum ORDER BY column count to test
- `MARKER`: boolean/string marker used in payloads
- `MARKER_START` / `MARKER_END`: boundaries used to extract database output
- `DBMS_CONFIG`: per-DBMS expressions and metadata sources

To add another database engine, add an entry to `DBMS_CONFIG` with the required
version, database, table, column, row, cast, and metadata-source expressions.

## Notes

`CONCAT('a', 'b', 'c')` -> 'abc': joins all arguments.
`CONCAT_WS(':', 'a', 'b')` -> 'a:b': joins all arguments using the first argument (':') as separator.

`COALESCE(value, fallback)` -> returns the first non-NULL value.
Oracle uses `NVL(value, fallback)`.

`CAST(value AS CHAR)` -> cast a value to another type. Postgres shorthand is
`value::text`

### Types of SQLi
- In-band (classic): Results returned directly in the response
    - Error-based: Forces DB errors that leak data
    - UNION-based: Uses UNION SELECT to pull other tables
- Blind: No data in response; infer from app behavior
    - Boolean-based: True/false differences in the page
    - Time-based: SLEEP() delays reveal true/false
- Out-of-band: Data exfiltrated via another channel (DNS/HTTP)

## Challenges and solutions

**Marker truncation:** Early extraction stopped at an HTML tag, so data for table/column recovery was incomplete. Solved by using separate start/end markers.

## Limitations

- Cookie and custom-header injection points are not scanned.
- Error-based and time-based tests are not enabled.
- Blind data extraction is not implemented.
- The ORDER BY column count is capped by `MAX_COLUMNS`.
- The report is written as JSON, not as a database.

## References

- [PortSwigger SQL injection](https://portswigger.net/web-security/sql-injection)
- OWASP Juice Shop
- DVWA (Damn Vulnerable Web App)
- [sqlmap - tool for detecting and exploiting SQL injection flaws](https://sqlmap.org/)
- [sqlmap GitHub](https://github.com/sqlmapproject/sqlmap)
- [sqlmap deepwiki](https://deepwiki.com/sqlmapproject/sqlmap/)
- [SQLi cheat sheet](https://www.invicti.com/blog/web-security/sql-injection-cheat-sheet)
- [sqlinjection.net](https://www.sqlinjection.net/what-is/)
