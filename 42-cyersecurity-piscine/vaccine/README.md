# vaccine

Python program that allows you to detect SQL injection flaws in a url provided.

> You must not test your program on a site where you are not authorized to do so. Use labs like PortSwigger or sites that allow to test this vulnerability legally.

You can detect the type of database engine to make the tests more successful (2 minimum). The tests can be based on several types: union, error, boolean, time and even blind (2 minimum).
In case a website is confirmed to be vulnerable, the following can be obtained:
    • The vulnerable parameters.
    • The payload used.
    • Database names.
    • Table names.
    • Column names.
    • Complete database dump.

## Requirements

## Instructions and usage

## How the tool works

## Notes

`CONCAT('a', 'b', 'c')` -> 'abc': joins all parameters.
`CONCAT_WS(':', 'a', 'b')` -> 'a:b': joins all parameters with first value, ':'

`COALESCE(value, fallback)` -> returns the first non-NULL value.
`NVL(value, fallback)` is oracle version of COALESCE

`CAST(value AS CHAR)` -> cast a value to different type.
`::text` is Postgres shorthand for `CAST(value AS text)`

### Types of SQLi
- In-band (classic): Results returned directly in the response
    - Error-based: Forces DB errors that leak data
    - UNION-based: Uses UNION SELECT to pull other tables
- Blind: No data in response; infer from app behavior
    - Boolean-based: True/false differences in the page
    - Time-based: SLEEP() delays reveal true/false
- Out-of-band: Data exfiltrated via another channel (DNS/HTTP)

## Challenges

1. Used one MARKER start and parsed data from MARKER to '<' (a HTML tag). This made the data incomplete. Used separate start and end markers to solve this issue

## References

[Portswigger SQLi](https://portswigger.net/web-security/sql-injection)

OWASP Juice Shop

DVWA(Damn Vulnerable Web App)

[sqlmap - tool for detecting and exploiting SQL injection flaws](https://sqlmap.org/)
[sqlmap github](https://github.com/sqlmapproject/sqlmap)
[sqlmap deepwiki](https://deepwiki.com/sqlmapproject/sqlmap/)

[SQLi cheat sheet](https://www.invicti.com/blog/web-security/sql-injection-cheat-sheet)

[sqlinjection.net](https://www.sqlinjection.net/what-is/)
