# Security Policy

## Supported Versions

Security fixes are applied to the **current release** only. We encourage all users to run the latest version.

| Version        | Supported |
| -------------- | --------- |
| 2.x (latest)   | ✅        |
| older releases | ❌        |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Use [GitHub Private Vulnerability Reporting](https://github.com/msimerson/mail-dmarc/security/advisories/new) to disclose security issues confidentially. This allows the maintainers to assess and patch the issue before public disclosure. You may also copy the [CPAN Security Group](https://security.metacpan.org/) at cpan-security@security.metacpan.org.

Include as much of the following as possible:

- A description of the vulnerability and its potential impact
- Steps to reproduce or a proof-of-concept
- Affected version(s)
- Any suggested mitigations or patches

## Response Process

1. **Acknowledgement** — We aim to acknowledge reports within **72 hours**.
2. **Assessment** — We will confirm the issue, determine severity, and identify affected versions.
3. **Fix & Release** — A patch release will be prepared and coordinated with the reporter.
4. **Disclosure** — A GitHub Security Advisory (and CVE if applicable) will be published after the fix is available.

We follow [coordinated vulnerability disclosure](https://vuls.cert.org/confluence/display/CVD). Reporters are credited in the advisory unless they prefer otherwise.

## Security Advisories

Published advisories are listed at:
**https://github.com/msimerson/mail-dmarc/security/advisories**

## Threat Model

Mail::DMARC is a Perl library and a set of command line tools. It validates
messages against DMARC policies published in DNS, stores the results, sends
aggregate reports to domain owners, and receives and displays the reports that
others send.

It often runs inside a long-lived process, such as a mail filter, so memory
that one message can leak is a denial of service.

This threat model assumes the operator controls the host, configuration,
database, credentials, and the application that calls the library.

### Data flow

```mermaid
flowchart LR
    dns["DNS<br/>(untrusted)"]
    reporter["Report sender<br/>(untrusted)"]
    recipient["Report recipient<br/>(untrusted)"]
    web["HTTP client<br/>(untrusted)"]
    caller(["Calling application<br/>(trusted)"])
    operator(["Operator<br/>(trusted)"])
    subgraph dmarc["Mail::DMARC — trust boundary"]
        validator["Validator"] --> store[("Report store")]
        receiver["Report parser"] --> store
        store --> sender["Report sender"]
        store --> httpd["dmarc_httpd"]
        httpd --> validator
    end
    caller --> validator
    validator <--> dns
    reporter --> receiver
    sender --> recipient
    web <--> httpd
    operator -.-> dmarc
```

The trust boundary is the process running Mail::DMARC, and its report store.
Data crossing the boundary inbound must be validated before it affects a DMARC
result, the store, or process behavior.

### Assets

- **DMARC results** — a message must not pass, or escape a published policy,
  because of how its sender crafted the message or their DNS records
- **Availability** of the process that validates messages
- **Report store integrity** and the confidentiality of the reports in it
- **Credentials and keys** — database, IMAP, and smarthost passwords, and the
  DKIM key that signs reports
- **Sender reputation** — Mail::DMARC must not be abusable to send reports to
  recipients that have not authorized them

### Entry points

Untrusted data enters through:

- **DNS responses**, chiefly DMARC records. Anyone who owns a domain controls
  the content of its record, and can have it parsed by sending a message
- **Message identifiers** the calling application passes in, such as the From
  domain, SPF and DKIM domains, and envelope addresses
- **Aggregate reports** read by `dmarc_receive` from IMAP, mbox, or files.
  Anyone can email a report, so its MIME structure, compressed attachments, and
  XML are all untrusted
- **HTTP requests** to `dmarc_httpd`
- **SMTP responses** from servers that reports are delivered to

### Mail::DMARC trusts

- The operating system, filesystem, Perl runtime, and local administrators
- Its configuration, including the resolver, database, whitelist, and
  smarthost
- The calling application to supply accurate SPF and DKIM results. Mail::DMARC
  evaluates their alignment; it does not verify signatures or SPF itself
- Its dependencies, as separate projects. Report flaws in them upstream, unless
  the way Mail::DMARC uses them creates a distinct vulnerability

### dmarc_httpd

`dmarc_httpd` has no authentication and listens on all interfaces. Anyone who
can connect can read the stored reports and submit validation requests. Limit
access with a firewall or an authenticating reverse proxy.

### STRIDE summary

In-scope threats are classified using [STRIDE][stride] applied at the trust
boundary shown above. A finding that lets a remote party cause any of the
following under documented or default configuration is generally a
vulnerability.

| Category                   | Example threats at the Mail::DMARC boundary                                                                    |
| -------------------------- | -------------------------------------------------------------------------------------------------------------- |
| **S**poofing               | A crafted From domain or DMARC record that yields a pass, or evades the published policy                       |
| **T**ampering              | SQL injection, or a received report that alters other stored reports                                           |
| **R**epudiation            | Remote input that forges log entries or suppresses the record of a result                                      |
| **I**nformation disclosure | XML external entities that read local files, script injection in the report viewer, credentials in logs or reports |
| **D**enial of service      | Memory leaks, decompression bombs, or excessive DNS queries triggered by a DMARC record or a received report    |
| **E**levation of privilege | Code execution from a DMARC record, a report, or an HTTP request                                               |

[stride]: https://en.wikipedia.org/wiki/STRIDE_model

## Scope

Issues that require control of a trusted element are out of scope, including:

- Vulnerabilities requiring control of the host, Perl runtime, local
  administrator account, database, or configuration
- Incorrect SPF or DKIM results supplied by the calling application
- Access to `dmarc_httpd` that the operator has left exposed, as opposed to a
  request that does more than the documented API allows
- Weakened settings chosen by the operator, such as `SSL_verify_mode = 0`

Issues in applications that use Mail::DMARC, such as SpamAssassin, should be reported to their respective maintainers.
