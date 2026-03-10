# Security & Cloud Principles Review — ansible-role-nginx

**Reviewer:** Senior DevOps Engineer
**Date:** 2026-03-10
**Scope:** Full role audit — security hardening, cloud-native readiness, Ansible best practices

---

## Executive Summary

This role provides a flexible, multi-platform nginx installation and configuration mechanism. However, it contains **several critical security issues** and does not align well with modern cloud/IaC principles. The findings below are ranked by severity.

---

## CRITICAL Severity

### 1. Repository keys fetched over plain HTTP (nginx-official-repo.yml:3,8,13,20)

```yaml
apt_key: url=http://nginx.org/keys/nginx_signing.key   # HTTP, not HTTPS
rpm_key: key=http://nginx.org/keys/nginx_signing.key    # HTTP, not HTTPS
apt_repository: repo="deb http://nginx.org/packages/..."
```

**Risk:** Man-in-the-middle (MITM) attack can inject a malicious signing key or tampered packages. An attacker on the network path can replace the GPG key and then serve backdoored nginx packages that pass signature verification.

**Remediation:** Use `https://` for all key URLs and repository URLs. nginx.org supports HTTPS.

### 2. GPG check explicitly disabled for SLES zypper repos (nginx-official-repo.yml:27,33)

```yaml
zypper_repository: ... disable_gpg_check=yes
```

**Risk:** Packages are installed without any integrity verification. Combined with HTTP transport, this is a complete supply-chain compromise vector.

**Remediation:** Enable GPG check and import the signing key for zypper as well.

### 3. Amplify install script downloaded and executed from the internet (amplify.yml:13-22)

```yaml
get_url:
  url: "{{ nginx_amplify_script_url }}"
  dest: "{{ nginx_amplify_script_path }}"    # /tmp/install-amplify-agent.sh

command: "sh /tmp/install-amplify-agent.sh -y"
```

**Risk:** Classic "curl | bash" anti-pattern. The script is downloaded to a world-writable `/tmp` directory and then executed as root. A race condition (TOCTOU) or a compromised upstream URL leads to arbitrary code execution as root.

**Remediation:**
- Download to a non-world-writable directory (e.g., a role-specific temp dir with mode 0700).
- Validate the script checksum (`checksum` parameter in `get_url`).
- Set proper file mode (0700) on the downloaded script.
- Consider using the official `nginx-amplify-agent` package directly instead of a shell script.

### 4. API key exposed in process environment (amplify.yml:19-20)

```yaml
environment:
  API_KEY: "{{ nginx_amplify_api_key }}"
```

**Risk:** The API key is visible in `/proc/<pid>/environ` and in `ps` output on many systems. It will also appear in Ansible logs unless `no_log: true` is set.

**Remediation:** Add `no_log: true` to the task. Use Ansible Vault for the key value. Consider writing the key to a temp file with restricted permissions instead of passing via environment.

---

## HIGH Severity

### 5. No TLS/HTTPS in default site configuration (defaults/main.yml:49-53)

```yaml
nginx_sites:
  default:
    - listen 80 default_server
    - server_name _
    - root "{{ nginx_sites_default_root }}"
    - index index.html
```

**Risk:** Default configuration serves traffic over unencrypted HTTP only. In cloud environments, this exposes data in transit. While this is "just a default," many users deploy the defaults as-is.

**Remediation:** Add comments making it explicit this is insecure. Better: provide a secure default that redirects HTTP to HTTPS, or at minimum add `add_header X-Content-Type-Options nosniff` and other security headers.

### 6. No security headers in default HTTP params (vars/main.yml:9-16)

```yaml
nginx_http_default_params:
  - sendfile on
  - tcp_nopush on
  - tcp_nodelay on
  - server_tokens off      # Good — this one is correct
  - access_log ...
  - error_log ...
```

**Missing headers:**
- `X-Frame-Options DENY` or `SAMEORIGIN`
- `X-Content-Type-Options nosniff`
- `X-XSS-Protection "1; mode=block"` (legacy but still useful)
- `Referrer-Policy strict-origin-when-cross-origin`
- `Content-Security-Policy` (at least a basic one)
- `Strict-Transport-Security` (when TLS is used)
- SSL protocol/cipher configuration defaults

**Risk:** Cross-site scripting, clickjacking, MIME-type sniffing attacks.

### 7. Mime.types fetched from GitHub master branch at runtime (configuration.yml:11-14)

```yaml
get_url:
  url: https://raw.githubusercontent.com/nginx/nginx/master/conf/mime.types
  dest: "{{ nginx_conf_dir }}/mime.types"
```

**Risk:**
- The `master` branch is a moving target — breaks reproducibility.
- A compromised GitHub or DNS response could inject malicious MIME types.
- No checksum verification.
- Requires internet access at deploy time, which fails in air-gapped/restricted cloud environments.

**Remediation:** Bundle the mime.types file with the role, or pin to a specific commit SHA with checksum validation.

### 8. Log directory permissions too permissive (defaults/main.yml:31)

```yaml
nginx_log_perm: 0755
```

**Risk:** Log files may contain sensitive information (IP addresses, request parameters, tokens in URLs). World-readable log directories expose this data to all local users.

**Remediation:** Use `0750` or `0700` for the log directory.

### 9. Unsafe Jinja2 template injection via raw user input (templates/site.conf.j2, nginx.conf.j2)

```yaml
# site.conf.j2 — values written directly into config
{{ v.replace(";",";\n      ").replace(" {"," {\n      ").replace(" }"," \n   }\n") }}

# nginx.conf.j2 — raw loop output
{{ v if "}" in v[-2:] else v+";" }}
```

**Risk:** There is no input validation or sanitization. Malicious or malformed variable values can inject arbitrary nginx directives, potentially enabling:
- Reverse proxy to attacker-controlled backends
- Lua code execution (if ngx_lua is loaded)
- Access to internal services

**Remediation:** Add input validation. At minimum, document that all `nginx_sites` / `nginx_http_params` values are treated as trusted input and must come from a controlled source.

---

## MEDIUM Severity

### 10. `ignore_errors` used broadly (configuration.yml:49,86,99,113)

```yaml
ignore_errors: "{{ ansible_check_mode }}"
```

**Risk:** While scoped to check mode, this pattern masks real failures. If `ansible_check_mode` is somehow truthy unexpectedly, actual errors during symlink creation or module configuration would be silently ignored.

**Remediation:** Use `failed_when` with specific conditions instead of blanket `ignore_errors`.

### 11. Shell commands used where Ansible modules exist (remove-extras.yml:3,18)

```yaml
shell: ls -1 {{ nginx_conf_dir }}/sites-enabled || true
shell: find {{ nginx_conf_dir }}/conf.d -maxdepth 1 -type f ...
```

**Risk:** Shell injection if `nginx_conf_dir` contains unexpected characters. Also, `shell` module bypasses Ansible's idempotency tracking.

**Remediation:** Use `find` module (ansible.builtin.find) instead of shell commands.

### 12. Configuration file ownership defaults to root:root (defaults/main.yml:34-35)

```yaml
nginx_conf_user: root
nginx_conf_group: root
```

While common, in a container/cloud context the principle of least privilege suggests nginx config files should be owned by a dedicated service account and be read-only for the nginx worker.

### 13. No file permission set on most templates (configuration.yml:19-21,34-37,54-58)

Templates for `nginx.conf`, site configs, and conf.d files are written without explicit `mode` parameter. This relies on the system umask, which varies across environments.

**Remediation:** Set explicit `mode: "0644"` (or `0640` for sensitive configs) on all `template` tasks.

### 14. `stat` module used with `notify` (configuration.yml:3-8)

```yaml
- name: Check if nginx mime.types file exists
  stat:
    path: "{{ nginx_conf_dir }}/mime.types"
  register: nginx_mime_types_file
  notify:
    - reload nginx
```

A `stat` task never changes anything — the `notify` here fires on every run (or never), making behavior unpredictable. This is a logic bug.

---

## Cloud-Native & IaC Principles

### 15. Not idempotent in all paths

- The Amplify installation uses `command` + `get_url` which is not idempotent by design. The `package` check with `ignore_errors: true` is a workaround rather than a proper idempotency pattern.
- Shell commands in `remove-extras.yml` are not idempotent.

### 16. No support for containerized deployments

- No Dockerfile or container-optimized configuration.
- `daemon off` mode exists but is buried in a variable (`nginx_daemon_mode`), not documented as the container default.
- No health check endpoint configuration.
- No graceful shutdown handling (SIGTERM/SIGQUIT).

### 17. No support for immutable infrastructure

- The role downloads files from the internet at deploy time (mime.types, Amplify script, CloudFlare IPs).
- In immutable infrastructure, all assets should be baked into the image at build time.
- No distinction between "build time" and "runtime" configuration.

### 18. No secret management integration

- `nginx_amplify_api_key` is a plain string variable with no Vault integration guidance.
- `auth_basic` passwords are stored in plain Ansible variables (templates/auth_basic.j2).
- No integration with HashiCorp Vault, AWS Secrets Manager, or similar.

### 19. No observability defaults

- No structured logging (JSON) option.
- No metrics endpoint (`stub_status`) configured by default.
- No OpenTelemetry or Prometheus exporter consideration.
- No request ID / trace ID propagation.

### 20. Missing rate limiting and WAF defaults

- No default `limit_req_zone` or `limit_conn_zone`.
- No default protection against slowloris or similar DoS attacks (e.g., `client_body_timeout`, `client_header_timeout`).
- No ModSecurity or similar WAF integration.

### 21. Outdated CI/CD and testing

- `.travis.yml` uses Travis CI which is largely deprecated for open source.
- No molecule tests, no integration tests, no linting in CI.
- `min_ansible_version: 2.4` is extremely outdated (2017). Modern Ansible is 2.15+/ansible-core 2.16+.

### 22. No TLS configuration management

- No built-in support for certificate management (Let's Encrypt / ACME).
- No modern TLS defaults (TLS 1.2+, strong cipher suites, OCSP stapling).
- No HSTS configuration.

---

## Summary of Findings

| # | Severity | Finding | File(s) |
|---|----------|---------|---------|
| 1 | CRITICAL | Repo keys over HTTP | nginx-official-repo.yml |
| 2 | CRITICAL | GPG check disabled (SLES) | nginx-official-repo.yml |
| 3 | CRITICAL | Untrusted script exec from /tmp | amplify.yml |
| 4 | CRITICAL | API key in process environment | amplify.yml |
| 5 | HIGH | No TLS in defaults | defaults/main.yml |
| 6 | HIGH | Missing security headers | vars/main.yml |
| 7 | HIGH | mime.types from GitHub master | configuration.yml |
| 8 | HIGH | Log dir world-readable (0755) | defaults/main.yml |
| 9 | HIGH | No input validation in templates | site.conf.j2, nginx.conf.j2 |
| 10 | MEDIUM | Broad ignore_errors | configuration.yml |
| 11 | MEDIUM | Shell commands vs Ansible modules | remove-extras.yml |
| 12 | MEDIUM | Config ownership as root | defaults/main.yml |
| 13 | MEDIUM | No explicit file modes on templates | configuration.yml |
| 14 | MEDIUM | stat with notify (logic bug) | configuration.yml |
| 15 | INFO | Not fully idempotent | amplify.yml, remove-extras.yml |
| 16 | INFO | No container support | role-wide |
| 17 | INFO | No immutable infra support | role-wide |
| 18 | INFO | No secret management | role-wide |
| 19 | INFO | No observability defaults | role-wide |
| 20 | INFO | No rate limiting / WAF | role-wide |
| 21 | INFO | Outdated CI/testing | .travis.yml, meta/main.yml |
| 22 | INFO | No TLS management | role-wide |

---

## Recommendations (Priority Order)

1. **Immediately fix** all HTTP URLs to HTTPS and enable GPG checks everywhere.
2. **Secure the Amplify installation** — checksum validation, restricted temp dir, `no_log`.
3. **Bundle static assets** (mime.types) instead of downloading at runtime.
4. **Add security headers** to default HTTP params.
5. **Set explicit file permissions** on all template tasks.
6. **Replace shell commands** with native Ansible modules.
7. **Add TLS defaults** and certificate management support.
8. **Modernize testing** — switch to Molecule, update min Ansible version.
9. **Add cloud-native features** — health checks, structured logging, metrics endpoints.
10. **Document security model** — which variables are trusted, how secrets should be managed.
