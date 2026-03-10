# Security & Cloud Principles Review: ansible-role-nginx

**Reviewer**: Senior DevOps Engineer
**Date**: 2026-03-10
**Repository**: jdauphant/ansible-role-nginx
**Scope**: Full security audit and cloud-readiness assessment

---

## Executive Summary

This Ansible role for nginx installation and configuration has several **critical and high-severity security issues** that make it unsuitable for production cloud environments without significant remediation. The role was last meaningfully updated circa 2019 and shows its age in terms of modern security practices, cloud-native patterns, and Ansible best practices.

**Risk Rating: HIGH**

---

## 1. CRITICAL Security Findings

### 1.1 HTTP Used for Package Repository Keys and Sources (CRITICAL)

**Files**: `tasks/nginx-official-repo.yml:3-4`, `tasks/nginx-official-repo.yml:7-8`, `tasks/nginx-official-repo.yml:19`

```yaml
# Line 3-4 — APT key fetched over plain HTTP
apt_key: url=http://nginx.org/keys/nginx_signing.key

# Line 7-8 — APT repo defined over plain HTTP
apt_repository: repo="deb http://nginx.org/packages/..."

# Line 19 — RPM key fetched over plain HTTP
rpm_key: key=http://nginx.org/keys/nginx_signing.key
```

**Impact**: Man-in-the-middle (MITM) attacks can inject malicious signing keys or redirect to a rogue repository, leading to installation of compromised nginx binaries. This is a **supply chain attack vector**.

**Remediation**: Change all `http://` URLs to `https://` for nginx.org. nginx.org supports HTTPS.

---

### 1.2 GPG Check Disabled for Zypper Repository (CRITICAL)

**File**: `tasks/nginx-official-repo.yml:27-28`

```yaml
zypper_repository: repo="http://nginx.org/packages/sles/12" name="nginx" disable_gpg_check=yes
```

**Impact**: Packages installed from this repository are **not cryptographically verified**. Combined with HTTP transport (1.1), this allows trivial package substitution attacks.

**Remediation**: Enable GPG checking and import the nginx signing key for zypper. Use HTTPS transport.

---

### 1.3 Remote Script Execution from GitHub (Amplify Agent) (CRITICAL)

**File**: `tasks/amplify.yml:13-21`

```yaml
- name: Download Amplify Agent script
  get_url:
    url: "{{ nginx_amplify_script_url }}"
    dest: "{{ nginx_amplify_script_path }}"

- name: Run Amplify Agent install.sh script
  command: "sh /tmp/install-amplify-agent.sh -y"
```

Default URL (`defaults/main.yml:84`):
```yaml
nginx_amplify_script_url: "https://github.com/nginxinc/nginx-amplify-agent/raw/master/packages/install.sh"
```

**Impact**: This downloads and executes an arbitrary shell script from GitHub with root privileges. The script content can change at any time (references `master` branch). If the GitHub repo is compromised or if a MITM attack occurs, arbitrary code runs as root. The script is stored in `/tmp/` which is world-writable.

**Remediation**:
- Pin to a specific commit hash or tag, not `master`
- Verify the script's checksum (`checksum` parameter in `get_url`)
- Download to a non-world-writable directory with restrictive permissions
- Consider using the package manager to install the amplify agent instead

---

### 1.4 Plaintext Credentials in auth_basic Files (HIGH)

**File**: `templates/auth_basic.j2`, `test/example-vars.yml:83-86`

```yaml
nginx_auth_basic_files:
  demo:
    - foo:$apr1$mEJqnFmy$zioG2q1iDWvRxbHuNepIh0  # foo:demo
    - bar:$apr1$H2GihkSo$PwBeV8cVWFFQlnAJtvVCQ.  # bar:demo
```

**Impact**: Password hashes are stored in plain YAML variables, likely committed to version control. The `$apr1$` (MD5-based) hash algorithm is considered **weak** and vulnerable to brute-force attacks. No guidance is provided for using Ansible Vault or external secret stores.

**Remediation**:
- Document that `nginx_auth_basic_files` values MUST be encrypted with Ansible Vault or retrieved from a secrets manager (HashiCorp Vault, AWS Secrets Manager, etc.)
- Use bcrypt (`$2y$`) instead of MD5-based apr1 hashes
- Remove example plaintext credentials from test files or mark them clearly as non-production

---

### 1.5 Mime.types Downloaded from GitHub at Runtime (HIGH)

**File**: `tasks/configuration.yml:10-14`

```yaml
- name: Ensure mime.types file exists if it was missing
  get_url:
    url: https://raw.githubusercontent.com/nginx/nginx/master/conf/mime.types
    dest: "{{ nginx_conf_dir }}/mime.types"
  when: not nginx_mime_types_file.stat.exists|bool
```

**Impact**: Downloads a configuration file from a `master` branch reference at deploy time. The content is unverified. If the nginx GitHub repo is compromised, a malicious mime.types could be deployed. This also creates a **runtime dependency on external internet access**, which is unreliable in air-gapped or restricted cloud environments.

**Remediation**:
- Bundle the mime.types file within the role itself
- If downloading, pin to a specific commit and verify checksum
- Add a fallback for air-gapped environments

---

## 2. HIGH Security Findings

### 2.1 No TLS/SSL Security Defaults (HIGH)

The role provides **zero TLS/SSL configuration defaults**. The default site listens on port 80 only:

```yaml
# defaults/main.yml:49-53
nginx_sites:
  default:
    - listen 80 default_server
    - server_name _
    - root "{{ nginx_sites_default_root }}"
    - index index.html
```

**Impact**: Deployments default to unencrypted HTTP. No guidance, templates, or helpers exist for:
- TLS certificate management
- SSL protocol/cipher configuration
- HSTS headers
- OCSP stapling
- HTTP-to-HTTPS redirects

**Remediation**: Provide secure TLS defaults including:
- Modern cipher suites (TLSv1.2+ only)
- HSTS header configuration
- Example/default HTTPS site configuration
- Integration points for cert-manager, Let's Encrypt, or cloud-managed certificates

---

### 2.2 Missing Security Headers (HIGH)

The role does not set any security headers by default in `nginx_http_default_params`:

```yaml
# vars/main.yml:9-15
nginx_http_default_params:
  - sendfile on
  - tcp_nopush on
  - tcp_nodelay on
  - server_tokens off       # Good: only security header present
  - access_log ...
  - error_log ...
```

**Missing headers**:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY` (or `SAMEORIGIN`)
- `X-XSS-Protection: 0` (legacy, but still useful)
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Content-Security-Policy`
- `Permissions-Policy`

**Positive note**: `server_tokens off` is already set, which hides the nginx version. This is good.

---

### 2.3 Log Directory Permissions Too Broad (MEDIUM)

**File**: `defaults/main.yml:31`

```yaml
nginx_log_perm: 0755
```

**Impact**: Log files in `/var/log/nginx/` are world-readable by default. Access logs may contain sensitive information (IP addresses, query parameters, auth tokens in URLs).

**Remediation**: Set `nginx_log_perm: 0750` to restrict log access to the owner and group only.

---

### 2.4 Configuration Directories World-Readable (MEDIUM)

**File**: `defaults/main.yml:36`

```yaml
nginx_dir_perm: 0755
```

**Impact**: Configuration directories including `auth_basic/` (which contains password hashes) are world-readable.

**Remediation**: Set `nginx_dir_perm: 0750` for sensitive directories, especially `auth_basic/`.

---

### 2.5 No Rate Limiting or Connection Limiting Defaults (MEDIUM)

The role provides no defaults for:
- `limit_req_zone` / `limit_req` (request rate limiting)
- `limit_conn_zone` / `limit_conn` (connection limiting)
- `client_max_body_size` (request body size limiting)
- `client_body_timeout` / `client_header_timeout`

**Impact**: Deployed nginx instances are vulnerable to slowloris attacks, large-body DoS, and brute-force attempts.

---

### 2.6 Deprecated `apt_key` Module Usage (MEDIUM)

**File**: `tasks/nginx-official-repo.yml:3`

```yaml
apt_key: url=http://nginx.org/keys/nginx_signing.key
```

The `apt_key` module is **deprecated** in modern Ansible and in modern Debian/Ubuntu. Keys should be placed in `/etc/apt/keyrings/` or `/usr/share/keyrings/` and referenced in the repo definition with `signed-by`.

---

## 3. Cloud Principles Violations

### 3.1 No Infrastructure-as-Code Immutability Support (HIGH)

The role is designed for mutable infrastructure (modify servers in-place). For cloud-native deployments:

- No support for building container images (Docker/OCI)
- No `daemon off;` by default for container use (available via `nginx_daemon_mode` but defaults to `"on"`)
- No health check endpoint configuration
- No readiness/liveness probe support
- No graceful shutdown handling for container orchestrators

**Remediation**: Add container-ready defaults or a separate variable profile for container deployments with `daemon off`, stdout/stderr logging, and health check endpoints.

---

### 3.2 No 12-Factor App Compliance (HIGH)

- **Logs**: Nginx logs to files by default instead of stdout/stderr. Cloud platforms (Kubernetes, ECS, Cloud Run) expect logs on stdout/stderr for aggregation.
- **Config**: Configuration is baked at deploy-time via templates rather than supporting environment variable substitution at runtime.
- **Port binding**: Hardcoded port 80 default. Cloud platforms often require dynamic port binding.

**Remediation**: Provide options to log to stdout/stderr (`access_log /dev/stdout`, `error_log /dev/stderr`) and support environment variable-based configuration.

---

### 3.3 No Dynamic Configuration or Service Discovery (MEDIUM)

- No integration with service discovery (Consul, etcd, cloud DNS)
- No support for dynamic upstream configuration
- No consul-template or confd integration patterns
- Static upstream definitions only

---

### 3.4 No Observability Stack Integration (MEDIUM)

- No Prometheus metrics endpoint (`stub_status` or nginx-prometheus-exporter)
- No OpenTelemetry support
- No structured/JSON logging format option
- The Amplify integration is deprecated (NGINX Amplify reached end-of-life)

**Remediation**: Add optional Prometheus `stub_status` endpoint and JSON log format configuration.

---

### 3.5 No Auto-Scaling or High-Availability Patterns (LOW)

- No support for shared session storage (for sticky sessions across instances)
- No guidance on load balancer health checks
- No connection draining configuration for rolling deployments

---

## 4. Ansible Best Practices Violations

### 4.1 Outdated Ansible Syntax and Deprecated Features (HIGH)

| Issue | Location | Impact |
|-------|----------|--------|
| `apt_key` module deprecated | `nginx-official-repo.yml:3` | Will break on newer Ansible versions |
| `include_vars` with `with_first_found` deprecated pattern | `main.yml:4-8` | May break in Ansible 2.16+ |
| Key=value shorthand syntax | Multiple task files | Against ansible-lint rules, hard to read |
| `ignore_errors: true` used broadly | `amplify.yml:6`, `configuration.yml` | Masks real failures |
| Python 2.7 in CI | `.travis.yml:3` | Python 2 is EOL since Jan 2020 |
| Travis CI | `.travis.yml` | Travis CI is effectively defunct; migrate to GitHub Actions |
| `always_run` / `check_mode: no` patterns | `handlers/main.yml:21` | Outdated patterns |
| Vagrant box `ubuntu/trusty64` | `Vagrantfile` | Ubuntu 14.04 is EOL |

### 4.2 No Molecule Testing Framework (MEDIUM)

The role uses a custom test playbook and Travis CI instead of the standard Molecule testing framework. This means:
- No multi-platform testing
- No idempotency verification framework
- No linting integration
- Cannot test against containers easily

### 4.3 Missing `no_log: true` on Sensitive Tasks (HIGH)

**File**: `tasks/configuration.yml:26-30`

```yaml
- name: Ensure auth_basic files created
  template:
    src: auth_basic.j2
    dest: "{{ nginx_conf_dir }}/auth_basic/{{ item.key }}"
    mode: 0750
    group: "{{ nginx_group }}"
  with_dict: "{{ nginx_auth_basic_files }}"
```

And in `tasks/amplify.yml:18-20`:
```yaml
- name: Run Amplify Agent install.sh script
  command: "sh /tmp/install-amplify-agent.sh -y"
  environment:
    API_KEY: "{{ nginx_amplify_api_key }}"
```

**Impact**: Password hashes and API keys are exposed in Ansible's console output and logs during playbook runs.

**Remediation**: Add `no_log: true` to tasks handling credentials.

### 4.4 No Input Validation (MEDIUM)

The role performs no validation on user-supplied variables. Malformed inputs to variables like `nginx_sites`, `nginx_configs`, or `nginx_http_params` could result in broken or insecure nginx configurations being deployed without warning.

**Remediation**: Add `assert` tasks to validate critical inputs before applying configurations.

---

## 5. Positive Findings

Despite the issues above, the role does some things well:

| Finding | Location | Rating |
|---------|----------|--------|
| `server_tokens off` set by default | `vars/main.yml:13` | GOOD |
| Config syntax validation before restart/reload | `handlers/main.yml:17-18` | GOOD |
| Modular task structure with clear separation | `tasks/` | GOOD |
| Support for `nginx_keep_only_specified` mode | `tasks/remove-extras.yml` | GOOD |
| Configurable file ownership and permissions | `defaults/main.yml` | GOOD |
| SELinux support included | `tasks/selinux.yml` | GOOD |
| Handler chaining (check → restart) | `handlers/main.yml` | GOOD |
| CloudFlare real-IP integration | `tasks/cloudflare_configuration.yml` | GOOD |

---

## 6. Remediation Priority Matrix

| Priority | Finding | Effort | Impact |
|----------|---------|--------|--------|
| P0 | Switch HTTP → HTTPS for repo keys/sources | Low | Critical |
| P0 | Enable GPG check on zypper repos | Low | Critical |
| P0 | Fix Amplify remote script execution | Medium | Critical |
| P0 | Add `no_log: true` to sensitive tasks | Low | High |
| P1 | Add TLS/SSL configuration defaults | Medium | High |
| P1 | Add security headers defaults | Low | High |
| P1 | Fix log/directory permissions | Low | Medium |
| P1 | Pin external downloads to checksums | Medium | High |
| P2 | Migrate to GitHub Actions CI | Medium | Medium |
| P2 | Add Molecule testing | High | Medium |
| P2 | Add container/cloud-native mode | High | High |
| P2 | Add stdout/stderr logging option | Low | Medium |
| P3 | Add Prometheus metrics support | Medium | Low |
| P3 | Add input validation with asserts | Medium | Medium |
| P3 | Modernize Ansible syntax | Medium | Low |

---

## 7. Conclusion

This role has **5 critical**, **6 high**, and **5 medium** severity findings. The most urgent issues are the **use of unencrypted HTTP for package signing keys** and the **remote script execution pattern** in the Amplify installation, both of which represent supply chain attack vectors.

For cloud deployments, the role lacks fundamental cloud-native patterns: container support, stdout logging, health checks, dynamic configuration, and observability. It is architecturally designed for traditional VM-based infrastructure management.

**Recommendation**: This role should **not be used in production** without addressing at minimum all P0 and P1 findings. For greenfield cloud projects, consider the official [nginxinc/ansible-role-nginx](https://github.com/nginxinc/ansible-role-nginx) role maintained by NGINX/F5, which is actively maintained and follows modern security practices.

---

*Review conducted against commit `da5913d` (master branch)*
