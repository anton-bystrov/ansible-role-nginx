# Ansible Role: Nginx Backup

An Ansible role that creates time-stamped backups of nginx configuration (and optionally application data) before deployment, with automatic rotation by age and count.

## Features

- Creates compressed tar archives of specified paths before deployment
- Timestamps each backup for easy identification
- Rotates old backups by **age** (e.g., remove backups older than 30 days)
- Rotates old backups by **count** (e.g., keep only the 10 most recent)
- Generates metadata files alongside each archive
- Includes a restore task for rollback scenarios

## Requirements

- Ansible >= 2.10
- Target host must have `tar` available

## Role Variables

### Backup settings

| Variable | Default | Description |
|---|---|---|
| `backup_enabled` | `true` | Enable/disable backup |
| `backup_base_dir` | `/var/backups/deploy` | Root directory for storing backups |
| `backup_paths` | `["/etc/nginx"]` | List of paths to back up |
| `backup_extra_paths` | `[]` | Additional paths to back up |
| `backup_archive_format` | `gz` | Archive compression: `gz` or `bz2` |
| `backup_timestamp_format` | `%Y%m%d_%H%M%S` | Timestamp format for filenames |

### Rotation settings

| Variable | Default | Description |
|---|---|---|
| `backup_rotation_enabled` | `true` | Enable automatic rotation |
| `backup_rotation_keep_count` | `10` | Max backups to keep (0 = unlimited) |
| `backup_rotation_max_age_days` | `30` | Max backup age in days (0 = unlimited) |

### File permissions

| Variable | Default | Description |
|---|---|---|
| `backup_owner` | `root` | Owner of backup files |
| `backup_group` | `root` | Group of backup files |
| `backup_dir_mode` | `0750` | Directory permissions |
| `backup_file_mode` | `0640` | File permissions |

## Usage

### Basic: backup before nginx deployment

```yaml
- hosts: webservers
  roles:
    - role: ansible-role-nginx-backup
    - role: ansible-role-nginx
```

### Custom configuration

```yaml
- hosts: webservers
  roles:
    - role: ansible-role-nginx-backup
      vars:
        backup_paths:
          - /etc/nginx
          - /var/www/html
        backup_rotation_keep_count: 5
        backup_rotation_max_age_days: 14
```

### Restore from a backup

```yaml
- hosts: webservers
  tasks:
    - name: Restore nginx config from backup
      ansible.builtin.include_role:
        name: ansible-role-nginx-backup
        tasks_from: restore.yml
      vars:
        backup_restore_file: /var/backups/deploy/myhost/backup_20260310_120000.tar.gz
```

## Backup Directory Structure

```
/var/backups/deploy/
  └── <hostname>/
      ├── backup_20260308_100000.tar.gz
      ├── backup_20260308_100000.meta.yml
      ├── backup_20260309_120000.tar.gz
      ├── backup_20260309_120000.meta.yml
      └── ...
```

Each `.meta.yml` file contains:
- Timestamp of creation
- Hostname
- List of backed-up paths
- Archive filename

## License

BSD-2-Clause
