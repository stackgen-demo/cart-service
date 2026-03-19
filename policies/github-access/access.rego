package github.access

import future.keywords.if
import future.keywords.in

# ─────────────────────────────────────────────
# Default: deny access unless explicitly allowed
# ─────────────────────────────────────────────
default allow := false
default max_permission := "none"

# ─────────────────────────────────────────────
# POLICY 1: Deny all access to "catalog" repos
# ─────────────────────────────────────────────
deny if {
    contains(lower(input.repo_name), "catalog")
}

# ─────────────────────────────────────────────
# POLICY 2: Read-only for "prod" / "production" repos
# ─────────────────────────────────────────────
max_permission := "read" if {
    not deny
    repo := lower(input.repo_name)
    contains(repo, "prod")
}

max_permission := "read" if {
    not deny
    repo := lower(input.repo_name)
    contains(repo, "production")
}

# ─────────────────────────────────────────────
# POLICY 3: Read-only for "archive-" prefixed repos
# ─────────────────────────────────────────────
max_permission := "read" if {
    not deny
    startswith(lower(input.repo_name), "archive-")
}

# ─────────────────────────────────────────────
# Default: write access allowed for other repos
# ─────────────────────────────────────────────
max_permission := "write" if {
    not deny
    repo := lower(input.repo_name)
    not contains(repo, "prod")
    not contains(repo, "production")
    not startswith(repo, "archive-")
}

# ─────────────────────────────────────────────
# Final allow rule: permitted if not denied and
# requested permission is within max_permission
# ─────────────────────────────────────────────
allow if {
    not deny
    permission_ok
}

permission_ok if {
    input.requested_permission == "read"
}

permission_ok if {
    input.requested_permission == "write"
    max_permission == "write"
}
