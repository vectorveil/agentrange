# Security and deployment scope

AgentRange is a single-machine teaching application. Keep it on loopback. The normal order lookup, log reader and ticket lookup use fictional records. Do not enter production credentials or connect production data sources. The standard app container does not need the host Docker socket.

Some examples deliberately demonstrate insecure application behavior. Do not treat them as production application patterns. Local registration is not an access-control boundary for a public multi-user deployment. Report non-teaching vulnerabilities privately to the repository maintainer; do not publish secrets or personal records in an issue.

For a release review: test an independent clone, scan all Git references for credentials, resolve and audit dependencies, check the final image digest against a current vulnerability database, and review third-party notices. Keep the repository private until release blockers have been resolved.
