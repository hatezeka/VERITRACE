# Qualification runner handoff

Base `80a13137bbae9758529c52d7dc63aed63afb77c2`. Preserve the scripts used to archive the final backend, defensive F04 and reference checks on the local Windows-to-WSL fixture.

The scripts ran in the original isolated WSL environment. This branch has no clean-host portability qualification. In Cloud, obtain the pinned support manifests and wheels, provide a new disposable Linux fixture, and reproduce the archived test scopes without using native retained services.
