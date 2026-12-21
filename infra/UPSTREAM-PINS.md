# Upstream pin verification record

These immutable image-index digests and scanner references support the PR #8 infrastructure pins. Source metadata was reviewed on 2026-12-21.

| Component | Reference used | Upstream source |
| --- | --- | --- |
| Python runtime | `python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14` | [Docker Hub tag metadata](https://hub.docker.com/v2/repositories/library/python/tags/3.12-slim) |
| PostgreSQL | `postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93` | [Docker Hub tag metadata](https://hub.docker.com/v2/repositories/library/postgres/tags/16-alpine) |
| Caddy | `caddy:2@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7` | [Docker Hub tag metadata](https://hub.docker.com/v2/repositories/library/caddy/tags/2) |
| Trivy Action | `aquasecurity/trivy-action@57a97c7e7821a5776cebc9bb87c984fa69cba8f1` (release `0.35.0`) | [GitHub release](https://api.github.com/repos/aquasecurity/trivy-action/releases/tags/0.35.0) |
| Trivy CLI | `v0.69.3` | [Upstream security incident notice](https://github.com/aquasecurity/trivy/discussions/10425) identifies `v0.69.3` or earlier as not affected and `v0.69.4` / `v0.69.5`–`v0.69.6` as affected. |
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` (`v4`) | [Git reference](https://api.github.com/repos/actions/checkout/git/ref/tags/v4) |
| `actions/setup-python` | `a26af69be951a213d495a4c3e4e4022e16d87065` (`v5`) | [Git reference](https://api.github.com/repos/actions/setup-python/git/ref/tags/v5) |
| `actions/setup-java` | `cf277c60eb25467037889841efdb72551f06f6c3` (`v4`) | [Git reference](https://api.github.com/repos/actions/setup-java/git/ref/tags/v4) |
