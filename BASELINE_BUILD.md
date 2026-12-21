# ARTEX v0.3.36 候选副本基线构建记录

- 时间：2026-12-11 17:2x CST（VM 替换后重装）
- 副本：/home/hatch/workspace/artex-improve/，git main HEAD 323af4e，921 tracked 文件
- Go：1.26.10，装在 /usr/local/go（VM 替换会抹掉，重装：curl go.dev/dl/go1.26.10.linux-amd64.tar.gz → sudo tar -C /usr/local -xzf）
- opencode：v2.4.2（同日重装）
- 基线：`go build ./...` **EXIT 0，全绿**（2026-12-11 17:2x）
- 构建必须用的环境变量（否则会失败）：
  - `PATH=/usr/local/go/bin:$PATH`
  - `XDG_CONFIG_HOME=/tmp/xdg GOTELEMETRY=off`（telemetry mmap 在 home 配额盘上会 SIGBUS）
  - `GOCACHE=/var/tmp/gocache GOMODCACHE=/var/tmp/gomodcache GOPATH=/var/tmp/gopath`（默认 ~/go/pkg/mod 会报 disk quota exceeded；/tmp tmpfs 只有 512M，不够）
  - `GOTMPDIR=/var/tmp/gotmp TMPDIR=/var/tmp/gotmp`（第一次构建在链接 cmd/artex 时报 no space left on device：linker 把输出文件映射在 /tmp tmpfs 上，空间不够；改到 /var/tmp 后一次通过）
  - `GOFLAGS=-mod=mod`
- 模块缓存：/var/tmp/gomodcache 约 628M（VM 替换会抹掉，需重新下载）
