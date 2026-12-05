# Copyright 2026 The OpenSandbox Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

FROM golang:1.26.11-bookworm AS build
ARG GOFLAGS="" LDFLAGS="" CGO_ENABLED=0 GOPROXY=""
WORKDIR /src
COPY go.mod go.sum ./
RUN if [ -n "${GOPROXY}" ]; then export GOPROXY; fi; go mod download
COPY cmd/ ./cmd/
COPY pkg/ ./pkg/
RUN if [ -n "${GOFLAGS}" ]; then export GOFLAGS; fi; CGO_ENABLED="${CGO_ENABLED}" go build -trimpath -buildvcs=false -ldflags="${LDFLAGS} -buildid= -B none" -o /out/workspace-publisher ./cmd/workspace-publisher

FROM debian:bookworm-slim
ARG APT_MIRROR=""
RUN if [ -n "${APT_MIRROR}" ]; then set --; for s in /etc/apt/sources.list /etc/apt/sources.list.d/*.sources; do [ -f "$s" ] && set -- "$@" "$s"; done; [ "$#" -gt 0 ] || { echo "APT_MIRROR requires APT source files" >&2; exit 1; }; sed -E -i "s#(deb|security)\.debian\.org#${APT_MIRROR}#g" "$@"; fi \
    && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl iproute2 iptables nfs-kernel-server \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /var/lib/nfs /var/lib/opensandbox/workspace /pvc
COPY --from=build /out/workspace-publisher /usr/local/bin/workspace-publisher
ENTRYPOINT ["/usr/local/bin/workspace-publisher"]
