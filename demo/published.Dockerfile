# syntax=docker/dockerfile:1
# A published open-approval image, unchanged: the demo runs it when OA_VERSION is set.
ARG OA_VERSION
FROM ghcr.io/homelab-0/open-approval:${OA_VERSION}
