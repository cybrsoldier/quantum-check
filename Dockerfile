# The image holds the program of a release and nothing else: no shell, no system.
# scripts/packages.sh puts the downloads of a release in image/ first.
FROM scratch
ARG TARGETARCH
COPY image/${TARGETARCH}/ /
WORKDIR /src
ENTRYPOINT ["/quantum-check"]
CMD ["--help"]
