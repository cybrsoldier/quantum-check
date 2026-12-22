# The image holds the program of a release and nothing else: no shell, no system.
# scripts/packages.sh puts the downloads of a release in image/ first.
FROM scratch
ARG TARGETARCH
COPY image/${TARGETARCH}/ /
# The list of servers for AI coding tools reads this name to see that the image is ours.
LABEL io.modelcontextprotocol.server.name="io.github.cybrsoldier/quantum-check"
WORKDIR /src
ENTRYPOINT ["/quantum-check"]
CMD ["--help"]
