# syntax=docker/dockerfile:1
# Independent source-to-image comparison build for Compellio BCBCTI.
# Mirrors the upstream Dockerfile (unchanged between 44f6ecc7 and 0670c345), with base
# images pinned to the digests in the published SLSA v1 statement of image
# sha256:8c486b99d43bd9d27e0ee69d47a02c1eb8b9a6c72e05387f488ae5fb5d00e03d.
# Build context: a clean checkout of the revision under comparison.
FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:222759b391a1aaf241166672c8f99b2d4ada452e7b5319f3c6e8f265a37b5ad4 AS base
RUN mkdir -p /data && chown $APP_UID /data
USER $APP_UID
WORKDIR /app
EXPOSE 8080
EXPOSE 8081
VOLUME /data

FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:e70cdb7f80b0348f5cb85f19a8f670fca061f033d57eed12fa003d58b0e06317 AS build
ARG BUILD_CONFIGURATION=Release
WORKDIR /src
COPY ["BCBCTI.csproj", "./"]
# Proxy CA mounted as a BuildKit secret for restore only; never copied into a layer.
RUN --mount=type=secret,id=proxyca,target=/run/secrets/proxyca SSL_CERT_FILE=/run/secrets/proxyca dotnet restore "BCBCTI.csproj"
COPY . .
WORKDIR "/src/"
RUN --mount=type=secret,id=proxyca,target=/run/secrets/proxyca SSL_CERT_FILE=/run/secrets/proxyca dotnet build "./BCBCTI.csproj" -c $BUILD_CONFIGURATION -o /app/build

FROM build AS publish
ARG BUILD_CONFIGURATION=Release
RUN --mount=type=secret,id=proxyca,target=/run/secrets/proxyca SSL_CERT_FILE=/run/secrets/proxyca dotnet publish "./BCBCTI.csproj" -c $BUILD_CONFIGURATION -o /app/publish /p:UseAppHost=false

FROM base AS final
WORKDIR /app
COPY --from=publish /app/publish .
ENV BCBCTI__Storage__Provider=FileSystem \
    BCBCTI__Storage__FileSystem__BasePath=/data
ENTRYPOINT ["dotnet", "BCBCTI.dll"]
