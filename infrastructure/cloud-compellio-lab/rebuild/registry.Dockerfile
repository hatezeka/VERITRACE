# syntax=docker/dockerfile:1
# Independent source-to-image comparison build for Compellio DCAP.Web (Registry).
# Mirrors upstream Dockerfile at 341ddd7a9b171c89b0411ce63199cb0b41623379, with base
# images pinned to the digests recorded in the published SLSA v1 statement of image
# sha256:3784b77cf3e416f0d289b357ecd01be08916c66d6479be13a7e87927ed2569b7.
# The build context must be a clean checkout of that exact revision.
FROM --platform=linux/amd64 mcr.microsoft.com/dotnet/sdk:8.0-alpine@sha256:4f4992f8f302150e4adb5e78c324731e968493a30c0638985ba29cb42a858cd6 AS build
COPY . /source
WORKDIR /source
ARG CONFIGURATION=Debug
# The proxy CA is mounted as a BuildKit secret for package restore only; it is not
# copied into any image layer. HTTPS_PROXY is a predefined BuildKit build argument.
RUN --mount=type=secret,id=proxyca,target=/run/secrets/proxyca \
    SSL_CERT_FILE=/run/secrets/proxyca dotnet publish -a x64 -c ${CONFIGURATION} --use-current-runtime --self-contained false -o /app

FROM --platform=linux/amd64 mcr.microsoft.com/dotnet/aspnet:8.0-alpine@sha256:862a092806bace0c5219879fdbc42da770ac4975a35499ecadc9ede79a21d244 AS final
WORKDIR /app
COPY --from=build /app .
ENTRYPOINT ["dotnet", "Compellio.DCAP.Web.dll"]
