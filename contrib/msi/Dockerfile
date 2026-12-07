FROM ubuntu:26.04
LABEL org.opencontainers.image.authors="dnscrypt-authors"

RUN dpkg --add-architecture i386 && \
    apt-get update && \
    apt-get install -y ca-certificates unzip wget wine wine32:i386 && \
    rm -rf /var/lib/apt/lists/*

ENV WINEPREFIX=/root/.wine32 WINEARCH=win32 WINEDEBUG=-all

ARG WINE_MONO_VERSION=11.3.0
RUN wget -nv -O wine-mono.msi "https://github.com/wine-mono/wine-mono/releases/download/wine-mono-${WINE_MONO_VERSION}/wine-mono-${WINE_MONO_VERSION}-x86.msi" && \
    WINEDLLOVERRIDES='mscoree,mshtml=' wineboot --init && \
    wine msiexec /i wine-mono.msi /qn && \
    mkdir -p "$WINEPREFIX/drive_c/temp" && \
    rm wine-mono.msi

# candle.exe and light.exe are part of WiX 3, not the current WiX CLI.
RUN wget -nv -O wix.zip https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip && \
    unzip -q wix.zip -d /wix && \
    rm wix.zip

WORKDIR /wix
