#! /bin/sh

set -e

PACKAGE_VERSION="$1"

cd dnscrypt-proxy || exit 1

msi_version=$PACKAGE_VERSION
case "$PACKAGE_VERSION" in
  dev-*) msi_version=$(go run -mod=vendor . -version) ;;
esac

sudo dpkg --add-architecture i386
sudo apt-get update
sudo apt-get install -y ca-certificates unzip wget wine wine32:i386

export WINEPREFIX="$HOME"/.wine32
export WINEARCH=win32
export WINEDEBUG=-all

WINE_MONO_VERSION=11.3.0
wget -nv -O wine-mono.msi "https://github.com/wine-mono/wine-mono/releases/download/wine-mono-${WINE_MONO_VERSION}/wine-mono-${WINE_MONO_VERSION}-x86.msi"
WINEDLLOVERRIDES='mscoree,mshtml=' wineboot --init
wine msiexec /i wine-mono.msi /qn
rm wine-mono.msi

mkdir -p "$WINEPREFIX/drive_c/temp"
# Keep WiX 3 for candle.exe, light.exe and the WiX 3 schema.
wget -nv -O wix.zip https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip

unzip wix.zip -d "$HOME"/wix
rm -f wix.zip

builddir=$(pwd)
srcdir=$(
  cd ..
  pwd
)

cd "$HOME"/wix || exit

ln -s "$builddir" "$HOME"/wix/build
ln -s "$srcdir"/contrib/msi "$HOME"/wix/wixproj
echo "builddir: $builddir"

# build the msi's
#################
for arch in x64 x86; do
  binpath="win32"
  if [ "$arch" = "x64" ]; then
    binpath="win64"
  fi

  echo $arch

  wine candle.exe -dVersion="$msi_version" -dPlatform=$arch -dPath=build\\$binpath -arch $arch wixproj\\dnscrypt.wxs -out build\\dnscrypt-$arch.wixobj
  wine light.exe -out build\\dnscrypt-proxy-$arch-"$PACKAGE_VERSION".msi build\\dnscrypt-$arch.wixobj -sval
done

cd "$builddir" || exit
