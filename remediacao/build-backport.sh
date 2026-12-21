#!/bin/bash
# build-backport.sh <fonte> <versao> [DEB_BUILD_PROFILES]
# Recompila um pacote-fonte do Debian 13 (já corrigido) para Debian 12 (bookworm), num chroot limpo,
# isolado dos pacotes do host. Usado quando o scanner aponta CVE que o Debian 12 ainda não corrigiu
# mas o 13 já corrigiu. Rodar como root num host Debian (container sem privilégio não cria chroot).
#   ex.: build-backport.sh libtiff 4.7.2-1
# Saída: /root/build-out/<fonte>/*.deb  — instale só os binários que já estavam instalados,
# teste o programa que usa a biblioteca e registre a versão em CORRIGIDO_LOCAL (dashboards).
set -euo pipefail
SRC=${1:?pacote-fonte}; VER=${2:?versao}; PROF=${3:-}
R=/var/tmp/bookworm-build
if [ ! -x $R/usr/bin/dpkg-buildpackage ]; then
  /usr/sbin/debootstrap --variant=buildd bookworm $R http://deb.debian.org/debian
  cat > $R/etc/apt/sources.list <<'LISTA'
deb http://deb.debian.org/debian bookworm main
deb http://deb.debian.org/debian bookworm-updates main
deb http://security.debian.org/debian-security bookworm-security main
deb http://deb.debian.org/debian bookworm-backports main
LISTA
  chroot $R apt-get update -q
  chroot $R apt-get install -y -q devscripts equivs fakeroot
fi
V=${VER#*:}                                    # tira o epoch ("1:2.3-4" -> "2.3-4") para montar o nome do .dsc
L=${SRC:0:1}; [[ $SRC == lib* ]] && L=${SRC:0:4}   # subpasta do pool (ex.: "t", "libt")
mount --bind /proc $R/proc 2>/dev/null || true
trap 'umount $R/proc 2>/dev/null || true' EXIT
chroot $R sh -c "set -e; mkdir -p /b/$SRC && cd /b/$SRC && rm -rf ./* && \
  (dget -u -q https://security.debian.org/debian-security/pool/updates/main/$L/$SRC/${SRC}_$V.dsc || \
   dget -u -q https://deb.debian.org/debian/pool/main/$L/$SRC/${SRC}_$V.dsc) && \
  cd \$(find . -maxdepth 1 -mindepth 1 -type d | head -1) && \
  DEB_BUILD_PROFILES='$PROF' mk-build-deps -i -r -t 'apt-get -y -q --no-install-recommends' debian/control && \
  DEB_BUILD_PROFILES='$PROF' DEB_BUILD_OPTIONS='nocheck parallel=$(nproc)' dpkg-buildpackage -b -uc -us -nc 2>&1 | tail -20"
mkdir -p /root/build-out/$SRC && cp $R/b/$SRC/*.deb /root/build-out/$SRC/ && ls /root/build-out/$SRC/
