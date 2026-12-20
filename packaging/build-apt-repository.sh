#!/usr/bin/bash
set -euo pipefail

deb_dir="${1:?DEB directory required}"
output_dir="${2:?output directory required}"
key_id="${3:?GPG key ID required}"
passphrase="${4:-}"

pool_dir="$output_dir/pool/main/s/syssweeper"
dists_dir="$output_dir/dists/stable"
binary_dir="$dists_dir/main/binary-amd64"

rm -rf "$output_dir/dists" "$output_dir/pool"
mkdir -p "$pool_dir" "$binary_dir"

find "$deb_dir" -maxdepth 1 -type f -name '*.deb' -exec cp {} "$pool_dir/" \;
test -n "$(find "$pool_dir" -maxdepth 1 -type f -name '*.deb' -print -quit)"

(
	cd "$output_dir"
	dpkg-scanpackages --arch amd64 pool /dev/null
) > "$binary_dir/Packages"
gzip -n -9 -c "$binary_dir/Packages" > "$binary_dir/Packages.gz"

apt-ftparchive \
	-o APT::FTPArchive::Release::Origin="SysSweeper" \
	-o APT::FTPArchive::Release::Label="SysSweeper" \
	-o APT::FTPArchive::Release::Suite="stable" \
	-o APT::FTPArchive::Release::Codename="stable" \
	-o APT::FTPArchive::Release::Architectures="amd64" \
	-o APT::FTPArchive::Release::Components="main" \
	-o APT::FTPArchive::Release::Description="SysSweeper Debian repository" \
	release "$dists_dir" > "$dists_dir/Release"

gpg_args=(--batch --yes --pinentry-mode loopback)
if [[ -n "$passphrase" ]]; then
	gpg_args+=(--passphrase "$passphrase")
fi

gpg "${gpg_args[@]}" --local-user "$key_id" --armor \
	--detach-sign --output "$dists_dir/Release.gpg" "$dists_dir/Release"
gpg "${gpg_args[@]}" --local-user "$key_id" --armor \
	--clearsign --output "$dists_dir/InRelease" "$dists_dir/Release"

touch "$output_dir/.nojekyll"
