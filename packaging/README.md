# Linux packages

Pushing a tag such as `v0.3.0` starts `.github/workflows/release.yml`. The workflow
builds and publishes:

- an x86-64 AppImage
- a `.deb` package
- a `.rpm` package
- an Arch Linux `.pkg.tar.zst`

One binary cannot cover every distribution. The package formats above cover the
main package ecosystems; AppImage gives the app to distributions that do not
use those package databases.

## Direct package installation

### Arch / Manjaro / EndeavourOS

Install the release package directly:

```sh
sudo pacman -U ./syssweeper-<version>-1-x86_64.pkg.tar.zst
```

To maintain an Arch repository, host the package plus `repo.db.tar.gz` on a
stable HTTPS site, then add:

```text
[syssweeper]
SigLevel = Required DatabaseOptional
Server = https://<your-host>/arch/x86_64
```

Rebuild the database after every release:

```sh
repo-add syssweeper.db.tar.gz syssweeper-*.pkg.tar.zst
```

The package can then be installed with `sudo pacman -S syssweeper`.

### Debian / Ubuntu

Install the downloaded package:

```sh
sudo apt install ./syssweeper_<version>_amd64.deb
```

For a real `apt` repository, publish signed `Packages.gz` metadata and the `.deb`
files behind HTTPS, add a Release file signed with GPG, and provide a repository
source such as:

```text
deb [signed-by=/usr/share/keyrings/syssweeper.gpg] https://<your-host>/apt stable main
```

Do not use the GitHub Release `.deb` directly as a persistent package index.

### Fedora / openSUSE

Install the downloaded RPM with the distribution package manager:

```sh
sudo dnf install ./syssweeper-<version>-1.x86_64.rpm
```

For Fedora, submit to COPR or a Fedora package review. For openSUSE, submit to
the Build Service or an OBS home project. Those repositories generate and sign
native metadata for their distributions.

### Other Linux distributions

Run the AppImage:

```sh
chmod +x SysSweeper-v*.AppImage
./SysSweeper-v*.AppImage
```

AppImage packages include the application and Qt runtime components they need,
but kernel and libc compatibility still apply.

## Publishing to AUR

Copy `packaging/PKGBUILD` into an AUR repository, set the exact `pkgver`, replace
the `sha256sums=('SKIP')` entry with the release archive SHA-256, run
`makepkg --printsrcinfo > .SRCINFO`, commit and push it to the AUR.
