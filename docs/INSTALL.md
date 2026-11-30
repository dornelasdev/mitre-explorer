# Install A Prebuilt Binary

If the version you want includes binary archives on the
[GitHub Releases page](https://github.com/dornelasdev/mitre-explorer/releases),
you can run the explorer without installing Go. Older releases may only have
source archives; in that case, see the [source quick start](../README.md#run-from-source).

## Choose The Archive

Run `uname -s` and `uname -m` to check your OS and CPU:

| OS | CPU reported by `uname -m` | Archive suffix |
| --- | --- | --- |
| macOS (`Darwin`) | `arm64` (Apple Silicon) | `darwin-arm64.tar.gz` |
| macOS (`Darwin`) | `x86_64` (Intel) | `darwin-amd64.tar.gz` |
| Linux | `aarch64` or `arm64` | `linux-arm64.tar.gz` |
| Linux | `x86_64` | `linux-amd64.tar.gz` |

Download your archive and the `SHA256SUMS` file from the same release into a
folder. From that folder, set `archive` to the downloaded filename:

```sh
archive=mitre-explorer-VERSION-darwin-arm64.tar.gz  # Replace VERSION and platform.
grep -F "  $archive" SHA256SUMS | shasum -a 256 -c
```

On Linux, you can use `sha256sum -c` in place of `shasum -a 256 -c`. The check
should print your archive name followed by `OK`. If it fails, do not extract or run
the binary.

## Extract And Run

```sh
mkdir explorer
tar -xzf "$archive" -C explorer
cd explorer
./mitre-explorer help
./mitre-explorer update
```

The archive contains only the executable. The first update requires a network
connection to download the default Enterprise dataset and build a cache. For
Mobile or ICS, use `./mitre-explorer update --matrix mobile` or
`./mitre-explorer update --matrix ics`.

Run subsequent commands from the same folder so the explorer can find its local
`data/` directory. Searches and browsing use that cache offline:

```sh
./mitre-explorer status
./mitre-explorer tui
```

Built-in help and recovery messages use the command you used to launch the
explorer. In the [command guide](COMMANDS.md), replace `go run .` with
`./mitre-explorer` when using the binary.
