## Install

Download a prebuilt binary from the [releases page](https://github.com/BurntSushi/ripgrep/releases), or:

```sh
wget https://github.com/BurntSushi/ripgrep/releases/download/14.1.0/ripgrep-14.1.0-x86_64-unknown-linux-musl.tar.gz
tar xzf ripgrep-14.1.0-x86_64-unknown-linux-musl.tar.gz
./ripgrep-14.1.0-x86_64-unknown-linux-musl/rg --version
```

On Windows, download `rg.exe` from the release, then run `Unblock-File .\rg.exe` if SmartScreen blocks it.

On macOS, if Gatekeeper refuses the binary, clear the flag with `xattr -d com.apple.quarantine ./rg`.
