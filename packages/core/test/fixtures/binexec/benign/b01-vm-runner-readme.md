# boxlet

A small runner that starts lightweight virtual machines from a single binary.

## Getting it

### Release archive (macOS and Linux)

Grab an archive from the [releases page](https://github.com/example-labs/boxlet/releases). The snippet below picks the newest tag; set `PLATFORM` to `macos-arm64`, `macos-arm64-gpu` (adds the optional GPU extension), `linux-x64`, or `linux-arm64`.

```sh
TAG=$(curl -fsSL https://api.github.com/repos/example-labs/boxlet/releases/latest | sed -n 's/.*"tag_name": "\([^"]*\)".*/\1/p')
PLATFORM=macos-arm64
PKG="boxlet-${TAG}-${PLATFORM}.tar.gz"
curl -fsSLO "https://github.com/example-labs/boxlet/releases/download/${TAG}/${PKG}"
tar -xzf "${PKG}"
mv "boxlet-${TAG}-${PLATFORM}/boxlet" ./boxlet
xattr -d com.apple.quarantine ./boxlet 2>/dev/null || true
./boxlet --version
```

### Release archive (Windows, PowerShell)

On an ARM64 machine use `win-arm64` instead of `win-x64`.

```powershell
$Tag = (Invoke-RestMethod https://api.github.com/repos/example-labs/boxlet/releases/latest).tag_name
$Platform = "win-x64"
$Pkg = "boxlet-$Tag-$Platform.zip"
Invoke-WebRequest "https://github.com/example-labs/boxlet/releases/download/$Tag/$Pkg" -OutFile $Pkg
Expand-Archive -Path $Pkg -DestinationPath . -Force
Unblock-File ".\boxlet-$Tag-$Platform\boxlet.exe"
.\boxlet-$Tag-$Platform\boxlet.exe --version
```

### From source with Go

You need a recent Go toolchain (1.24 or later).

```sh
CGO_ENABLED=0 go install example.dev/boxlet/cmd/boxlet@latest
```

> [!NOTE]
> A binary you build yourself on macOS has to be signed with the bundled entitlements before it may use the hypervisor:
> `curl -fsSLO https://raw.githubusercontent.com/example-labs/boxlet/main/vm.entitlements && codesign --sign - --entitlements vm.entitlements --force "$(go env GOPATH)/bin/boxlet"`

### What each platform needs

| Platform | Notes |
| :--- | :--- |
| **macOS** (`arm64`) | Apple Silicon only. Downloaded binaries carry the quarantine flag; remove it with `xattr -d com.apple.quarantine ./boxlet`. |
| **Windows** (`x64`, `arm64`) | Windows 10 21H2 or newer. Turn on the hypervisor platform (`Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All`), reboot, and run `Unblock-File` on the download. |
| **Linux** (`x64`, `arm64`) | Runs as a normal user; no kernel modules or special devices. |

<details>
<summary>Checking the download</summary>

Every release ships its archives together with a `SHA256SUMS` file and a Sigstore bundle (`boxlet-<TAG>.sigstore.json`) that ties each archive to the release workflow that built it.

```sh
BASE="https://github.com/example-labs/boxlet/releases/download/${TAG}"
curl -fsSLO "${BASE}/SHA256SUMS" "${BASE}/boxlet-${TAG}.sigstore.json"
grep " ${PKG}\$" SHA256SUMS | shasum -a 256 -c -   # sha256sum -c on Linux

gh attestation verify "${PKG}" \
  --bundle "boxlet-${TAG}.sigstore.json" \
  --repo example-labs/boxlet \
  --signer-workflow example-labs/boxlet/.github/workflows/release.yml \
  --source-ref "refs/tags/${TAG}"
```

</details>
