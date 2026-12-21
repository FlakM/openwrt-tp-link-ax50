OpenWrt (main, Linux 6.18) for the TP-Link Archer AX50 v1, built by GitHub Actions from tag `@TAG@`.

> [!CAUTION]
> **Use at your own risk.**
> - This port is largely AI-generated and has not been audited.
> - It has been tested on a single device.
> - Flashing it can brick the router.
> - It is for the Archer AX50 **v1** only.
> - It is not an official OpenWrt release and comes with no warranty.

## Wi-Fi

- The Wi-Fi driver is included but untested with real clients.
- The Wi-Fi firmware is proprietary and is not distributed here.
- To enable Wi-Fi, run `ax50-wifi-firmware` on the router and reboot. It copies the firmware from the router's own stock firmware bank (UBI volume `rootfsA`, read only) into `/lib/firmware` and checks it against known SHA-256 sums. It needs the stock firmware to still be in that bank.
- Without the firmware the driver does not start; Ethernet is not affected.

## Files

| File | Content |
| --- | --- |
| `openwrt-ax50-fullimage.img` | kernel and rootfs for `ax50/flash-fullimage.py` |
| `kernelB.uImage`, `rootfsB.squashfs` | the same kernel and rootfs as separate UBI volume images |
| `*-squashfs-sysupgrade.bin` | sysupgrade image |
| `*.manifest`, `*.buildinfo` | package list, build config and feed revisions |
| `sha256sums` | checksums of the files above |
| `ax50.sigstore.json` | build provenance attestation (Sigstore bundle) |

## Verify

The images are signed keyless through GitHub artifact attestations. This proves they were built by this repository's workflow from this tag:

```sh
sha256sum -c --ignore-missing sha256sums
gh attestation verify openwrt-ax50-fullimage.img \
  --repo @REPO@ \
  --signer-workflow @REPO@/.github/workflows/ax50.yml \
  --source-ref refs/tags/@TAG@
```

Add `--bundle ax50.sigstore.json` to verify against the downloaded bundle instead of fetching it from GitHub.
