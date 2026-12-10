# Offline USB Fastboot diagnostics

This script records USB enumeration and timing, and can run explicitly approved read-only Fastboot checks.

Use a fresh, trusted, non-persistent **Try Ubuntu** session. Keep the phone unplugged during setup, leave internal disks unmounted and swap inactive, and keep account credentials out of the session. Use only trusted peripherals. The script may install Ubuntu packages before going offline.

1. Download the raw `redmi-safe-diagnostics.sh` and `SHA256SUMS` files from this repository into the same folder. Compare the script’s SHA-256 to the value you obtained independently from a trusted source before running it.
2. In that folder, verify the downloaded file and run the unplugged preflight:

   ```bash
   sha256sum -c SHA256SUMS &&
   bash redmi-safe-diagnostics.sh --preflight-only
   ```

3. After `PREFLIGHT PASSED`, run:

   ```bash
   bash redmi-safe-diagnostics.sh
   ```

   Connect the phone only at the script’s prompt. Decline temporary authorization on the first connected trial.

Results are saved under `~/Desktop/Redmi-Diagnostics-*`. Keep raw logs and USB captures local. If preflight or any safety gate stops, leave the phone unplugged or unplug it immediately. Stay offline after exposure and shut down after reviewing the results.
