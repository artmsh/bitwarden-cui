# Touch ID with a finger

`tests/gui-touchid.sh` runs the real Secure Enclave without the Touch ID requirement (no one is at the sensor). These steps check the prompt itself, on the installed app.

1. Open BitwardenCUI and unlock with the master password.
2. **Settings → Unlock with Touch ID** on. macOS asks for Touch ID ("BitwardenCUI is trying to turn on Touch ID unlock"). Touch the sensor. The toast says "Touch ID unlock is on".
3. ⌘L. The lock screen shows **Unlock with Touch ID**. Click it, touch the sensor: the vault opens and the status line says "Synced just now".
4. ⌘L, click the button, then **Cancel** in the prompt. The lock screen stays, with no error, and typing goes into the password field.
5. Quit and open the app again. The Touch ID prompt appears by itself once. Touch the sensor: the vault opens.
6. Open an item with master-password re-prompt and click Show. The master password is asked for, not Touch ID.
7. In System Settings → Touch ID & Password, add a fingerprint. Lock and try Touch ID. The lock screen says Touch ID unlock was turned off, and the button is gone. The master password unlocks.
8. Turn it on again, then off in Settings. `touchid.json` is gone from `~/Library/Application Support/BitwardenCUI`.
