# Biometric unlock (指纹/面容解锁) — shared spec

Freer Android, Freer iOS and Freer Mac let the user open **one vault** with a
fingerprint or face instead of typing its password. Same rules on every
platform, so a user moving between them meets the same behaviour.

It is a **convenience copy of the vault's data key**, kept in the device's
secure hardware and released only by a strong biometric match. The password
stays the only thing that defines the vault; biometric never replaces it.

## Background: how a vault opens today

Each vault has a random 32-byte data key (DEK). The saved configuration holds
it only wrapped under the password with Argon2id (`dekCipher`), under a random
vault id (`passwordName`). Different passwords open different vaults; the app
never says how many vaults exist.

## The rule that makes it safe

The biometric check must **decrypt the DEK**. It must never be a yes/no answer
that the app trusts and then continues ("biometric passed = true"). A yes/no
check can be skipped by a patched app on a rooted phone; a key that only the
secure hardware can use cannot.

## Enrollment record

At most **one** record per device, for one vault:

| field       | meaning                                                          |
|-------------|------------------------------------------------------------------|
| `vaultId`   | the vault's `passwordName` (random vault id)                     |
| `iv`        | AES-GCM nonce, base64                                            |
| `cipher`    | AES-256-GCM(DEK) with the hardware key, AAD = UTF-8 of `vaultId`, base64 |
| `passwordAt`| ms since epoch of the last password unlock of this vault         |
| `bootId`    | the device boot this record was last refreshed in (see below)    |
| `failures`  | biometric mismatches in a row, in this app                       |

The hardware key (one per device, alias `freer.biometric.v1`) is:

- AES-256, GCM, no padding, IV chosen by the hardware;
- usable only after a **strong** (Class 3 / `.biometryCurrentSet`) biometric
  match, **for every single use** (no validity window);
- **invalidated when a fingerprint or face is added or removed**;
- usable only while the device is unlocked;
- in StrongBox / Secure Enclave when the device has one.

Device credential (phone PIN/pattern) is **never** accepted as a fallback: it
is usually weaker than the vault password. The fallback is the vault password.

### Per platform

- **Android:** `AndroidKeyStore` key with `setUserAuthenticationRequired(true)`,
  `setInvalidatedByBiometricEnrollment(true)`, `setUnlockedDeviceRequired(true)`,
  API 30+ `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`,
  StrongBox when available. Unlock with the framework `BiometricPrompt` and a
  `CryptoObject(Cipher)`. The record lives in the private SharedPreferences
  file `biometric_unlock`, excluded from backup. `bootId` = `Settings.Global.BOOT_COUNT`.
- **iOS / Mac:** `FCDomain/Configure/BiometricUnlock.swift`, shared by both
  apps. Neither app has a separate data key: the vault's **symkey** (from the
  password by the KDF) is what is sealed, and the vault id is `passwordName`.
  A Secure Enclave P-256 key (CryptoKit, access control
  `[.privateKeyUsage, .biometryCurrentSet]`, `WhenUnlockedThisDeviceOnly`)
  is agreed with a throwaway P-256 key; HKDF-SHA256 (salt `freer.biometric.v1`,
  info = vault id) of the shared secret is the AES-GCM key, AAD = vault id.
  The record (enclave key handle, throwaway public key, sealed symkey,
  enrollment `domainState`, `passwordAt`, `bootId`, `failedPrompts`) is the
  file `biometric_unlock.json` in the app's base directory, excluded from
  backup. Before the vault opens, the recovered symkey must match the vault's
  verification token (`ConfigureManager.openConfigure(passwordName:symkey:)`).
  `bootId` = `kern.boottime`. Not a Keychain item: on the Mac that needs a
  provisioning profile the Developer ID build does not carry; enclave keys
  through CryptoKit do not.

## When biometric is offered

On the password screen, biometric is offered only if **all** hold:

1. A record exists and its `vaultId` is still a saved vault with a data key.
2. The device has a strong biometric enrolled and the hardware key still exists.
3. `bootId` equals the current boot: **after every restart, the password is
   needed once**.
4. `now − passwordAt < 72 h`: **the password is needed at least every 3 days**.
5. The screen is the login or the auto-lock screen, not a password *check*
   for a sensitive action (see below).

If 1–4 fail for a reason that will not heal (vault gone, key invalidated, no
biometric enrolled any more, decryption fails) the record is **deleted**. If
only 3 or 4 fail, the record stays and comes back after the next password unlock.

When offered, the prompt opens by itself once when the screen appears; a
"Fingerprint / face" button on the screen opens it again. Cancelling it leaves
the password field ready.

## Unlocking

Biometric success gives the DEK. The vault with id `vaultId` is opened with
that DEK exactly as a password unlock would open it, and the flow continues the
same way (identity chooser, auto-lock resume, etc.). `failures` resets to 0.

A successful **password** unlock of the enrolled vault refreshes `passwordAt`
and `bootId`. A password unlock of any **other** vault leaves the record alone.

## Failures and panic

- Each biometric mismatch in our prompt adds 1 to `failures`. At **5** the
  record and the hardware key are deleted; the user must type the password and
  turn biometric on again in Settings. iOS/Mac only learn of a whole failed
  prompt (the system allows several tries inside one), so there the record is
  deleted after **2** failed prompts, about the same number of mismatches.
- A system lockout (too many failures anywhere on the device) only falls back
  to the password; it does not count.
- Key invalidated (new fingerprint/face added) → record deleted, toast
  "Biometric unlock was turned off because the fingerprints or faces on this
  device changed".

## Turning it on and off

Android: Settings menu → **Fingerprint / face unlock** (below *Change
password*). iOS/Mac: Settings → Security → **Touch ID / Face ID unlock**.

- **Off → On:** shows the warning below, asks for the open vault's password,
  then shows the biometric prompt to seal the DEK. Only the vault that is open
  now can be enrolled. If another vault was enrolled, its record is replaced.
  The warning always says so in the **same fixed words**, whether or not
  another vault is enrolled — or exists: a message shown only when one is
  enrolled would tell whoever holds this vault that another vault exists.
- **On → Off:** a confirm, then the record and hardware key are deleted. No
  password: turning it off only removes access.
- The item shows "(on)" only when the *open* vault is the enrolled one.

Warning text shown before turning it on:

> Anyone who can hold the phone to your finger or face can open this vault.
>
> Only one vault on this device can use fingerprint / face unlock. Turning it
> on here turns it off for any other vault.
> If you keep more than one vault, a vault with biometric unlock is no longer
> hidden: the login screen offers biometric for it. The password is still
> needed after a restart, every 3 days, and for backing up keys or changing
> the password.

## What still needs the password

Biometric opens the app only. These always ask for the password, unchanged:

- backing up / exporting a private key;
- changing the password;
- turning biometric unlock **on**;
- anything else that calls `verifyPassword` today.

## Lifecycle

- **Password change** (Android, data-key vault): the DEK is unchanged, so the
  record stays valid. `passwordAt` is refreshed. (A legacy vault without a data
  key cannot be enrolled.) iOS/Mac have no password change.
- **Vault removed** (Remove me, last identity): if it is the enrolled vault,
  the record and hardware key are deleted.
- **Backup / restore to another device:** the record is never backed up; the
  hardware key never leaves the device.

## Not in version 1

- Enrolling more than one vault.
- Biometric for sensitive actions.
- A user-chosen interval other than 72 h.
