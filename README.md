# <img src="build/icon-preview.png" width="32" alt="CryptoToolbox logo" align="top"> Crypto Toolbox

Local toolbox for **cryptography and crypto forensics**. Runs fully offline via .exe-app or by downloading the source and opening `Toolbox.html` in your browser.

## Download (v4.4 - latest release)

<p align="center">
  <a href="https://github.com/AdrianNeshad/CryptoToolbox/releases/download/v4.4/CryptoToolbox-4.4.html"><img alt="Download single-file version (CryptoToolbox-4.1.html)" height="28" src="https://img.shields.io/badge/Single_file-CryptoToolbox.html-0a84ff?style=plastic&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0iIzMwZDE1OCIgZD0iTTUuNSAySDE0bDYgNnYxMi41YTEuNSAxLjUgMCAwIDEtMS41IDEuNWgtMTNBMS41IDEuNSAwIDAgMSA0IDIwLjV2LTE3QTEuNSAxLjUgMCAwIDEgNS41IDJ6Ii8%2BPHBhdGggZmlsbD0iI2ZmZmZmZiIgZmlsbC1vcGFjaXR5PSIuNTUiIGQ9Ik0xNCAydjZoNnoiLz48cGF0aCBmaWxsPSJub25lIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMS43IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik05LjUgMTIuNWwtMiAyIDIgMk0xNC41IDEyLjVsMiAyLTIgMiIvPjwvc3ZnPg%3D%3D"></a>
  <a href="https://github.com/AdrianNeshad/CryptoToolbox/releases/download/v4.4/CryptoToolbox4.4.zip"><img alt="Download source code (v2.8.zip)" height="28" src="https://img.shields.io/badge/Source-CryptoToolbox.zip-0a84ff?style=plastic&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0iI0U4OTcxRSIgZD0iTTMgNi41QzMgNS42NyAzLjY3IDUgNC41IDVIOS4yTDExLjIgN0gxOS41QzIwLjMzIDcgMjEgNy42NyAyMSA4LjVWMTBIM1Y2LjVaIi8%2BPHBhdGggZmlsbD0iI0ZCQkYyNCIgZD0iTTMgOUgyMVYxNy41QzIxIDE4LjMzIDIwLjMzIDE5IDE5LjUgMTlINC41QzMuNjcgMTkgMyAxOC4zMyAzIDE3LjVWOVoiLz48L3N2Zz4%3D"></a>
  <a href="https://github.com/AdrianNeshad/CryptoToolbox/releases/download/v4.4/CryptoToolbox4.4.exe"><img alt="Download Windows app (CryptoToolbox.exe)" height="28" src="https://img.shields.io/badge/Windows-CryptoToolbox.exe-0a84ff?style=plastic&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0iIzAwQTRFRiIgZD0iTTMgNC41TDExLjIgMy4zNVYxMS4zNUgzVjQuNVoiLz48cGF0aCBmaWxsPSIjMDBBNEVGIiBkPSJNMTIuMyAzLjJMMjEgMlYxMS4zNUgxMi4zVjMuMloiLz48cGF0aCBmaWxsPSIjMDBBNEVGIiBkPSJNMyAxMi41NUgxMS4yVjIwLjY1TDMgMTkuNVYxMi41NVoiLz48cGF0aCBmaWxsPSIjMDBBNEVGIiBkPSJNMTIuMyAxMi41NUgyMVYyMkwxMi4zIDIwLjhWMTIuNTVaIi8%2BPC9zdmc%2B"></a>
  <a href="https://github.com/AdrianNeshad/CryptoToolbox/releases/download/v4.4/magic.html"><img alt="Download standalone Magic Tool (magic.html)" height="28" src="https://img.shields.io/badge/Standalone-magic.html-0a84ff?style=plastic&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHJlY3QgeD0iMSIgeT0iMSIgd2lkdGg9IjIyIiBoZWlnaHQ9IjIyIiByeD0iNiIgZmlsbD0iIzMwZDE1OCIvPjxnIHRyYW5zZm9ybT0idHJhbnNsYXRlKDUuMzMgNS4zMykgc2NhbGUoMC41NTYpIiBmaWxsPSJub25lIiBzdHJva2U9IiNmZmYiIHN0cm9rZS13aWR0aD0iMi40IiBzdHJva2UtbGluZWpvaW49InJvdW5kIj48cGF0aCBkPSJNMTUgMkwxNi42IDcuNEwyMiA5TDE2LjYgMTAuNkwxNSAxNkwxMy40IDEwLjZMOCA5TDEzLjQgNy40TDE1IDJaIi8%2BPHBhdGggZD0iTTYgMTJMNyAxNUwxMCAxNkw3IDE3TDYgMjBMNSAxN0wyIDE2TDUgMTVMNiAxMloiLz48L2c%2BPC9zdmc%2B"></a>
</p>

The **single-file version** (`CryptoToolbox-<version>.html`) has every tool baked into one HTML file, including CyberChef (without its OCR operation). Use it on computers where the browser blocks local pages inside the toolbox, for example Edge with the `IntranetFileLinksEnabled` policy. Just download it and open it in the browser.

## Tools

### Magic Tool - Paste any text and detect crypto-related strings with checksum verification
<img width="1512" height="948" alt="Screenshot 2026-10-18 at 08 33 29" src="https://github.com/user-attachments/assets/00198171-fc72-416a-a2ad-14bfd7bf429d" />

### Brute Force Tools
<img width="1512" height="951" alt="Screenshot 2026-10-18 at 08 36 56" src="https://github.com/user-attachments/assets/6653ef94-7730-4c2a-8a2b-3fb1279cd058" />

### Conversion & Format

| Tool | Description |
|---------|-------------|
| Magic Tool | Paste any text — keys, addresses, entropy, and encryption metadata are detected automatically |
| BIP38 Key Compression | Compress/decompress Bitcoin keys |
| QR Code Decoder | Decode QR codes from images |
| JSON Formatter | Compact JSON → pretty print / minify, also decodes JWT |
| BIP32 Derivation Preview | Preview Legacy/SegWit/Native addresses from an xpub + path |

### BIP39 & Seed

| Tool | Description |
|---------|-------------|
| Entropy to Mnemonic | Convert entropy bytes to a BIP39 phrase |
| BIP39 Tool | Complete BIP39 tool |
| BIP39 Wordlist | All BIP39 words with search |
| BIP39 Checksum Finder | Missing word (12 & 24 words) |
| SLIP39 Tool | Complete SLIP-39 (Shamir backup) tool: create, recover, inspect/repair and extend share sets |

### Other

| Tool | Description |
|---------|-------------|
| Diff Checker | Compare two texts line by line |
| CyberChef | Offline encoding / decoding / crypto |
| BalletCrypto Cold Storage Decoder | Decrypt BalletCrypto cards |

### Forensic Tools

| Tool | Description |
|---------|-------------|
| Time Converter | Convert timestamps (Unix, Apple NSDate, WebKit, FILETIME, etc.) |
| Hahs Calculator | Calculate and compare different hash values of data |
| iOS Keychain Viewer | View and analyze iOS keychain data from local backups |

### Brute Force & Decryption

| Tool | Description |
|---------|-------------|
| Monero .keys Unlock | Brute-force Monero `.keys` files (dictionary attack) |
| Exodus seed.seco Unlock | Brute-force Exodus `.seco` files (dictionary attack) |
| Electrum Wallet Unlock | Brute-force Electrum wallet files (dictionary attack) |
| MetaMask Vault Decryptor | Brute-force MetaMask vault (dictionary attack) |
| Ethereum Keystore Unlock | Brute-force Ethereum keystore (dictionary attack) |
| DeFiChain Wallet Unlock | Brute-force DeFiChain Light Wallet passcode (6-digit sweep) |
| BlueWallet Unlock | Brute-force BlueWallet Salted__ and v2 formats (dictionary attack) |
| Proton Wallet Decryptor | Decrypt Proton Wallets |

## Add your own tool

1. Create `tools/<name>/` with HTML/JS/CSS
2. Add a button in `Toolbox.html` with `data-type="frame"` and `data-src="tools/<name>/..."`
3. Listen for the theme via `postMessage` (`source: 'cryptotoolbox'`)

## Attribution

- Forensic Tools: [Overwatched/Forensics-Toolbox](https://github.com/Overwatched/Forensics-Toolbox)
- CyberChef: [GCHQ/CyberChef](https://github.com/gchq/CyberChef)
- QR decoding: [cozmo/jsQR](https://github.com/cozmo/jsQR)
- BIP39: [iancoleman/bip39](https://github.com/iancoleman/bip39)

## License

Released under the [MIT license](LICENSE). © 2026 Adrian Neshad.
