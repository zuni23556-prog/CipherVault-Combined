# CipherVault — Multi-Algorithm Encryption System

A unified browser-based Information Security group project combining five submitted algorithm projects:

1. Caesar Cipher
2. Playfair Cipher
3. Hill Cipher (3×3 key matrix)
4. Rail Fence Cipher
5. One-Time Pad (UTF-8 bytes, random key, XOR, Base64)

## Run locally

1. Extract the ZIP file.
2. Open the `CipherVault-Combined` folder in VS Code.
3. Open `index.html` with Live Server, or open it in a modern browser.
4. Choose an algorithm and operation, enter the message and required key, then click the action button.

No build step or server-side code is required. One-Time Pad uses the browser Web Crypto API; use HTTPS (Netlify provides HTTPS) or localhost for secure random key generation.

## Key formats

- Caesar: integer 0–25.
- Playfair: keyword; J is combined with I. Input is converted to letters A–Z and paired; filler X (or Q after X) may appear in the decrypted result.
- Hill: exactly 9 letters A–Z for a 3×3 matrix; key must be invertible modulo 26. Messages are converted to A–Z and padded with X to a multiple of 3. Decryption may include padding X.
- Rail Fence: positive integer number of rails; spaces and punctuation are preserved.
- One-Time Pad: during encryption, a new random key is generated and displayed as Base64. Save it. During decryption, BOTH Base64 ciphertext and Base64 key are required. The key must be same length as the message bytes and must never be reused.

## Attribution

- Caesar Cipher character-shift approach follows the GeeksforGeeks reference listed in the Caesar project README: https://www.geeksforgeeks.org/ethical-hacking/caesar-cipher-in-cryptography/
- Hill Cipher core approach follows the GeeksforGeeks reference listed in the Hill project README: https://www.geeksforgeeks.org/dsa/hill-cipher/
- Playfair, Rail Fence, and One-Time Pad functions are integrated/adapted from the group members' submitted ZIP projects (`CipherLab.zip`, `Rail-fence-cipher.zip`, and `OneTimePad_Project.zip`).

## Educational security note

Caesar, Playfair, Hill, and Rail Fence are classical educational ciphers and are not secure for modern confidential communication. OTP offers perfect secrecy only when the key is truly uniform and secret, at least as long as the message, securely delivered, and used exactly once. This browser demonstration uses Web Crypto random bytes and must not be treated as a production key-management system. The app does not provide authentication or integrity protection.
