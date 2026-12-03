# Hill Cipher Secure Messenger (Hybrid Cryptosystem)

A full-stack secure messaging web application built in Core Java (com.sun.net.httpserver) that solves the symmetric key distribution problem by combining Diffie-Hellman Key Agreement with a 2x2 Hill Cipher (mod 26).

## Key Features
- Zero-Key-Leakage Handshake: Sender (/sender) and Receiver (/receiver) operate in separate browser sessions and independently derive the exact same shared secret S = g^(ab) mod p without ever transmitting the key matrix over the network.
- Deterministic Invertible KDF (deriveInvertibleKeyMatrix): Maps the shared integer secret into an upper-triangular 2x2 matrix whose diagonal elements are drawn from integers coprime to 26 (gcd(det(K), 26) = 1), guaranteeing decryption never fails.
- Interactive Cryptographic Math Tooltip: Hovering over the derived key matrix reveals the live step-by-step Diffie-Hellman calculation and modular determinant proof.
- Authentication & Message Approval: Includes SHA-256 user login/registration, a live Public Network Channel monitor, Receiver-side message acceptance/decline controls, and automatic padding removal.

## Tech Stack
- Backend: Core Java (HttpServer, BigInteger, MessageDigest) - Zero external dependencies
- Frontend: HTML5, CSS3, Vanilla JavaScript

## How to Run Locally
1. Clone the repository: git clone https://github.com/Shreedhar2323/Hill-Cipher-Secure-Messenger.git
2. Open the project in Eclipse IDE and run HillCipherMessenger.java as a Java Application.
3. Open http://localhost:8080/ in two browser tabs/windows:
   - Tab 1 (Sender): Login with raju@demo.com / raju123
   - Tab 2 (Receiver): Login with roja@demo.com / roja123

## Academic Note
Small Diffie-Hellman parameters (p = 1009, g = 11) and a 2x2 Hill Cipher are used for clear mathematical visualization and academic demonstration. Production systems use 2048-bit+ primes or Elliptic-Curve Diffie-Hellman (X25519) paired with AES-GCM.
