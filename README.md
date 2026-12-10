# ◈ CipherSphere — Applied Cryptography & Cybersecurity Suite

> Part of the M.GH.AL Technology Ecosystem  
> Developed and maintained by **Mohammed Ghaleb Alaosimi**.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org)
[![PyQt6](https://img.shields.io/badge/PyQt-6.0%2B-green.svg)](https://riverbankcomputing.com)
[![Build](https://img.shields.io/badge/Executable-.exe%20Standalone-orange.svg)](#-building-standalone-exe)

> **CipherSphere** is an educational desktop application for exploring cryptographic algorithms and related mathematical operations. Built with Python 3 and PyQt6, it provides interactive visual demonstrations, step-by-step state inspection, and mathematical explanations across the modules included in the repository.

---

## 🖼️ Application Interface & Visual Demo

![CipherSphere Desktop GUI](docs/images/gui.png)
*Figure 1: CipherSphere Cryptographic Laboratory GUI with high-contrast cyber dark theme, cipher suite selector, step-by-step matrix visualization, and hash analysis panels.*

---

## 🏗️ System Architecture & Cryptographic Engine

```mermaid
graph TD
    UI[PyQt6 Main Desktop Window] --> Controller[Cipher Dispatcher & Controller]
    Controller --> Classical[Classical Ciphers Engine]
    Controller --> Symmetric[Modern Symmetric Engine]
    Controller --> NumberTheory[Number Theory & RSA Lab]
    Controller --> Stego[Hashing & Encoding Module]
    
    Classical --> Caesar[Caesar & Vigenère & Affine]
    Classical --> Matrix[Playfair & Hill Matrices]
    Classical --> Transposition[Rail Fence & Permutation]
    Symmetric --> AES[AES-128 4x4 State Tracker]
    Symmetric --> DES[DES 64-bit Block Permutations]
    NumberTheory --> RSA[RSA Prime Generation & Euclid GCD]
```

---

## ✨ Key Features & Capabilities

- 🎨 **Hybrid High-Contrast Visual Themes**: Cyber Dark & Light mode support tailored for security researchers and cryptography students.
- 📏 **Interactive Caesar Shift Ruler**: Real-time alphabet shift preview with brute-force frequency attack simulation.
- 🧩 **Live 5x5 Playfair Matrix Engine**: Dynamic 5x5 character matrix update with digram substitution tracking.
- 〰️ **Rail Fence & Combined Transposition**: Visual zigzag path preview and pipeline chaining of Rail Fence with Keyed Permutation.
- 🛡️ **AES-128 & DES (64-bit) State Inspector**: Real-time 4x4 S-Box state matrix visualization, round keys, and shift rows.
- 🧮 **Number Theory & RSA Laboratory**: Prime checking, Sieve of Eratosthenes, Extended Euclidean Algorithm (GCD & Multiplicative Inverse), and RSA key generation.
- 📦 **Standalone Windows Executable**: Portable single `.exe` binary distribution built using PyInstaller and Inno Setup.

---

## 👥 Project Contributors and Academic Supervision

- **Developers**: Mohammed Ghalib Al-Aosimi | Arafat Al-Kamali
- **Academic Supervisor**: Eng. Saba Zammam
- **Department**: Information Technology & Cybersecurity

---

## 🚀 Quick Start & Installation

### Option 1: Run from Source Code
```bash
# Clone repository
git clone https://github.com/mghalaosimi-web/CipherSphere.git
cd CipherSphere

# Install dependencies
pip install PyQt6 pyinstaller

# Launch application
python main.py
```

### Option 2: Build Standalone Windows Executable (.exe)
```bash
python build_exe.py
```
*The compiled binary will be located in `dist/CipherSphere.exe`.*

---

## 📂 Project Structure

```
CipherSphere/
├── ciphers/                    # Cryptographic algorithms & mathematical core
│   ├── caesar.py               # Caesar Cipher & shift ruler logic
│   ├── playfair.py             # 5x5 Playfair matrix logic
│   ├── rail_fence.py           # Rail fence transposition
│   ├── des_cipher.py           # DES 64-bit state machine
│   ├── aes_cipher.py           # AES-128 S-Box state matrix
│   ├── number_theory_lab.py    # Euclid, GCD, Primes, RSA
│   └── hill.py                 # Hill Cipher matrix multiplication
├── docs/images/gui.png         # High-resolution GUI screenshot
├── main.py                     # Main application entry point
├── main_gui.py                 # Full PyQt6 visual interface
├── build_exe.py                # PyInstaller packaging script
└── README.md                   # Complete documentation
```

---

## Security and educational-use limitations

CipherSphere is a learning and demonstration environment, not a production cryptographic library or a security certification. Classical ciphers and DES are obsolete for protecting real information. The presence of AES or RSA demonstrations does not establish that their implementation, key handling, randomness, or surrounding application has been independently audited. Do not use this application to protect confidential or operational data.

## License and source attribution

The current default branch README previously referred to the MIT License, but the repository does not contain a `LICENSE` file. Therefore, this README does not assert that the project is licensed under MIT. The applicable license and the rights to third-party components must be established from authoritative project records before reuse or redistribution. No license file or licensing terms have been changed as part of this documentation update.

## M.GH.AL Technology Ecosystem

Part of the M.GH.AL Technology Ecosystem. Developed and maintained by **Mohammed Ghaleb Alaosimi**.

- Website: https://mghalaosimi-web.vercel.app
- GitHub: https://github.com/mghalaosimi-web
- LinkedIn: https://www.linkedin.com/in/mohammed-alaosimi-038155443/
- ORCID: https://orcid.org/0009-0000-6007-3170
- Credly: https://www.credly.com/users/mohammed-ghaleb-al-aosimi

Project identity and contributor credits within this repository remain separate from the ecosystem attribution. Existing contributor and academic-supervision credits are retained.
