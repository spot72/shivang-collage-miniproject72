# 🔐 Encryption/Decryption Tool

A professional‑grade encryption/decryption utility with both **interactive menu** and **Kali‑style command‑line interface**. Built for a college mini‑project.

## Features

- **Multiple encryption methods**: AES‑256 (CBC), Fernet, XOR, and RSA key generation.
- **Encrypt/decrypt text** directly from the command line.
- **Encrypt/decrypt files**.
- **Generate strong passwords**.
- **Base64‑encoded output** for safe storage.
- Interactive menu for beginners.
- CLI mode for advanced users (supports piping and scripting).

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/shivang/encryption-tool.git
cd encryption-tool
                  OR kali linux

# 🔐 Encryption/Decryption Tool

A professional‑grade encryption/decryption utility with both **interactive menu** and **Kali‑style command‑line interface**. Built for a college mini‑project.

---

## Features

- **Multiple encryption methods**: AES‑256 (CBC), Fernet, XOR, and RSA key generation.
- **Encrypt/decrypt text** directly from the command line.
- **Encrypt/decrypt files**.
- **Generate strong passwords**.
- **Base64‑encoded output** for safe storage.
- Interactive menu for beginners.
- CLI mode for advanced users (supports piping and scripting).

---

## Installation

### Generic (any OS)

1. **Clone the repository**

   ```bash
   git clone https://github.com/shivang/encryption-tool.git
   cd encryption-tool

🐧 Kali Linux – Specific Setup
Kali Linux comes with Python 3 and pip pre‑installed. Follow these steps to set up the tool as a global command:

Update package list (optional, but recommended)

bash
sudo apt update
Install/upgrade pip and the cryptography library

bash
sudo apt install python3-pip   # if not already installed
pip3 install --upgrade cryptography
Clone the repository (or copy the script to your Kali machine)

bash
git clone https://github.com/YOUR_USERNAME/encryption-tool.git
cd encryption-tool
Make the script executable

bash
chmod +x encryption_tool.py
Create a symbolic link so you can run it from anywhere as encrypt

bash
sudo ln -s $(pwd)/encryption_tool.py /usr/local/bin/encrypt
Now you can simply type encrypt followed by arguments from any directory.

Test it

bash
encrypt -e -m AES -p "kali" -i "Hello Kali"
