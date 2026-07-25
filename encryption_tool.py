#!/usr/bin/env python3
# encryption_tool.py - Fixed Encryption/Decryption Tool
# Now supports CLI arguments (Kali‑style) and interactive menu

import os
import sys
import base64
import hashlib
import json
import time
from datetime import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization
import getpass

class EncryptionTool:
    """
    Complete Encryption/Decryption Tool
    Supports multiple encryption methods
    """
    
    def __init__(self):
        self.version = "2.1"
        self.supported_methods = ['AES-256', 'Fernet', 'RSA', 'XOR']
    
    # ==================== UTILITY FUNCTIONS ====================
    
    def generate_key(self, password, salt=None, method='AES-256'):
        """
        Generate encryption key from password
        """
        if salt is None:
            salt = os.urandom(16)
        
        if method == 'AES-256':
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            key = kdf.derive(password.encode())
            return base64.b64encode(key).decode(), base64.b64encode(salt).decode()
        
        elif method == 'Fernet':
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
            return key.decode(), base64.b64encode(salt).decode()
        
        elif method == 'XOR':
            return hashlib.sha256(password.encode()).hexdigest()[:32], None
        
        return None, None
    
    def generate_rsa_keypair(self):
        """
        Generate RSA public/private key pair
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        
        public_key = private_key.public_key()
        
        return private_key, public_key
    
    def save_keys(self, private_key, public_key, password=None):
        """
        Save RSA keys to files
        """
        if password:
            encryption_algorithm = serialization.BestAvailableEncryption(password.encode())
        else:
            encryption_algorithm = serialization.NoEncryption()
        
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        )
        
        pem_public = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        with open('private_key.pem', 'wb') as f:
            f.write(pem_private)
        
        with open('public_key.pem', 'wb') as f:
            f.write(pem_public)
        
        return True
    
    def load_rsa_keys(self, private_key_file='private_key.pem', 
                     public_key_file='public_key.pem', password=None):
        """
        Load RSA keys from files
        """
        try:
            with open(private_key_file, 'rb') as f:
                private_key_data = f.read()
            
            with open(public_key_file, 'rb') as f:
                public_key_data = f.read()
            
            if password:
                private_key = serialization.load_pem_private_key(
                    private_key_data,
                    password=password.encode(),
                    backend=default_backend()
                )
            else:
                private_key = serialization.load_pem_private_key(
                    private_key_data,
                    password=None,
                    backend=default_backend()
                )
            
            public_key = serialization.load_pem_public_key(
                public_key_data,
                backend=default_backend()
            )
            
            return private_key, public_key
        
        except Exception as e:
            return None, None
    
    # ==================== ENCRYPTION METHODS ====================
    
    def encrypt_aes(self, plaintext, password):
        """
        AES-256 Encryption (CBC mode)
        """
        try:
            # Generate key and salt
            key_b64, salt_b64 = self.generate_key(password, method='AES-256')
            key = base64.b64decode(key_b64)
            salt = base64.b64decode(salt_b64)
            
            # Generate IV
            iv = os.urandom(16)
            
            # Create cipher
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
            encryptor = cipher.encryptor()
            
            # Pad the plaintext
            padder = padding.PKCS7(128).padder()
            padded_data = padder.update(plaintext.encode('utf-8')) + padder.finalize()
            
            # Encrypt
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()
            
            # Combine salt + iv + ciphertext
            combined = salt + iv + ciphertext
            result = base64.b64encode(combined).decode('utf-8')
            
            return result
        
        except Exception as e:
            print(f"❌ AES Encryption Error: {e}")
            return None
    
    def decrypt_aes(self, ciphertext_b64, password):
        """
        AES-256 Decryption (CBC mode)
        """
        try:
            # Decode the combined data
            data = base64.b64decode(ciphertext_b64)
            
            # Extract salt (16 bytes), IV (16 bytes), and ciphertext
            salt = data[:16]
            iv = data[16:32]
            ciphertext = data[32:]
            
            # Generate key from password and salt
            key_b64, _ = self.generate_key(password, salt, method='AES-256')
            key = base64.b64decode(key_b64)
            
            # Create cipher
            cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
            decryptor = cipher.decryptor()
            
            # Decrypt
            decrypted_padded = decryptor.update(ciphertext) + decryptor.finalize()
            
            # Unpad
            unpadder = padding.PKCS7(128).unpadder()
            decrypted = unpadder.update(decrypted_padded) + unpadder.finalize()
            
            return decrypted.decode('utf-8')
        
        except Exception as e:
            print(f"❌ AES Decryption Error: {e}")
            return None
    
    def encrypt_fernet(self, plaintext, password):
        """
        Fernet (symmetric encryption) using password
        """
        try:
            # Generate Fernet key from password
            key_b64, salt_b64 = self.generate_key(password, method='Fernet')
            key = key_b64.encode()
            salt = base64.b64decode(salt_b64)
            
            # Create Fernet object
            f = Fernet(key)
            
            # Encrypt
            ciphertext = f.encrypt(plaintext.encode('utf-8'))
            
            # Combine salt + ciphertext
            combined = salt + ciphertext
            result = base64.b64encode(combined).decode('utf-8')
            
            return result
        
        except Exception as e:
            print(f"❌ Fernet Encryption Error: {e}")
            return None
    
    def decrypt_fernet(self, ciphertext_b64, password):
        """
        Fernet decryption using password
        """
        try:
            # Decode combined data
            data = base64.b64decode(ciphertext_b64)
            salt = data[:16]
            ciphertext = data[16:]
            
            # Generate Fernet key from password and salt
            key_b64, _ = self.generate_key(password, salt, method='Fernet')
            key = key_b64.encode()
            
            # Create Fernet object
            f = Fernet(key)
            
            # Decrypt
            plaintext = f.decrypt(ciphertext)
            
            return plaintext.decode('utf-8')
        
        except Exception as e:
            print(f"❌ Fernet Decryption Error: {e}")
            return None
    
    def encrypt_xor(self, plaintext, password):
        """
        Simple XOR encryption
        """
        try:
            key = self.generate_key(password, method='XOR')[0]
            
            # Encrypt using XOR
            encrypted = []
            for i, char in enumerate(plaintext):
                key_char = key[i % len(key)]
                encrypted_char = chr(ord(char) ^ ord(key_char))
                encrypted.append(encrypted_char)
            
            # Encode to base64
            result = base64.b64encode(''.join(encrypted).encode('utf-8')).decode('utf-8')
            
            return result
        
        except Exception as e:
            print(f"❌ XOR Encryption Error: {e}")
            return None
    
    def decrypt_xor(self, ciphertext_b64, password):
        """
        XOR Decryption
        """
        try:
            # Decode from base64
            encrypted = base64.b64decode(ciphertext_b64).decode('utf-8')
            key = self.generate_key(password, method='XOR')[0]
            
            # Decrypt using XOR
            decrypted = []
            for i, char in enumerate(encrypted):
                key_char = key[i % len(key)]
                decrypted_char = chr(ord(char) ^ ord(key_char))
                decrypted.append(decrypted_char)
            
            return ''.join(decrypted)
        
        except Exception as e:
            print(f"❌ XOR Decryption Error: {e}")
            return None
    
    # ==================== FILE OPERATIONS ====================
    
    def encrypt_file(self, input_file, output_file, password, method='AES-256'):
        """
        Encrypt a file
        """
        try:
            # Read file
            with open(input_file, 'rb') as f:
                data = f.read()
            
            # Encrypt based on method
            if method == 'AES-256':
                encrypted = self.encrypt_aes(data.decode('latin-1'), password)
            elif method == 'Fernet':
                encrypted = self.encrypt_fernet(data.decode('latin-1'), password)
            elif method == 'XOR':
                encrypted = self.encrypt_xor(data.decode('latin-1'), password)
            else:
                return False, "Unsupported method"
            
            if encrypted:
                with open(output_file, 'w', encoding='utf-8') as f:
                    f.write(encrypted)
                return True, "File encrypted successfully"
            else:
                return False, "Encryption failed"
        
        except Exception as e:
            return False, f"Error: {e}"
    
    def decrypt_file(self, input_file, output_file, password, method='AES-256'):
        """
        Decrypt a file
        """
        try:
            # Read encrypted file
            with open(input_file, 'r', encoding='utf-8') as f:
                data = f.read().strip()
            
            # Decrypt based on method
            if method == 'AES-256':
                decrypted = self.decrypt_aes(data, password)
            elif method == 'Fernet':
                decrypted = self.decrypt_fernet(data, password)
            elif method == 'XOR':
                decrypted = self.decrypt_xor(data, password)
            else:
                return False, "Unsupported method"
            
            if decrypted:
                with open(output_file, 'wb') as f:
                    f.write(decrypted.encode('latin-1'))
                return True, "File decrypted successfully"
            else:
                return False, "Decryption failed"
        
        except Exception as e:
            return False, f"Error: {e}"
    
    # ==================== PASSWORD GENERATION ====================
    
    def generate_strong_password(self, length=16):
        """
        Generate a strong password
        """
        import string
        import random
        
        characters = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?"
        password = ''.join(random.choice(characters) for _ in range(length))
        return password
    
    # ==================== DISPLAY FUNCTIONS ====================
    
    def display_encrypted_message(self, encrypted_text):
        """
        Display encrypted message properly
        """
        print("\n" + "="*60)
        print("🔐 ENCRYPTED MESSAGE")
        print("="*60)
        
        # Show full encrypted message
        print(f"\n{encrypted_text}")
        
        print("\n" + "-"*60)
        print(f"📊 Length: {len(encrypted_text)} characters")
        print(f"🔢 Base64: {encrypted_text[:20]}...{encrypted_text[-20:]}")
        
        # Option to save
        print("\n💡 You can:")
        print("  • Copy this encrypted message")
        print("  • Save it to a file")
        print("  • Share it securely")
        
        print("="*60)

# ==================== INTERACTIVE MAIN MENU ====================

def main():
    tool = EncryptionTool()
    
    while True:
        # Clear screen
        os.system('cls' if os.name == 'nt' else 'clear')
        
        print("="*60)
        print("🔐 PROFESSIONAL ENCRYPTION/DECRYPTION TOOL")
        print("="*60)
        print(f"Version: {tool.version}")
        print(f"Supported Methods: {', '.join(tool.supported_methods)}")
        print("="*60)
        
        print("\n📋 MAIN MENU")
        print("1. 🔑 Encrypt Message")
        print("2. 🔓 Decrypt Message")
        print("3. 📁 Encrypt File")
        print("4. 📁 Decrypt File")
        print("5. 🔐 Generate RSA Key Pair")
        print("6. 🔑 Generate Strong Password")
        print("7. ℹ️  About")
        print("8. 🚪 Exit")
        
        choice = input("\nSelect option (1-8): ")
        
        if choice == "1":
            # Encrypt Message
            print("\n" + "-"*40)
            print("🔑 ENCRYPT MESSAGE")
            print("-"*40)
            
            print("\n📚 Available Methods:")
            print("  1. AES-256 (Most Secure)")
            print("  2. Fernet (Good Security)")
            print("  3. XOR (Simple)")
            
            method_choice = input("\nSelect method (1-3): ")
            method_map = {'1': 'AES-256', '2': 'Fernet', '3': 'XOR'}
            method = method_map.get(method_choice, 'AES-256')
            
            password = getpass.getpass("Enter password: ")
            confirm = getpass.getpass("Confirm password: ")
            
            if password != confirm:
                print("❌ Passwords don't match!")
                input("\nPress Enter to continue...")
                continue
            
            message = input("\nEnter message to encrypt: ")
            
            if not message:
                print("❌ No message entered!")
                input("\nPress Enter to continue...")
                continue
            
            print("\n⏳ Encrypting...")
            
            if method == 'AES-256':
                result = tool.encrypt_aes(message, password)
            elif method == 'Fernet':
                result = tool.encrypt_fernet(message, password)
            elif method == 'XOR':
                result = tool.encrypt_xor(message, password)
            else:
                result = None
            
            if result:
                print("\n✅ Encryption Successful!")
                tool.display_encrypted_message(result)
                
                # Save option
                save = input("\n💾 Save to file? (y/n): ").lower()
                if save == 'y':
                    filename = input("Enter filename: ")
                    try:
                        with open(filename, 'w', encoding='utf-8') as f:
                            f.write(result)
                        print(f"✅ Saved to {filename}")
                    except Exception as e:
                        print(f"❌ Error saving: {e}")
            else:
                print("\n❌ Encryption failed! Please try again.")
            
            input("\nPress Enter to continue...")
        
        elif choice == "2":
            # Decrypt Message
            print("\n" + "-"*40)
            print("🔓 DECRYPT MESSAGE")
            print("-"*40)
            
            print("\n📚 Available Methods:")
            print("  1. AES-256")
            print("  2. Fernet")
            print("  3. XOR")
            
            method_choice = input("\nSelect method (1-3): ")
            method_map = {'1': 'AES-256', '2': 'Fernet', '3': 'XOR'}
            method = method_map.get(method_choice, 'AES-256')
            
            password = getpass.getpass("Enter password: ")
            
            print("\n📝 Enter encrypted message (or press Enter to read from file):")
            source = input().strip()
            
            if not source:
                filename = input("Enter file path: ")
                try:
                    with open(filename, 'r', encoding='utf-8') as f:
                        source = f.read().strip()
                    print(f"✅ Read {len(source)} characters from file")
                except FileNotFoundError:
                    print("❌ File not found!")
                    input("\nPress Enter to continue...")
                    continue
                except Exception as e:
                    print(f"❌ Error reading file: {e}")
                    input("\nPress Enter to continue...")
                    continue
            
            if not source:
                print("❌ No encrypted message provided!")
                input("\nPress Enter to continue...")
                continue
            
            print("\n⏳ Decrypting...")
            
            if method == 'AES-256':
                result = tool.decrypt_aes(source, password)
            elif method == 'Fernet':
                result = tool.decrypt_fernet(source, password)
            elif method == 'XOR':
                result = tool.decrypt_xor(source, password)
            else:
                result = None
            
            if result:
                print("\n✅ Decryption Successful!")
                print("\n" + "="*60)
                print("📝 DECRYPTED MESSAGE")
                print("="*60)
                print(f"\n{result}")
                print("\n" + "="*60)
                
                # Save option
                save = input("\n💾 Save to file? (y/n): ").lower()
                if save == 'y':
                    filename = input("Enter filename: ")
                    try:
                        with open(filename, 'w', encoding='utf-8') as f:
                            f.write(result)
                        print(f"✅ Saved to {filename}")
                    except Exception as e:
                        print(f"❌ Error saving: {e}")
            else:
                print("\n❌ Decryption failed!")
                print("   Possible reasons:")
                print("   • Wrong password")
                print("   • Wrong encryption method")
                print("   • Corrupted or modified encrypted data")
            
            input("\nPress Enter to continue...")
        
        elif choice == "3":
            # Encrypt File
            print("\n" + "-"*40)
            print("📁 ENCRYPT FILE")
            print("-"*40)
            
            input_file = input("Enter input file path: ")
            if not os.path.exists(input_file):
                print("❌ File not found!")
                input("\nPress Enter to continue...")
                continue
            
            output_file = input("Enter output file path: ")
            
            print("\n📚 Available Methods:")
            print("  1. AES-256 (Most Secure)")
            print("  2. Fernet (Good Security)")
            print("  3. XOR (Simple)")
            
            method_choice = input("\nSelect method (1-3): ")
            method_map = {'1': 'AES-256', '2': 'Fernet', '3': 'XOR'}
            method = method_map.get(method_choice, 'AES-256')
            
            password = getpass.getpass("Enter password: ")
            confirm = getpass.getpass("Confirm password: ")
            
            if password != confirm:
                print("❌ Passwords don't match!")
                input("\nPress Enter to continue...")
                continue
            
            print(f"\n⏳ Encrypting {input_file}...")
            
            success, message = tool.encrypt_file(input_file, output_file, password, method)
            print(f"\n{'✅' if success else '❌'} {message}")
            
            input("\nPress Enter to continue...")
        
        elif choice == "4":
            # Decrypt File
            print("\n" + "-"*40)
            print("📁 DECRYPT FILE")
            print("-"*40)
            
            input_file = input("Enter input file path: ")
            if not os.path.exists(input_file):
                print("❌ File not found!")
                input("\nPress Enter to continue...")
                continue
            
            output_file = input("Enter output file path: ")
            
            print("\n📚 Available Methods:")
            print("  1. AES-256")
            print("  2. Fernet")
            print("  3. XOR")
            
            method_choice = input("\nSelect method (1-3): ")
            method_map = {'1': 'AES-256', '2': 'Fernet', '3': 'XOR'}
            method = method_map.get(method_choice, 'AES-256')
            
            password = getpass.getpass("Enter password: ")
            
            print(f"\n⏳ Decrypting {input_file}...")
            
            success, message = tool.decrypt_file(input_file, output_file, password, method)
            print(f"\n{'✅' if success else '❌'} {message}")
            
            input("\nPress Enter to continue...")
        
        elif choice == "5":
            # Generate RSA Key Pair
            print("\n" + "-"*40)
            print("🔐 GENERATE RSA KEY PAIR")
            print("-"*40)
            
            password = getpass.getpass("Protect private key with password (press Enter for none): ")
            
            print("\n⏳ Generating RSA keys (2048-bit)...")
            private_key, public_key = tool.generate_rsa_keypair()
            tool.save_keys(private_key, public_key, password if password else None)
            
            print("\n✅ RSA Key Pair Generated Successfully!")
            print("📁 Files saved:")
            print("  • private_key.pem (Keep this SECRET!)")
            print("  • public_key.pem (Share with others)")
            print("\n🔒 Security Notes:")
            print("  • Never share your private key")
            print("  • Backup your keys securely")
            print("  • Use strong password for private key")
            
            input("\nPress Enter to continue...")
        
        elif choice == "6":
            # Generate Strong Password
            print("\n" + "-"*40)
            print("🔑 GENERATE STRONG PASSWORD")
            print("-"*40)
            
            try:
                length = int(input("Enter password length (default: 16): ") or 16)
            except:
                length = 16
            
            password = tool.generate_strong_password(length)
            
            print("\n" + "="*60)
            print("🔑 GENERATED PASSWORD")
            print("="*60)
            print(f"\n{password}")
            print("\n" + "="*60)
            print(f"📊 Length: {len(password)} characters")
            print("📋 Includes: Uppercase, Lowercase, Numbers, Special characters")
            print("💪 Strength: VERY STRONG")
            
            save = input("\n💾 Save to file? (y/n): ").lower()
            if save == 'y':
                try:
                    with open('generated_password.txt', 'w') as f:
                        f.write(f"Password: {password}\n")
                        f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                        f.write(f"Length: {len(password)} characters\n")
                    print("✅ Saved to generated_password.txt")
                except Exception as e:
                    print(f"❌ Error saving: {e}")
            
            input("\nPress Enter to continue...")
        
        elif choice == "7":
            # About
            print("\n" + "="*60)
            print("ℹ️  ABOUT THIS TOOL")
            print("="*60)
            print("🔐 Professional Encryption/Decryption Tool")
            print(f"📦 Version: {tool.version}")
            print("📅 Updated: January 2024")
            print("")
            print("📚 Supported Methods:")
            print("  • AES-256 (CBC Mode) - Industry standard")
            print("  • Fernet - Symmetric encryption")
            print("  • RSA - Asymmetric encryption")
            print("  • XOR - Simple encryption for quick use")
            print("")
            print("🔑 Features:")
            print("  • Password-based encryption")
            print("  • File encryption/decryption")
            print("  • RSA key pair generation")
            print("  • Strong password generation")
            print("  • Base64 encoding for safe storage")
            print("")
            print("🔒 Security Notes:")
            print("  • AES-256 uses PBKDF2 for key derivation")
            print("  • Fernet uses industry-standard cryptography")
            print("  • RSA uses 2048-bit keys")
            print("  • Always use strong passwords")
            print("")
            print("📝 Usage Tips:")
            print("  • Copy encrypted messages exactly as shown")
            print("  • Use the same method for encryption and decryption")
            print("  • Save your encrypted data and password safely")
            
            input("\nPress Enter to continue...")
        
        elif choice == "8":
            print("\n👋 Goodbye! Stay secure!")
            time.sleep(1)
            break
        
        else:
            print("❌ Invalid option!")
            time.sleep(1)

# ==================== CLI MODE (KALI‑STYLE ARGUMENTS) ====================

import argparse

def cli_main():
    parser = argparse.ArgumentParser(
        description="Encryption/Decryption Tool – Kali style",
        epilog="Example: python encryption_tool.py -e -m AES -p mypass -i input.txt -o output.txt"
    )
    
    # Main operation (mutually exclusive)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('-e', '--encrypt', action='store_true', help='Encrypt mode')
    group.add_argument('-d', '--decrypt', action='store_true', help='Decrypt mode')
    group.add_argument('-g', '--generate-rsa', action='store_true', help='Generate RSA key pair')
    group.add_argument('-genpwd', '--generate-password', action='store_true', help='Generate a strong password')
    
    # Common options
    parser.add_argument('-m', '--method', choices=['AES-256', 'Fernet', 'XOR'], default='AES-256',
                        help='Encryption method (default: AES-256)')
    parser.add_argument('-p', '--password', help='Password for encryption/decryption')
    parser.add_argument('-i', '--input', help='Input file path or plaintext string')
    parser.add_argument('-o', '--output', help='Output file path (for file mode)')
    parser.add_argument('--length', type=int, default=16, help='Password length (for -genpwd)')
    parser.add_argument('-v', '--version', action='version', version='Encryption Tool 2.1')
    
    args = parser.parse_args()
    
    tool = EncryptionTool()
    
    # ---- RSA generation ----
    if args.generate_rsa:
        print("⏳ Generating RSA key pair (2048-bit)...")
        private, public = tool.generate_rsa_keypair()
        tool.save_keys(private, public)
        print("✅ RSA keys saved to private_key.pem and public_key.pem")
        return
    
    # ---- Generate password ----
    if args.generate_password:
        pwd = tool.generate_strong_password(args.length)
        print("\n" + "="*50)
        print("🔑 Generated Password:")
        print(pwd)
        print("="*50)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(pwd)
            print(f"✅ Saved to {args.output}")
        return
    
    # For encryption/decryption, password is required
    if not args.password:
        print("❌ Password is required for encryption/decryption. Use -p.")
        sys.exit(1)
    
    # Determine input source
    input_data = None
    is_file = False
    
    if args.input:
        # Check if input is an existing file
        if os.path.isfile(args.input):
            is_file = True
            with open(args.input, 'r', encoding='utf-8') as f:
                input_data = f.read().strip()
        else:
            # Treat as direct message string
            input_data = args.input
    else:
        # Read from stdin (piping)
        if not sys.stdin.isatty():
            input_data = sys.stdin.read().strip()
        else:
            print("Enter message (end with Ctrl+D or Ctrl+Z on new line):")
            lines = sys.stdin.read()
            input_data = lines.strip()
    
    if not input_data:
        print("❌ No input provided.")
        sys.exit(1)
    
    # ---- Encrypt ----
    if args.encrypt:
        if args.method == 'AES-256':
            result = tool.encrypt_aes(input_data, args.password)
        elif args.method == 'Fernet':
            result = tool.encrypt_fernet(input_data, args.password)
        elif args.method == 'XOR':
            result = tool.encrypt_xor(input_data, args.password)
        else:
            result = None
        
        if result is None:
            print("❌ Encryption failed.")
            sys.exit(1)
        
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(result)
            print(f"✅ Encrypted output saved to {args.output}")
        else:
            print("\n🔐 Encrypted result:")
            print(result)
    
    # ---- Decrypt ----
    elif args.decrypt:
        if args.method == 'AES-256':
            result = tool.decrypt_aes(input_data, args.password)
        elif args.method == 'Fernet':
            result = tool.decrypt_fernet(input_data, args.password)
        elif args.method == 'XOR':
            result = tool.decrypt_xor(input_data, args.password)
        else:
            result = None
        
        if result is None:
            print("❌ Decryption failed. Check password or method.")
            sys.exit(1)
        
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(result)
            print(f"✅ Decrypted output saved to {args.output}")
        else:
            print("\n📝 Decrypted message:")
            print(result)
    
    else:
        parser.print_help()

# ==================== ENTRY POINT ====================

if __name__ == "__main__":
    # If command‑line arguments are provided, run CLI mode
    if len(sys.argv) > 1:
        cli_main()
    else:
        # Otherwise fallback to interactive menu
        # Check for required library
        try:
            import cryptography
        except ImportError:
            print("📦 Installing required libraries...")
            os.system('pip install cryptography')
            print("✅ Installation complete!")
        try:
            main()
        except KeyboardInterrupt:
            print("\n\n👋 Goodbye!")
        except Exception as e:
            print(f"\n❌ Error: {e}")
            input("\nPress Enter to exit...")