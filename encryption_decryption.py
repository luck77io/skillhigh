import os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import tkinter as tk
from tkinter import filedialog, messagebox

KEY_FILE = "secret.key"

def generate_key():
    if not os.path.exists(KEY_FILE):
        key = get_random_bytes(16)  # AES-128
        with open(KEY_FILE, "wb") as f:
            f.write(key)

def load_key():
    with open(KEY_FILE, "rb") as f:
        return f.read()

def encrypt_file():
    file_path = filedialog.askopenfilename()
    if not file_path:
        return

    key = load_key()
    cipher = AES.new(key, AES.MODE_CBC)

    with open(file_path, "rb") as f:
        data = f.read()

    encrypted_data = cipher.encrypt(pad(data, AES.block_size))

    with open(file_path + ".enc", "wb") as f:
        f.write(cipher.iv)
        f.write(encrypted_data)

    messagebox.showinfo("Success", "File Encrypted Successfully!")

def decrypt_file():
    file_path = filedialog.askopenfilename()
    if not file_path:
        return

    key = load_key()

    with open(file_path, "rb") as f:
        iv = f.read(16)
        encrypted_data = f.read()

    cipher = AES.new(key, AES.MODE_CBC, iv=iv)

    try:
        decrypted_data = unpad(cipher.decrypt(encrypted_data), AES.block_size)
    except:
        messagebox.showerror("Error", "Wrong Key or Corrupted File")
        return

    original_file = file_path.replace(".enc", "")

    with open(original_file, "wb") as f:
        f.write(decrypted_data)

    messagebox.showinfo("Success", "File Decrypted Successfully!")

# ---------------- UI ----------------
def create_ui():
    window = tk.Tk()
    window.title("Secure File Encryption & Decryption")
    window.geometry("400x250")

    tk.Label(window, text="AES File Encryption Tool", font=("Arial", 14, "bold")).pack(pady=15)

    tk.Button(window, text="Encrypt File", width=20, command=encrypt_file).pack(pady=10)
    tk.Button(window, text="Decrypt File", width=20, command=decrypt_file).pack(pady=10)

    tk.Label(window, text="Uses AES Encryption", fg="gray").pack(pady=10)

    window.mainloop()

if __name__ == "__main__":
    generate_key()
    create_ui()

