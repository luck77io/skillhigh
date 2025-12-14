import tkinter as tk
from tkinter import messagebox
import re
import math

# ---------------- ENTROPY CALCULATION ----------------
def calculate_entropy(password):
    pool = 0

    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        pool += 32

    if pool == 0:
        return 0

    entropy = len(password) * math.log2(pool)
    return round(entropy, 2)

# ---------------- PASSWORD CHECK ----------------
def check_password():
    password = entry.get()

    if not password:
        messagebox.showwarning("Warning", "Please enter a password")
        return

    entropy = calculate_entropy(password)
    strength = "Weak"

    # Regex validations
    length_ok = len(password) >= 8
    upper_ok = re.search(r"[A-Z]", password)
    lower_ok = re.search(r"[a-z]", password)
    digit_ok = re.search(r"[0-9]", password)
    special_ok = re.search(r"[!@#$%^&*(),.?\":{}|<>]", password)

    score = sum([length_ok, upper_ok, lower_ok, digit_ok, special_ok])

    if score >= 5 and entropy >= 60:
        strength = "Strong"
    elif score >= 3 and entropy >= 40:
        strength = "Medium"
    else:
        strength = "Weak"

    result_label.config(
        text=f"Strength: {strength}\nEntropy: {entropy} bits",
        fg="green" if strength == "Strong" else "orange" if strength == "Medium" else "red"
    )

# ---------------- GUI ----------------
window = tk.Tk()
window.title("Password Strength Checker")
window.geometry("400x300")

tk.Label(window, text="Password Strength Checker", font=("Arial", 14, "bold")).pack(pady=10)

entry = tk.Entry(window, show="*", width=30)
entry.pack(pady=10)

tk.Button(window, text="Check Strength", command=check_password).pack(pady=10)

result_label = tk.Label(window, text="", font=("Arial", 12))
result_label.pack(pady=10)

tk.Label(
    window,
    text="Use uppercase, lowercase, numbers & symbols",
    fg="gray"
).pack(pady=10)

window.mainloop()
