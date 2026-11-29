import streamlit as st
from PIL import Image
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


# ---- same crypto core as aes_image_app.py (no GUI) ----
def generate_key(bits=256):
    return get_random_bytes(bits // 8)


def load_rgb(path):
    img = Image.open(path)
    if img.mode in ("RGBA", "LA") or "transparency" in img.info:
        img = img.convert("RGBA")
        background = Image.new("RGBA", img.size, (255, 255, 255, 255))
        background.alpha_composite(img)
        img = background
    return img.convert("RGB")


def encrypt_image(img, key, mode):
    width, height = img.size
    data = img.tobytes()
    iv = b""
    if mode == "ECB":
        ct = AES.new(key, AES.MODE_ECB).encrypt(pad(data, AES.block_size))
    elif mode == "CBC":
        iv = get_random_bytes(16)
        ct = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, AES.block_size))
    else:  # CTR
        iv = get_random_bytes(8)
        ct = AES.new(key, AES.MODE_CTR, nonce=iv).encrypt(data)
    row = width * 3
    rows = -(-len(ct) // row)
    buf = ct + bytes(rows * row - len(ct))
    cipher_img = Image.frombytes("RGB", (width, rows), buf)
    meta = {"aes_mode": mode, "aes_iv": iv.hex(), "orig_width": str(width),
            "orig_height": str(height), "ct_len": str(len(ct))}
    return cipher_img, meta


def decrypt_image(cipher_img, meta, key):
    mode = meta["aes_mode"]
    iv = bytes.fromhex(meta["aes_iv"])
    width, height = int(meta["orig_width"]), int(meta["orig_height"])
    ct = cipher_img.convert("RGB").tobytes()[:int(meta["ct_len"])]
    if mode == "ECB":
        data = unpad(AES.new(key, AES.MODE_ECB).decrypt(ct), AES.block_size)
    elif mode == "CBC":
        data = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), AES.block_size)
    else:
        data = AES.new(key, AES.MODE_CTR, nonce=iv).decrypt(ct)
    return Image.frombytes("RGB", (width, height), data)


# ---- Streamlit page ----
st.title("AES Image Encryption Simulation")

bits = st.selectbox("Key size", [128, 192, 256], index=2)
if st.session_state.get("bits") != bits:
    st.session_state.key = generate_key(bits)
    st.session_state.bits = bits
if st.button("Generate new key"):
    st.session_state.key = generate_key(bits)
key = st.session_state.key
st.code(key.hex())

wrong = st.checkbox("Decrypt with a wrong key")
file = st.file_uploader("Choose an image", type=["png", "jpg", "jpeg", "bmp"])

if file:
    img = load_rgb(file)
    cols = st.columns(4)
    cols[0].image(img, caption="Plaintext")
    dec_key = generate_key(bits) if wrong else key
    for col, mode in zip(cols[1:], ("ECB", "CBC", "CTR")):
        cipher_img, meta = encrypt_image(img, key, mode)
        col.image(cipher_img, caption="Ciphertext " + mode)
        try:
            plain = decrypt_image(cipher_img, meta, dec_key)
            same = plain.tobytes() == img.tobytes()
            col.image(plain, caption="Decrypted " + mode)
            col.write("Same as original: " + ("Yes" if same else "No"))
        except Exception as e:
            col.error("Decryption failed (wrong key): " + str(e))
